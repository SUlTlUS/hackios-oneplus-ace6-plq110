#!/usr/bin/env python3
"""Device-role operator for the existing PLQ110 reference USB round. Never installs an image."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from layout import ACE, GOLD, require

ROOT = Path(__file__).resolve().parents[4]
try:
    from watch_log import collect, collect_stream, image_profile
    from hardware import read_bounded
except ImportError:
    collect = collect_stream = image_profile = read_bounded = None

GOLD_SHA="6cba90cad4caa42c676b2b24dabdc8106af110e4a6d1d6e4b3ffcca316d336a4"


def cmd(argv,timeout=5):
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
    return p.returncode,p.stdout


def identifier(raw,mode,expected=None):
    rows=[]
    for row in raw.splitlines():
        if not row.strip() or (mode=="adb" and
                (row.startswith(b"List of devices attached") or row.startswith(b"* daemon"))):
            continue
        cols=row.split()
        if len(cols)!=2 or cols[1]!=(b"device" if mode=="adb" else b"fastboot"):
            return None
        s=cols[0]
        if mode=="fastboot" and s==b"xnuloader":
            continue
        if not re.fullmatch(rb"[A-Za-z0-9_-]{4,80}",s):
            return None
        rows.append(s)
    if expected:
        exp=expected.strip()
        is_sha=bool(re.fullmatch(r"[0-9a-f]{64}",exp))
        matched=[s for s in rows if (hashlib.sha256(s.upper()).hexdigest()==exp if is_sha else s.decode("ascii").upper()==exp.upper())]
        return matched[0].decode("ascii") if len(matched)==1 else None
    if len(rows)!=1:
        return None
    return rows[0].decode("ascii")


def value(run,serial,name):
    rc,data=run(["fastboot","-s",serial,"getvar",name],4)
    vals=re.findall(rb"^(?:\(bootloader\) )?"+re.escape(name.encode())+rb":\s*([^\s]+)[ \t]*\r?$",data,re.M)
    require(rc==0 and b"FAILED" not in data.upper() and len(vals)==1,"bad factory value: "+name)
    return vals[0].decode("ascii")


def identity(binding=None,run=cmd,serial=None):
    expected=serial
    if not expected and isinstance(binding,dict):
        expected=binding.get("serial") or binding.get("serial_sha256")
    if not expected:
        expected=os.environ.get("ANDROID_SERIAL") or None
    rc,out=run(["adb","devices"],4)
    found=identifier(out,"adb",expected) if rc==0 else None
    require(found,"expected an authorized PLQ110 Android device (pass --serial or set ANDROID_SERIAL if multiple devices are attached)")
    def read(*args):
        rc,out=run(["adb","-s",found,"shell",*args],5)
        require(rc==0,"failed Android identity query")
        return out.decode("ascii").strip()
    for key,want in (("ro.product.model","PLQ110"),("ro.board.platform","sun"),("ro.boot.slot_suffix","_a"),
                     ("sys.boot_completed","1"),("ro.boot.flash.locked","0")):
        require(read("getprop",key)==want,"Android property differs: "+key)
    require(read("getprop","ro.serialno").upper()==found.upper(),"Android identity disagrees with USB")
    boot=read("cat","/proc/sys/kernel/random/boot_id")
    require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",boot),"no valid Android boot ID")
    return found,boot


def until(test,seconds):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            result=test()
            if result:return result
        except (ValueError,subprocess.TimeoutExpired):
            pass
        time.sleep(.3)
    raise ValueError("expected USB or Android state did not appear before the deadline")


def one(folder,dest,binding,run=cmd,wait=until,capture=collect):
    _,_,image,cp=image_profile(folder)
    require((image,cp)==(GOLD_SHA,5),"only the previously qualified reference image is accepted")
    return _roundtrip(folder/"ace6-xnu26-checkpoint5.img",image,dest,binding,run,wait,
                      lambda: capture(folder,dest/"usb","fastboot",85,run=run))


# Only the reviewed standalone firmware and correctly sized reference BootShim can run.
# The Android container and device tree remain private in the owner-bound handoff.
ALLOC_TAG="allocsafe"
ALLOC_FD_SHA="c6c1477a8640d43bf07b092e1d61fbce575c72ecfc7a557261f12557a5271ae6"
ALLOC_SHIM_SHA="4d4d174ba39a0ac7ba413c3d998b09650ea6d805df08e9fa9572d62e79f723e7"


def allocation6(dest,binding,run=cmd,wait=until):
    from allocation import IMAGE,decode,inspect
    folder=ROOT/ACE/("allocation6-"+ALLOC_TAG)
    m=inspect(ALLOC_TAG)
    require(m==json.loads(read_bounded(folder/"manifest.json",1<<16)) and
            (m["sha256"]["fd"],m["sha256"]["shim"])==(ALLOC_FD_SHA,ALLOC_SHIM_SHA),
            "only the separately reviewed allocation firmware is accepted")
    image=m["sha256"]["image"]; d=m["usb_log"]
    def capture():
        return collect_stream(dest/"usb","fastboot",85,run,d["serial"],image,lambda rows:decode(rows,d["id"]))
    return _roundtrip(folder/IMAGE,image,dest,binding,run,wait,capture,check_image=True)


def first_c(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    base=ROOT/ACE; folder=base/"usb-log-cproof"
    _,_,image=inspect_image(base)
    return _roundtrip(folder/"ace6-xnu26-checkpoint10.img",image,dest,binding,run,wait,
                      lambda:collect(folder,dest/"usb","fastboot",85,run=run),check_image=True)


def irq_pair(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    from irq_observe import parse
    from watch_log import decode
    base=ROOT/ACE; folder=base/"usb-log-irqpair"
    token,serial,image=inspect_image(base,"irqpair")
    def decode_survey(rows):
        data,proof=decode(rows,token,10)
        if proof["result"]=="PASS":
            proof["gic_and_framebuffer"]=parse(data)
        return data,proof
    def capture():
        return collect_stream(dest/"usb","fastboot",85,run,serial,image,decode_survey)
    return _roundtrip(folder/"ace6-xnu26-checkpoint10.img",image,dest,binding,run,wait,capture,check_image=True)


def platform_c(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    base=ROOT/ACE; folder=base/"usb-log-platformc"
    _,_,image=inspect_image(base,"platformc")
    return _roundtrip(folder/"ace6-xnu26-checkpoint11.img",image,dest,binding,run,wait,
                      lambda:collect(folder,dest/"usb","fastboot",85,run=run),check_image=True)


def virtual_timer(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    from virtual_timer import decode
    base=ROOT/ACE; folder=base/"usb-log-clockcpu"
    token,serial,image=inspect_image(base,"clockcpu")
    return _roundtrip(folder/"ace6-xnu26-checkpoint10.img",image,dest,binding,run,wait,
                      lambda:collect_stream(dest/"usb","fastboot",85,run,serial,image,
                                            lambda rows:decode(rows,token)),check_image=True)


def clock_config(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    from virtual_timer import decode
    base=ROOT/ACE; folder=base/"usb-log-clockconfig"
    token,serial,image=inspect_image(base,"clockconfig")
    return _roundtrip(folder/"ace6-xnu26-checkpoint31.img",image,dest,binding,run,wait,
                      lambda:collect_stream(dest/"usb","fastboot",85,run,serial,image,
                                            lambda rows:decode(rows,token,31)),check_image=True)


def cache_c(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    from cache_checkpoint import decode
    base=ROOT/ACE; folder=base/"usb-log-cacheguard"
    token,serial,image=inspect_image(base,"cacheguard")
    return _roundtrip(folder/"ace6-xnu26-checkpoint16.img",image,dest,binding,run,wait,
                      lambda:collect_stream(dest/"usb","fastboot",85,run,serial,image,
                                            lambda rows:decode(rows,token)),check_image=True)


def root_config(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    import root_config as contract
    base=ROOT/ACE; folder=base/"usb-log-rootconfig"
    token,serial,image=inspect_image(base,"rootconfig")
    return _roundtrip(folder/"ace6-xnu26-checkpoint31.img",image,dest,binding,run,wait,
                      lambda:collect_stream(dest/"usb","fastboot",85,run,serial,image,
                                            lambda rows:contract.decode(rows,token)),check_image=True)


def root_c(dest,binding,run=cmd,wait=until):
    from c_checkpoint import inspect_image
    from root_checkpoint import decode
    base=ROOT/ACE; folder=base/"usb-log-rootdisk"
    token,serial,image=inspect_image(base,"rootdisk")
    def capture():
        return collect_stream(dest/"usb","fastboot",85,run,serial,image,lambda rows:decode(rows,token))
    return _roundtrip(folder/"ace6-xnu26-checkpoint10.img",image,dest,binding,run,wait,capture,check_image=True)


def _roundtrip(image_path,image,dest,binding,run,wait,capture,check_image=False):
    serial,old=identity(binding,run)
    dest.mkdir(parents=True,exist_ok=False)
    timeline=dest/"events.jsonl"; started=time.monotonic()
    def event(name,**facts):
        with timeline.open("a",encoding="utf-8") as log:
            log.write(json.dumps(dict(seconds=round(time.monotonic()-started,3),event=name,**facts))+"\n")
    def factory():
        rc,out=run(["fastboot","devices"],4)
        exp=(binding.get("serial") or binding.get("serial_sha256")) if isinstance(binding,dict) else None
        return identifier(out,"fastboot",exp or os.environ.get("ANDROID_SERIAL") or None) if rc==0 else None
    def restored():
        live,boot=identity(binding,run)
        return live.upper()==serial.upper() and boot!=old
    def return_from_factory():
        f=factory()
        if (f and value(run,f,"product")=="sun" and value(run,f,"current-slot")=="a"
                and value(run,f,"is-userspace")=="no" and value(run,f,"unlocked")=="yes"):
            rc,_=run(["fastboot","-s",f,"reboot"],8)
            event("requested return to Android",acknowledged=(rc==0))
            return rc==0
        return False
    event("qualified",image_sha256=image,slot="a")
    submitted=False
    try:
        rc,_=run(["adb","-s",serial,"reboot","bootloader"],6)
        require(rc==0,"Android reboot request failed")
        f=wait(factory,35)
        for k,v in (("product","sun"),("current-slot","a"),("unlocked","yes"),("is-userspace","no")):
            require(value(run,f,k)==v,"factory bootloader identity differs: "+k)
        if check_image:
            from layout import sha
            require(sha(image_path)==image,"reviewed image changed before submission")
        event("one RAM boot submitted")
        submitted=True
        try:
            rc,out=run(["fastboot","-s",f,"boot",str(image_path)],30)
        except subprocess.TimeoutExpired:
            rc,out=-1,b""
        good=(rc==0 and b"FAILED" not in out.upper() and
              all(re.search(k+rb"[^\n]*OKAY",out,re.I) for k in (b"Sending",b"Booting")))
        # Do not send another boot even if the host cannot confirm this one.
        event("boot acknowledgement",ok=bool(good))
        proof=capture()
        event("USB result",result=proof["result"],crc32=proof["crc32"],complete=proof["complete"])
        require(good and proof["result"]=="PASS" and proof["complete"],"boot or checkpoint result not confirmed")
    finally:
        attempted=False
        if not submitted:
            attempted=return_from_factory()
        try:
            wait(restored,125)
        except (ValueError,subprocess.TimeoutExpired):
            event("Android recovery not yet confirmed")
            if attempted or not return_from_factory():
                raise
            wait(restored,85)
        event("Android boot completed",original_device=True,original_slot="a",new_boot=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("probe","baseline","allocation6","first-c","irq-pair","root-c","platform-c","virtual-timer","clock-config","root-config","cache-c"))
    p.add_argument("--out",type=Path)
    p.add_argument("--serial",default=None,help="Target device serial (default: ANDROID_SERIAL or sole attached PLQ110)")
    a=p.parse_args()
    if os.name!="nt": os.umask(0o077)
    b=ROOT/ACE; binding={"serial":a.serial or os.environ.get("ANDROID_SERIAL") or None}
    if a.action=="probe":
        identity(binding); print("Same PLQ110, original Android A, USB authorized. No reboot.")
    elif a.action=="platform-c":
        if not a.out: p.error("platform-c needs an unused --out directory")
        platform_c(a.out,binding)
        print("Pre-GIC platform checkpoint and Android recovery recorded.")
    elif a.action=="clock-config":
        if not a.out: p.error("clock-config needs an unused --out directory")
        clock_config(a.out,binding)
        print("Bounded clock configuration and Android recovery recorded.")
    elif a.action=="virtual-timer":
        if not a.out: p.error("virtual-timer needs an unused --out directory")
        virtual_timer(a.out,binding)
        print("Boot CPU virtual timer and Android recovery recorded.")
    elif a.action=="cache-c":
        if not a.out: p.error("cache-c needs an unused --out directory")
        cache_c(a.out,binding)
        print("Cache initialization on PLQ110 and Android recovery recorded.")
    elif a.action=="root-config":
        if not a.out: p.error("root-config needs an unused --out directory")
        root_config(a.out,binding)
        print("RAM disk, XNU tree globals and Android recovery recorded.")
    elif a.action=="root-c":
        if not a.out: p.error("root-c needs an unused --out directory")
        root_c(a.out,binding)
        print("RAM disk handoff, CP10 and Android recovery recorded.")
    elif a.action=="irq-pair":
        if not a.out: p.error("irq-pair needs an unused --out directory")
        irq_pair(a.out,binding)
        print("Read-only GIC survey and Android recovery recorded.")
    elif a.action=="first-c":
        if not a.out: p.error("first-c needs an unused --out directory")
        first_c(a.out,binding)
        print("First C checkpoint USB capture and Android recovery recorded.")
    elif a.action=="allocation6":
        if not a.out: p.error("allocation6 needs an unused --out directory")
        allocation6(a.out,binding)
        print("Standalone allocation USB capture and Android recovery recorded.")
    else:
        if not a.out: p.error("baseline needs an unused --out directory")
        one(b/GOLD,a.out,binding)
        print("Original CP5 USB capture and Android recovery recorded.")
