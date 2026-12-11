#!/usr/bin/env python3
"""Wait for one matching PLQ110 diagnostic USB device and save its transcript.

This program issues a single kind of device request: getvar ace6-log. It
cannot boot a phone, change slots or write a partition.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
import zlib

from board import ROOT
from checkpoint import target_number
from hardware import read_bounded
from sources import digest


CAP = 16384
INFO = re.compile(r"AC6LOG1 ([A-F0-9]{16}) ([0-9A-Fa-f]{4}) ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8}) (PASS|STOP)")
CHUNK = re.compile(r"L([a-fA-F0-9]{4}) ([a-fA-F0-9]{2,48})")


def clean_lines(raw):
    if len(raw)>128*1024:
        raise ValueError("oversized fastboot response")
    out=[]
    for s in raw.decode("ascii","replace").splitlines():
        s=s.strip()
        for leader in ("(bootloader) ","INFO"):
            if s.startswith(leader):
                s=s[len(leader):].strip()
                break
        if s.startswith(("AC6LOG","L")) or s in ("AC6END","ace6-log: AC6END","OKAYAC6END"):
            out.append(s)
    return out


def decode_transport(lines, token):
    if len(lines)<3 or not re.fullmatch(r"[A-F0-9]{16}",token):
        raise ValueError("missing diagnostic stream")
    m=INFO.fullmatch(lines[0])
    if not m or m[1]!=token:
        raise ValueError("missing header or mismatched diagnostic image")
    length,crc,dropped=[int(s,16) for s in m.group(2,3,4)]
    if not 1<=length<=CAP or (dropped and length!=CAP):
        raise ValueError("invalid declared transcript size")
    if lines[-1] not in ("AC6END","ace6-log: AC6END","OKAYAC6END"):
        raise ValueError("missing final acknowledgement")
    buf=bytearray()
    for row in lines[1:-1]:
        chunk=CHUNK.fullmatch(row)
        if not chunk or int(chunk[1],16)!=len(buf) or len(chunk[2])%2:
            raise ValueError("missing, repeated or out-of-order chunk")
        b=bytes.fromhex(chunk[2])
        if len(b)!=min(24,length-len(buf)):
            raise ValueError("invalid chunk length")
        buf.extend(b)
    if len(buf)!=length or zlib.crc32(buf)!=crc:
        raise ValueError("truncated or corrupt firmware transcript")
    data=bytes(buf)
    return data,dict(result=m[5],bytes=length,crc32=f"{crc:08x}",omitted_bytes=dropped,
                     retained_prefix_bytes=4096 if dropped else length,complete=(dropped==0),
                     sha256=hashlib.sha256(data).hexdigest())


def decode(lines, token, checkpoint=1):
    target_number(checkpoint)
    data,proof=decode_transport(lines,token)
    lines=data.decode("ascii").splitlines()
    if "PLQ110 XNU 26 RAM diagnostic" not in lines or lines[-1:] != [f"PLQ110 CP{checkpoint} RESULT "+proof["result"]]:
        raise ValueError("firmware text and reported outcome differ")
    if proof["result"]=="PASS":
        markers=(f"STOPPED AT CHECKPOINT {checkpoint}",f"ACE6 CHECKPOINT {checkpoint} PASS; XNU entry returned.",
                 "StartImage returned=Success")
        if any(lines.count(marker)!=1 for marker in markers) or not (
                lines.index(markers[0]) < lines.index(markers[1]) < lines.index(markers[2])):
            raise ValueError("positive result lacks ordered kernel and EFI return markers")
        if checkpoint==10:
            from c_checkpoint import MARKER
            if lines.count(MARKER)!=1 or not lines.index(markers[0]) < lines.index(MARKER) < lines.index(markers[1]):
                raise ValueError("missing boot CPU C return before EFI success")
        if checkpoint==11:
            from platform_checkpoint import MARKER,TREE_MARKER
            if (lines.count(MARKER)!=1 or lines.count(TREE_MARKER)!=1 or
                not lines.index(TREE_MARKER)<lines.index(markers[0])<lines.index(MARKER)<lines.index(markers[1])):
                raise ValueError("missing qualifying platform DT or CPU return")
        if checkpoint==31:
            from clock_checkpoint import CP31_ENTRY,CP31_RETURN
            from c_checkpoint import BOUNDED_MARKER
            order=(CP31_ENTRY,markers[0],CP31_RETURN,BOUNDED_MARKER,markers[1],markers[2])
            if any(lines.count(m)!=1 for m in order) or [lines.index(m) for m in order]!=sorted(lines.index(m) for m in order):
                raise ValueError("missing CP31 comparison or post-return readback")
        if checkpoint==16:
            from cache_checkpoint import ENTRY,RETURN,CPU_GUARD,READBACK
            from c_checkpoint import BOUNDED_MARKER
            order=(CPU_GUARD,ENTRY,markers[0],READBACK,RETURN,BOUNDED_MARKER,markers[1],markers[2])
            plain=[l.lower() for l in lines]; ordered=[m.lower() for m in order]
            if any(plain.count(m)!=1 for m in ordered) or [plain.index(m) for m in ordered]!=sorted(plain.index(m) for m in ordered):
                raise ValueError("missing CPU guard, cache readback or EFI success")
        if checkpoint in (5,10,11,16,31):
            preflight="PLQ110 MMU boot arguments match the host page-table replay."
            if lines.count(preflight)!=1 or lines.index(preflight)>=lines.index(markers[0]):
                raise ValueError("missing MMU runtime preflight before the kernel checkpoint")
    return data,dict(checkpoint=checkpoint,**proof)


def image_profile(folder):
    m=json.loads(read_bounded(folder/"manifest.json",65536))
    checkpoint=target_number(m.get("checkpoint"))
    d=m.get("usb_log",{})
    token=d.get("id","")
    from checkpoint import ROOT_PROFILES
    diagnostic=m.get("diagnostic")
    root=diagnostic in ROOT_PROFILES
    if (m.get("diagnostic")=="platform-cp11")!=(checkpoint==11):
        raise ValueError("wrong platform checkpoint image")
    if (diagnostic=="cache-return-cp16")!=(checkpoint==16):raise ValueError("wrong CP16 image")
    if (diagnostic in ("clock-config-cp31","ram-root-cp31"))!=(checkpoint==31):
        raise ValueError("wrong clock configuration image")
    if root:
        from ram_root_contract import ROOT_SHA256,XNUP_SHA256
        if not (checkpoint==ROOT_PROFILES[diagnostic] and m.get("includes_userland") is True and m.get("userland_execution_enabled") is False
                and m.get("root_sha256")==ROOT_SHA256 and m["sha256"].get("xnup")==XNUP_SHA256):
            raise ValueError("invalid PLQ110 root carrier profile")
    if (m.get("model")!="PLQ110" or (not root and m.get("includes_userland") is not False) or
            not re.fullmatch(r"[A-F0-9]{16}",token) or d.get("format")!="AC6LOG1" or d.get("limit")!=CAP or
            d.get("serial")!="AC6L"+token or digest(folder/f"ace6-xnu26-checkpoint{checkpoint}.img")!=m["sha256"]["image"]):
        raise ValueError("not a matched PLQ110 USB log image and manifest")
    return token,d["serial"],m["sha256"]["image"],checkpoint


def profile(folder):
    # Backwards-compatible device orchestration API.
    return image_profile(folder)[:3]


def query(argv,timeout):
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
    return p.returncode,p.stdout


def save_json(path,obj):
    path.write_text(json.dumps(obj,indent=2)+"\n",encoding="utf-8")


def collect(folder,dest,fastboot,seconds,run=query):
    token,serial,image,checkpoint=image_profile(folder)
    return collect_stream(dest,fastboot,seconds,run,serial,image,lambda rows: decode(rows,token,checkpoint))


def collect_stream(dest,fastboot,seconds,run,serial,image,decoder):
    dest.mkdir(parents=True,exist_ok=False)
    state=dict(format="AC6LOG1",image_sha256=image,matched=False,attempts=0,received=False)
    file=dest/"transport.json"
    save_json(file,state)
    start=time.monotonic()
    try:
        while time.monotonic()-start < seconds:
            try:
                rc,raw=run([fastboot,"devices"],3)
                keys=[l.split() for l in raw.splitlines()] if not rc else []
                if sum(k==[serial.encode(),b"fastboot"] for k in keys)!=1:
                    time.sleep(.15)
                    continue
                state["matched"]=True
                state["attempts"]+=1
                rc,raw=run([fastboot,"-s",serial,"getvar","ace6-log"],min(20,max(1,seconds-(time.monotonic()-start))))
                if len(raw)>128*1024:
                    raise ValueError("oversized fastboot response")
                (dest/f"getvar-{state['attempts']:03d}.raw.log").write_bytes(raw)
                rows=clean_lines(raw)
                if rows:
                    (dest/"transfer.txt").write_text("\n".join(rows)+"\n",encoding="ascii")
                if rc or re.search(rb"(?im)^\s*(?:FAILED\b|fastboot: error:)",raw):
                    raise ValueError("fastboot did not acknowledge the read")
                blob,result=decoder(rows)
                (dest/"firmware.log").write_bytes(blob)
                save_json(dest/"result.json",dict(image_sha256=image,**result))
                state["received"]=True
                state.pop("last_error",None)
                return result
            except (ValueError,subprocess.TimeoutExpired) as e:
                state["last_error"]=str(e) if isinstance(e,ValueError) else "fastboot timeout"
                time.sleep(.2)
        raise ValueError("no complete matching firmware log before timeout")
    finally:
        state["elapsed_seconds"]=round(time.monotonic()-start,2)
        save_json(file,state)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--image-dir",type=Path,default=ROOT/"out/ace6/usb-log")
    p.add_argument("--out",type=Path,required=True,help="new private output directory")
    p.add_argument("--fastboot",default="fastboot")
    p.add_argument("--seconds",type=int,default=120)
    a=p.parse_args()
    if not 1<=a.seconds<=300: p.error("choose a 1..300 second capture deadline")
    try:
        r=collect(a.image_dir,a.out,a.fastboot,a.seconds)
    except (OSError,KeyError,ValueError,subprocess.SubprocessError) as e:
        p.exit(1,f"capture: {e}\n")
    print(f"{r['result']} — verified {r['bytes']} bytes, {r['omitted_bytes']} omitted")


if __name__=="__main__":
    main()
