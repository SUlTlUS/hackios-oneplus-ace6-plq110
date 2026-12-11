"""Observe stock PLQ110 Fastboot A/B flags in one visit; no slot selection, image or partition I/O."""
import datetime, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]; OUT=ROOT/"out/ace6"
sys.path[:0]=[str(ROOT/"tools/ace6/mac/local"),str(ROOT/"tools/ace6")]
import device
from layout import require

QUERIES=("slot-count","has-slot:boot","has-slot:abl","has-slot:xbl","partition-size:boot_a","partition-size:boot_b",
         *(f"slot-{name}:{slot}" for slot in "ab" for name in ("successful","unbootable","retry-count")))
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def props(usb, run):
    results={}
    for k in QUERIES:
        try:
            val=device.value(run,usb,k)
        except (ValueError,subprocess.TimeoutExpired):
            val=None
        results[k]=val
    return results
def classify(raw):
    def flag(k):
        return {"yes":True,"no":False}.get(raw.get(k))
    def count(k):
        s=raw.get(k)
        if not isinstance(s,str) or not re.fullmatch(r"(?:[0-9]{1,3}|0x[0-9a-fA-F]{1,2})",s):return None
        n=int(s,16 if s.startswith("0x") else 10)
        return n if 0<=n<=255 else None
    return {s:{"successful":flag("slot-successful:"+s),"unbootable":flag("slot-unbootable:"+s),
               "remaining":count("slot-retry-count:"+s)} for s in "ab"}
def run_live():
    os.umask(0o077);os.environ["PATH"]=str(OUT/"mac-tools/platform-tools")+os.pathsep+os.environ["PATH"]
    b=json.loads((OUT/"mac-transfer/macos-device-binding.json").read_bytes())
    recovery=OUT/"observations/menu-usb-71ra6m07/round/events.jsonl"
    history=[json.loads(x) for x in recovery.read_text().splitlines()]
    require(history[-1].get("event")=="Android boot completed" and history[-1].get("original_slot")=="a"
            and history[-1].get("original_device") and history[-1].get("new_boot"),"last successful Android A return missing")
    s,boot=device.identity(b)
    dest=Path(tempfile.mkdtemp(prefix="oem-slots-",dir=OUT/"observations"))/"report.json"
    report={"kind":"plq110-oem-slot-health-v1","started_utc":now(),"device":"PLQ110","binding":b["serial_sha256"],
            "android_a_restored":False,"raw":{}}
    def save():
        tmp=dest.with_suffix(".tmp");tmp.write_text(json.dumps(report,indent=2)+"\n");tmp.replace(dest)
    def factory():
        rc,data=device.cmd(["fastboot","devices"],3)
        return device.identifier(data,"fastboot",b["serial_sha256"]) if not rc else None
    print("Report:",dest,flush=True);save()
    rc,_=device.cmd(["adb","-s",s,"reboot","bootloader"],7)
    require(rc==0,"could not enter factory fastboot")
    f=device.until(factory,45)
    identity={k:device.value(device.cmd,f,k) for k in ("product","current-slot","unlocked","is-userspace")}
    require(identity=={"product":"sun","current-slot":"a","unlocked":"yes","is-userspace":"no"},
            "not the matched factory bootloader on A")
    try:
        report.update(factory=identity,raw=props(f,device.cmd),sampled_utc=now())
        report["slots"]=classify(report["raw"]);save()
        print(json.dumps(report["slots"]),flush=True)
    finally:
        rc,_=device.cmd(["fastboot","-s",f,"reboot"],8)
        require(rc==0,"factory reboot not acknowledged")
        def restored():
            s2,b2=device.identity(b)
            return s2.upper()==s.upper() and b2!=boot
        device.until(restored,145)
        report.update(android_a_restored=True,returned_utc=now());save()
        print("Same Android A completed a new boot.",flush=True)
if __name__=="__main__":run_live()
