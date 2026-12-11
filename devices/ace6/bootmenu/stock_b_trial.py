"""One stock PLQ110 B trial then restore A. Does not flash/reflash any image or clear data."""
import datetime, json, os, re, subprocess, time
from pathlib import Path
import oem_slots as o
import device
from layout import require

def main():
    os.umask(0o077);os.environ["PATH"]=str(o.OUT/"mac-tools/platform-tools")+os.pathsep+os.environ["PATH"]
    binding=json.loads((o.OUT/"mac-transfer/macos-device-binding.json").read_bytes())
    s,old=device.identity(binding)
    def adb(*a,timeout=6):return device.cmd(["adb","-s",s,*a],timeout)
    def prop(k):
        rc,b=adb("shell","getprop",k);return b.decode(errors="replace").strip() if not rc else ""
    expected=json.loads((o.OUT/"observations/b-trial-evidence-pufp4jis/read-only.json").read_bytes())
    require(prop("ro.boot.vbmeta.digest")==expected["a_archive_vbmeta_digest"],"stock A baseline changed")
    out=o.OUT/"observations/one-stock-b-20261209"
    out.mkdir(mode=0o700,exist_ok=False) # no implicit second trial, even after timeout
    def event(name,**fields):
        entry={"utc":o.now(),"event":name,**fields}
        with (out/"events.jsonl").open("a") as f:
            f.write(json.dumps(entry)+"\n");f.flush();os.fsync(f.fileno())
        print(entry,flush=True)
    def factory():
        rc,b=device.cmd(["fastboot","devices"],4)
        return device.identifier(b,"fastboot",binding["serial_sha256"]) if rc==0 else None
    def checked_factory():
        f=factory()
        if not f:return None
        require(device.value(device.cmd,f,"product")=="sun" and device.value(device.cmd,f,"unlocked")=="yes"
                and device.value(device.cmd,f,"is-userspace")=="no","not original stock factory interface")
        return f
    def fb(f,*a):return device.cmd(["fastboot","-s",f,*a],9)
    def val(f,k):
        try:return device.value(device.cmd,f,k)
        except (ValueError,subprocess.TimeoutExpired):return None
    def android_mode():
        rc,b=device.cmd(["adb","devices"],4)
        if rc:return None
        rows=[x.split() for x in b.splitlines() if x.strip() and not x.startswith((b"List of devices",b"* daemon"))]
        if len(rows)!=1 or len(rows[0])!=2 or rows[0][0].decode().upper()!=s.upper():return None
        return rows[0][1].decode()
    def normal_a():
        try:
            ss,boot=device.identity(binding)
            return ss.upper()==s.upper() and boot!=old and prop("ro.boot.vbmeta.digest")==expected["a_archive_vbmeta_digest"]
        except (ValueError,subprocess.TimeoutExpired):return False
    event("verified original Android A")
    rc,_=adb("reboot","bootloader");require(not rc,"factory reboot not acknowledged")
    f=device.until(checked_factory,45);slot=val(f,"current-slot")
    require(slot=="a","unexpected stock factory slot")
    meta={k:val(f,k) for k in ("slot-successful:a","slot-unbootable:a","slot-retry-count:a","slot-successful:b",
                                "slot-unbootable:b","slot-retry-count:b","snapshot-update-status")}
    event("OEM flags before trial",**meta)
    asked_b=False;restored=False
    try:
        require(meta["slot-unbootable:a"]=="no" and meta["slot-successful:a"]=="yes"
                and meta["slot-unbootable:b"]=="yes","slot baseline differs from approved trial")
        require(meta["snapshot-update-status"] in (None,"none"),"active or unrecognized snapshot state; no switch")
        asked_b=True;event("request stock B once")
        rc,b=fb(f,"set_active","b");event("set B reply",rc=rc,text=b.decode(errors="replace")[:300])
        require(rc==0 and b"OKAY" in b and val(f,"current-slot")=="b","B selection refused or uncertain")
        after={k:val(f,k) for k in ("slot-successful:b","slot-unbootable:b","slot-retry-count:b")}
        event("OEM flags before B reboot",**after)
        require(after["slot-unbootable:b"]=="no","factory did not clear unbootable; no B reboot")
        event("submit one factory reboot into stock B")
        rc,b=fb(f,"reboot");event("B reboot acknowledgement",rc=rc)
        # A lost ACK is not retried. Observe what USB actually does instead.
        start=time.monotonic();last=None
        while time.monotonic()-start<110:
            elapsed=time.monotonic()-start
            mode=android_mode()
            if mode=="device":
                model=prop("ro.product.model");slot=prop("ro.boot.slot_suffix");done=prop("sys.boot_completed")
                status=(model,slot,done)
                if status!=last:event("Android observed",model=model,slot=slot,completed=done);last=status
                if model=="PLQ110" and slot in ("_b","_a") and done=="1":
                    current=prop("ro.boot.vbmeta.digest")
                    event("stock Android boot completed",slot=slot,security_patch=prop("ro.build.version.security_patch"),
                          vbmeta_digest=current,archive_matches=current==expected[slot[1:]+"_archive_vbmeta_digest"])
                    if slot=="_a":
                        require(normal_a(),"unexpected A recovery identity");restored=True
                    break
            elif mode in ("recovery","sideload","rescue"):
                event("recovery exposed; no wipe",mode=mode);break
            elif elapsed>18 and checked_factory():
                event("device returned to stock fastboot");break
            if elapsed>55 and not (out/"waiting").exists():
                (out/"waiting").touch();event("waiting on stock B; no second boot requested")
            time.sleep(1)
    finally:
        if not restored:
            if normal_a():restored=True
            else:
                f=checked_factory()
                if not f and android_mode() in ("device","recovery","sideload","rescue"):
                    rc,b=adb("reboot","bootloader");event("request rollback interface",rc=rc)
                if not f:
                    event("waiting for OEM fastboot for rollback; physical buttons may be needed")
                    try:f=device.until(checked_factory,150)
                    except ValueError:
                        event("manual OEM fastboot needed; B not retried");raise
                current=val(f,"current-slot");require(current in ("a","b"),"cannot determine rollback slot")
                if current=="b":
                    require(asked_b,"unexpected B before trial")
                    rc,b=fb(f,"set_active","a");event("set original A reply",rc=rc,text=b.decode(errors="replace")[:300])
                    require(not rc and val(f,"current-slot")=="a","original A selection not confirmed")
                rc,b=fb(f,"reboot");event("request original Android A reboot",rc=rc)
                device.until(normal_a,145);restored=True
        event("finished on original stock Android A",verified=restored)
if __name__=="__main__":main()
