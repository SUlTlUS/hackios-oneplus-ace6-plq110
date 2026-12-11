"""Read-only PLQ110 deployment preflight; reports evidence, never installs anything."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "out/ace6"
VENDOR_INACTIVE = "77036cd4-03d5-42bb-8ed1-37e5a88baa34"
BOOT_SIZE = 96 << 20
REQUIRED_BACKUPS = ("boot_a.img", "boot_b.img", "vbmeta_b.img", "lun0-gpt-head.bin", "lun4-gpt-head.bin")


def default_backup_dir():
    env_dir = os.environ.get("ACE6_BACKUP_DIR") or os.environ.get("BACKUP_DIR")
    return Path(env_dir).expanduser() if env_dir else (ROOT / "ace6-backup")

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

slots = load("plq_slot_audit", ROOT/"tools/ace6/mac/local/slot_audit.py")
avb = load("plq_upstream_avb", ROOT/"hackios-xnu-kernel/prebuilt/avb/avbtool.py")

def check(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def backups(folder):
    folder = folder.resolve()
    check(folder.is_dir(), f"backup directory not found: {folder}")
    mf = folder / "manifest.json"
    if mf.is_file():
        records = json.loads(mf.read_bytes()).get("files", {})
        check(set(REQUIRED_BACKUPS) <= set(records.keys()), "rollback inputs missing from manifest")
        for name, item in records.items():
            p = folder / name
            check(p.parent == folder and p.is_file() and not p.is_symlink() and
                  p.stat().st_size == item["bytes"] and sha(p) == item["sha256"], "backup mismatch: " + name)
        return len(records)
    for name in REQUIRED_BACKUPS:
        p = folder / name
        check(p.is_file() and not p.is_symlink() and p.stat().st_size > 0, "missing or empty backup: " + name)
    return len(REQUIRED_BACKUPS)

def b_slot(folder):
    saved = slots.audit(slots.read(folder/"lun4-gpt-head.bin"),slots.read(folder/"lun4-gpt-tail.bin"),VENDOR_INACTIVE)
    boot = [p for p in saved["pairs"] if p["name"] == "boot"]
    check(len(boot)==1, "saved GPT lacks unique boot_a/b pair")
    attr = int(boot[0]["b_attributes"],16)
    return {"scope":"saved LUN 4 primary and backup GPT, not current phone",
            "b_unbootable":bool(attr & (1<<55)), "b_attributes":hex(attr),
            "paired_partitions":len(saved["pairs"])}

def metadata(path):
    size=path.stat().st_size
    check(256<=size<=BOOT_SIZE,"unexpected AVB image size")
    with path.open("rb") as f:
        f.seek(-64,2); tail=f.read(64)
        foot=avb.AvbFooter(tail) if tail[:4]==b"AVBf" else None
        off=foot.vbmeta_offset if foot else 0
        check(0<=off<=size-256,"invalid vbmeta offset")
        f.seek(off);header=f.read(256);h=avb.AvbVBMetaHeader(header)
        an=h.authentication_data_block_size;xn=h.auxiliary_data_block_size
        total=256+an+xn
        check(256<=total<=min(4<<20,size-off) and (not foot or foot.vbmeta_size==total),
              "invalid vbmeta bounds")
        check(h.descriptors_offset+h.descriptors_size<=xn and h.public_key_offset+h.public_key_size<=xn and
              h.signature_offset+h.signature_size<=an and h.hash_offset+h.hash_size<=an,
              "AVB section not contained in its declared block")
        f.seek(off);b=f.read(total)
    check(h.algorithm_type != 0,"unsigned AVB metadata (algorithm NONE)")
    check(h.flags == 0,"AVB flags differ from the archived enforced chain")
    check(avb.verify_vbmeta_signature(h,b),"invalid AVB signature")
    pos=256+h.authentication_data_block_size+h.public_key_offset
    k=b[pos:pos+h.public_key_size]
    check(len(k)==h.public_key_size and k,"missing AVB public key")
    d=256+an+h.descriptors_offset
    ds=avb.parse_descriptors(b[d:d+h.descriptors_size])
    return foot,h,ds,k

def parent_chain(folder):
    _,h,ds,_=metadata(folder/"vbmeta_b.img")
    children=[d for d in ds if isinstance(d,avb.AvbChainPartitionDescriptor) and d.partition_name=="boot"]
    check(len(children)==1 and children[0].rollback_index_location==4 and children[0].public_key,
          "parent boot key binding or rollback location differs")
    return bytes(children[0].public_key)

def verify_boot(path, parent_key, min_index=0):
    check(path.is_file() and not path.is_symlink() and path.stat().st_size==BOOT_SIZE,
          "not a full 96 MiB boot_b image")
    with path.open("rb") as f:
        head=f.read(44)
    check(head[:8]==b"ANDROID!" and struct.unpack_from("<I",head,40)[0]==4,
          "not an Android v4 boot image")
    foot,h,ds,k=metadata(path)
    check(foot and bytes(k)==parent_key,"boot key is not the one authorized by saved vbmeta_b")
    check(h.rollback_index>=min_index,"rollback index older than archived boot_b")
    matches=[d for d in ds if isinstance(d,avb.AvbHashDescriptor) and d.partition_name=="boot"]
    check(len(matches)==1,"missing or ambiguous boot hash descriptor")
    d=matches[0]
    check(d.hash_algorithm in ("sha256","sha512") and d.digest and
          0<d.image_size==foot.original_image_size<=foot.vbmeta_offset<BOOT_SIZE,
          "invalid authenticated payload bounds")
    hsh=hashlib.new(d.hash_algorithm,d.salt)
    with path.open("rb") as f:
        remaining=d.image_size
        while remaining:
            piece=f.read(min(1<<20,remaining))
            check(piece,"truncated boot payload")
            hsh.update(piece);remaining-=len(piece)
    check(hsh.digest()==d.digest,"boot payload hash does not match its signed descriptor")
    return {"bytes":BOOT_SIZE,"sha256":sha(path),"rollback_index":h.rollback_index,
            "public_key_sha256":hashlib.sha256(k).hexdigest()}

def adb_run(args):
    adb = shutil.which("adb")
    if not adb:
        local = OUT / "mac-tools/platform-tools/adb"
        adb = str(local) if local.is_file() else "adb"
    return subprocess.run([adb, *args], capture_output=True, text=True, timeout=8, check=False)

def bootable_result(r):
    # AOSP prints 1/EX_OK or 0/EX_SOFTWARE; a missing getter can also
    # return EX_SOFTWARE, but without a value. Never equate a failure with 0.
    if r.stderr.strip():return None
    v=r.stdout.strip()
    if v=="1" and r.returncode==0:return True
    if v=="0" and r.returncode in (0,70):return False
    return None

def live(run=adb_run, serial=None):
    target=(serial or os.environ.get("ANDROID_SERIAL") or "").strip() or None
    r=run(["devices"]);check(r.returncode==0,"ADB inventory unavailable")
    rows=[l.split() for l in r.stdout.splitlines() if l.strip() and not l.startswith("List of devices") and not l.startswith("* daemon")]
    devs=[row[0] for row in rows if len(row)==2 and row[1]=="device"]
    if target:
        matched=[s for s in devs if s.upper()==target.upper()]
        check(len(matched)==1,f"requested Android device {target} not attached/authorized")
        s=matched[0]
    else:
        check(len(devs)==1,"expected one authorized Android device (pass --serial or set ANDROID_SERIAL)")
        s=devs[0]
    check(re.fullmatch(r"[A-Za-z0-9_-]+",s),"invalid Android serial format")
    def shell(*a):
        return run(["-s",s,"shell",*a])
    def prop(key):
        r=shell("getprop",key);check(r.returncode==0,"read-only Android property failed");return r.stdout.strip()
    check(prop("ro.serialno").upper()==s.upper() and prop("ro.product.model")=="PLQ110" and
          prop("ro.board.platform")=="sun","device identity mismatch")
    slot=prop("ro.boot.slot_suffix"); completed=prop("sys.boot_completed")
    r=shell("bootctl","is-slot-bootable","1")
    current=bootable_result(r)
    return {"scope":"fresh USB read only","device":"PLQ110","slot":slot,"boot_completed":completed=="1",
            "android_release":prop("ro.build.version.release"),"b_bootable":current,
            "b_query":"confirmed" if current is not None else "unavailable or inconclusive",
            "efivars_exposed":shell("test","-d","/sys/firmware/efi/efivars").returncode==0}

def oem_observation(path, now=None, serial=None):
    """Consume a recent local observation, not an authority for installation."""
    import oem_slots
    check(not path.is_symlink() and path.is_file() and path.stat().st_size<=8192,"invalid OEM report")
    path=path.resolve()
    check(path.name=="report.json" and path.parent.parent==(OUT/"observations").resolve() and
          re.fullmatch(r"oem-slots-[a-zA-Z0-9_-]+",path.parent.name),"not an OEM observations report")
    r=json.loads(path.read_bytes())
    target=(serial or os.environ.get("ANDROID_SERIAL") or "").strip()
    expected_binding=hashlib.sha256(target.upper().encode()).hexdigest() if target else None
    check(r.get("kind")=="plq110-oem-slot-health-v1" and r.get("device")=="PLQ110"
          and (expected_binding is None or r.get("binding")==expected_binding) and r.get("android_a_restored") is True,
          "foreign device or Android A return not confirmed")
    check(r["factory"]=={"product":"sun","current-slot":"a","unlocked":"yes","is-userspace":"no"},
          "not the locked-in factory bootloader identity and active A")
    raw=r["raw"];check(set(raw)==set(oem_slots.QUERIES) and raw["slot-count"]=="2" and raw["has-slot:boot"]=="yes",
                       "missing fields or unsupported boot slot topology")
    states=oem_slots.classify(raw);check(states==r["slots"],"decoded slot states differ from the USB observations")
    now=now or datetime.datetime.now(datetime.timezone.utc)
    times=[datetime.datetime.fromisoformat(r[k]) for k in ("started_utc","sampled_utc","returned_utc")]
    check(all(t.tzinfo and t.utcoffset() is not None for t in times) and
          times[0]<=times[1]<=times[2]<=now and (now-times[1]).total_seconds()<=3600,
          "stale or inconsistent OEM sample; kept separate from live Android state")
    u=states["b"]["unbootable"]
    return {"scope":"original OEM Fastboot sample at stated time, not a trial boot",
            "sampled_utc":r["sampled_utc"],"slot":"_a","boot_completed":True,"slots":states,
            "b_bootable":None if u is None else not u,"android_a_restored":True}

def gates(saved, current, candidate, stock):
    blocks=[]
    if saved.get("b_unbootable"):blocks.append("archived GPT marks B unbootable; no reconciled newer B chain")
    if current.get("slot")!="_a" or not current.get("boot_completed"):blocks.append("current Android A recovery baseline not confirmed")
    if current.get("b_bootable") is False:blocks.append("current B slot explicitly marked unbootable")
    elif current.get("b_bootable") is not True:blocks.append("current B slot not confirmed bootable")
    if not stock:blocks.append("exact original rollback backup or its chain not verified")
    if not candidate:blocks.append("candidate is not verified against original B-slot chain")
    elif stock and candidate["sha256"]==stock["sha256"]:blocks.append("verified input is stock Android boot_b, not a menu image")
    blocks.append("no hardware-qualified persistent menu handoff and return path on this PLQ110")
    return blocks

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--candidate",type=Path,required=True)
    p.add_argument("--backup-dir",type=Path,default=None,help="Stock PLQ110 rollback backup directory (default: ACE6_BACKUP_DIR or ./ace6-backup)")
    p.add_argument("--serial",default=None,help="Target Android serial (default: ANDROID_SERIAL or sole attached PLQ110)")
    p.add_argument("--probe-android",action="store_true")
    p.add_argument("--oem-slot-report",type=Path,help="read a recent completed oem_slots.py report; no reboot")
    args=p.parse_args(argv)
    backup_dir=args.backup_dir or default_backup_dir()
    out={"checked_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"writes_to_device":False,"backup_dir":str(backup_dir)}
    saved={};current={};stock=None;candidate=None
    def operation(name,fn):
        try: result=fn()
        except (ValueError,OSError,KeyError,LookupError,struct.error,subprocess.SubprocessError,avb.AvbError) as exc:
            out[name]={"error":str(exc)};return None
        out[name]=result;return result
    n=operation("verified_backup_files",lambda:backups(backup_dir))
    saved=operation("archived_gpt",lambda:b_slot(backup_dir)) or {}
    if n:
        key=operation("binding",lambda:parent_chain(backup_dir).hex())
        if key:
            out["binding"]="verified boot child descriptor and parent signature"
            stock=operation("original_boot_b",lambda:verify_boot(backup_dir/"boot_b.img",bytes.fromhex(key)))
            if stock:
                candidate=operation("candidate",lambda:verify_boot(args.candidate,bytes.fromhex(key),stock["rollback_index"]))
    if args.probe_android:current=operation("android",lambda:live(serial=args.serial)) or {}
    if args.oem_slot_report:
        recent=operation("oem_fastboot",lambda:oem_observation(args.oem_slot_report, serial=args.serial))
        if recent:
            if not args.probe_android:
                current={k:recent[k] for k in ("slot","boot_completed","b_bootable")}
            elif current.get("slot")==recent["slot"] and current.get("boot_completed"):
                newer=current.get("b_bootable")
                if newer is not None and recent["b_bootable"] is not None and newer!=recent["b_bootable"]:
                    current={**current,"b_bootable":None}
                    out["slot_disagreement"]="Android and factory samples disagree; do not infer bootability"
                elif newer is None:current={**current,"b_bootable":recent["b_bootable"]}
    out["blockers"]=gates(saved,current,candidate,stock)
    out["decision"]="BLOCKED";print(json.dumps(out,ensure_ascii=False,indent=2))
    return 2

if __name__=="__main__":sys.exit(main())
