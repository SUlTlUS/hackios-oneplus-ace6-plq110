"""Inspect a private PLQ110 XNUP with the pinned Mac stage0 volume, without touching a device."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from board import REFERENCE
from c_checkpoint import KERNEL
from hardware import read_bounded
from sources import verify_reference
from stage0_volume import ROOT_SHA


def inspect(path):
    verify_reference()
    blob=read_bounded(path,49_000_000)
    if blob[:4]!=b"XNUP" or struct.unpack_from("<I",blob,4)[0]!=len(blob)-8: raise ValueError("invalid XNUP")
    members={}; at=8; done=False
    while at+24<=len(blob):
        name,n,r=struct.unpack_from("<16sII",blob,at);at+=24
        if not any(name):
            done=r==n==0 and at==len(blob)
            break
        key=name.rstrip(b"\0").decode("ascii")
        if key in members or r or not n or at+n>len(blob) or name!=key.encode().ljust(16,b"\0"):
            raise ValueError("unexpected XNUP entry")
        members[key]=memoryview(blob)[at:at+n];at+=(n+15)&~15
    if not done or set(members)!={"kernel","ramdisk","checkpoint","cmdline"}: raise ValueError("invalid XNUP inventory")
    sha=lambda x:hashlib.sha256(x).hexdigest()
    root=members["ramdisk"]
    if (sha(members["kernel"])!=KERNEL or sha(root)!=ROOT_SHA or len(root)!=4<<20 or
            bytes(members["checkpoint"])!=b"1\0" or bytes(members["cmdline"])!=b"cpus=1 bootcpu=0 -v\0"):
        raise ValueError("kernel, stage0 or boot arguments differ")
    fnv=0xcbf29ce484222325
    for v in root: fnv=(fnv^v)*0x100000001b3&0xffffffffffffffff
    original=json.loads((REFERENCE/"ram-root-profile.json").read_bytes())
    profile=dict(original,root_sha256=ROOT_SHA,root_fnv1a64=hex(fnv))
    with tempfile.TemporaryDirectory() as td:
        folder=Path(td);script=folder/"validate-early-payload.py"
        script.write_bytes((REFERENCE/script.name).read_bytes())
        (folder/"ram-root-profile.json").write_text(json.dumps(profile))
        subprocess.run([sys.executable,str(script),str(path.resolve()),"--ram-root","--launch-checkpoint","0"],
                       check=True,stdout=subprocess.DEVNULL)
    return dict(sha256=sha(blob),bytes=len(blob),members={k:sha(v) for k,v in members.items()},
                host_profile=profile,upstream_root_matches=(original["root_sha256"]==ROOT_SHA),
                fallback_checkpoint=1,has_efi=False,device_boot=False,cleared_for_boot=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("payload",type=Path)
    print(json.dumps(inspect(ap.parse_args().payload),indent=2))
