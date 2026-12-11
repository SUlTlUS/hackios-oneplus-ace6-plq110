#!/usr/bin/env python3
"""Make the RAM-only first-process test volume. No phone or Apple system files are used."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

from board import ROOT
from sources import digest

RELEASE_SHA = "6e640687d41e47375c0d59ca9acf88ab4fc57027972e91c0d16a0646963ea82f"
BOOT_SHA = "85e1fd16b48e6eef1947329ef7d3f8252e6b7c632a7b726ce7e2cb062843cfb3"
STAGE0_SHA = "bb3b04389e487dce789078fa4752a8321fdef99cfef9c3d75d0965e4e2b66c0d"
ROOT_SHA = "83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb"
MEMBER = "hackios-k90-v0.2.6/payload/flashboot.apfs"
MODE = b"040755\t0\t0\tsbin\n040755\t0\t0\tannibale\n040755\t0\t0\tdev\n100755\t0\t0\tsbin/launchd\n"


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def first_process(seven, image):
    buf = subprocess.run([seven,"x","-so",str(image),"sbin/launchd"],check=True,stdout=subprocess.PIPE).stdout
    check(len(buf) == 34912 and hashlib.sha256(buf).hexdigest() == STAGE0_SHA,"unexpected static stage0")
    check(b"/dev/md1\0" in buf and b"stage0: cannot mount /dev/md1 on /annibale" in buf,"stage0 contract differs")
    return buf


def build(release, out):
    check(not out.exists(),"select a new private output directory")
    check(release.is_file() and release.stat().st_size <= 32<<20 and digest(release) == RELEASE_SHA,
          "wrong K90 reference archive")
    seven = shutil.which("7z") or shutil.which("7zz")
    check(seven is not None,"a 7-Zip build with APFS support is required")
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        tmp = Path(td)
        ref = tmp/"flashboot.apfs"
        with tarfile.open(release,"r|gz") as archive:
            for item in archive:
                if item.name == MEMBER:
                    check(item.isfile() and item.size == 4194304,"unexpected release boot volume")
                    with archive.extractfile(item) as stream:
                        ref.write_bytes(stream.read(item.size+1))
                    break
        check(ref.is_file() and digest(ref) == BOOT_SHA,"missing reference volume")
        exe = first_process(seven,ref)
        root = tmp/"root"
        for folder in ("sbin","annibale","dev"):
            (root/folder).mkdir(parents=True)
        # mkapfs takes the root inode mode from the staging tree. The reference
        # volume uses 040777 here; the enclosing temporary directory is private.
        root.chmod(0o777)
        (root/"sbin/launchd").write_bytes(exe)
        meta = tmp/"mode.tsv"
        meta.write_bytes(MODE)
        stage = tmp/"result"
        stage.mkdir()
        image = stage/"ace6-stage0.apfs"
        subprocess.run([sys.executable,str(ROOT/"hackios-xnu-userland/tools/apfs/mkapfs.py"),
                        "--blocks","1024","--time","1683900000","-o",str(image),
                        "PLQ110Boot="+str(root)+",manifest="+str(meta)],check=True)
        check(image.stat().st_size == 4194304 and first_process(seven,image) == exe,"APFS round trip failed")
        root_digest = digest(image)
        check(root_digest == ROOT_SHA, "stage0 volume differs from the verified reference")
        record = dict(root_bytes=image.stat().st_size,root_sha256=root_digest,first_program="/sbin/launchd",
                      first_program_implementation="project stage0",first_program_sha256=STAGE0_SHA,
                      rootdev="md0",includes_apple_launchd=False,includes_aux_disk=False,hardware_boot_tested=False)
        (stage/"manifest.json").write_text(json.dumps(record,indent=2)+"\n",encoding="utf-8")
        stage.rename(out)
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(build(args.release,args.out),indent=2))
    except (ValueError,OSError,subprocess.CalledProcessError) as error:
        parser.exit(1,str(error)+"\n")
