#!/usr/bin/env python3
"""Export only the checked-in port, kernel and reference tips for a local Mac."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCES = {"project": "", "kernel": "hackios-xnu-kernel", "reference": "devices/ace6/reference"}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args]).decode("ascii").strip()


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1<<20), b""):
            h.update(block)
    return h.hexdigest()


def snapshot(stage, name, repo, oid):
    # Only one existing commit and its tree. No remotes, reflogs, working tree,
    # earlier history, personal Git configuration or build products are copied.
    with tempfile.TemporaryDirectory(dir=stage) as tmp:
        subprocess.run(["git", "init", "--quiet", "--bare", tmp], check=True)
        subprocess.run(["git", "-C", tmp, "fetch", "--quiet", "--depth=1", "--no-tags",
                        "--no-write-fetch-head", repo.resolve().as_uri(), oid], check=True)
        if git(tmp,"rev-list","--count",oid)!="1":
            raise ValueError("snapshot has additional ancestry")
        with (stage/(name+".pack")).open("xb") as f:
            subprocess.run(["git","-C",tmp,"pack-objects","--stdout","--revs","--delta-base-offset","--quiet"],
                           input=(oid+"\n").encode("ascii"), stdout=f, check=True)
    (stage/(name+".rev")).write_bytes((oid+"\n").encode("ascii"))


def build(out):
    tip = git(ROOT,"rev-parse","HEAD")
    if git(ROOT,"status","--porcelain","--untracked-files=normal","--","tools/ace6","devices/ace6","README.md"):
        raise ValueError("commit port sources and Mac instructions before exporting")
    out.parent.mkdir(parents=True,exist_ok=True)
    if out.exists():
        raise ValueError("select a new archive path")
    with tempfile.TemporaryDirectory(dir=out.parent) as d:
        stage=Path(d)
        for name,rel in SOURCES.items():
            oid=git(ROOT,"rev-parse",f"{tip}:{rel}") if rel else tip
            if git(ROOT/rel,"rev-parse","HEAD")!=oid:
                raise ValueError(f"{name} differs from the selected gitlink")
            snapshot(stage,name,ROOT/rel,oid)
        for name in ("start.sh","build.sh","README.md","HANDOFF.md"):
            data=subprocess.check_output(["git","-C",str(ROOT),"show",f"{tip}:tools/ace6/mac/{name}"])
            (stage/name).write_bytes(data)
        files=sorted(p for p in stage.iterdir() if p.is_file())
        sums=stage/"SHA256SUMS"
        sums.write_bytes("".join(f"{sha(p)}  {p.name}\n" for p in files).encode("ascii"))
        packed=stage/"transfer.zip"
        with zipfile.ZipFile(packed,"x") as z:
            for p in files+[sums]:
                z.write(p,"ace6-mac/"+p.name,compress_type=zipfile.ZIP_STORED)
        packed.rename(out)
    print(f"{out.name}  {out.stat().st_size} bytes  SHA256 {sha(out)}")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out",type=Path,required=True)
    try:
        build(p.parse_args().out.resolve())
    except (OSError,ValueError,subprocess.SubprocessError) as e:
        p.exit(1,f"pack: {e}\n")
