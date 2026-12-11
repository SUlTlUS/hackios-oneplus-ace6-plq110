#!/usr/bin/env python3
"""Assemble a private Mac workstation kit from committed tips and named, local evidence."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

from layout import ACE, ENTRIES, FILES, PINS, REPOS, require, sha

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
sys.path.insert(0,str(HERE.parent))
from pack import git, snapshot


def export(out):
    require(not out.exists(), "select an unused ZIP path")
    require(not git(ROOT,"status","--porcelain","--","tools/ace6","devices/ace6","docs/README.md"),
            "commit source and instructions before exporting")
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as td:
        temp=Path(td); blobs={}; revs={}; locations={}
        for name,rel,parent,link in REPOS:
            repo=ROOT/rel
            oid=git(repo,"rev-parse","HEAD")
            if parent:
                require(git(locations[parent],"rev-parse",f"{revs[parent]}:{link}")==oid,
                        "wrong nested checkout: "+name)
            if name in PINS:
                require(oid==PINS[name],"unexpected external revision "+name)
            snapshot(temp,name,repo,oid)
            blobs["repos/"+name+".pack"]=temp/(name+".pack")
            revs[name]=oid; locations[name]=repo
        for rel in FILES:
            p=ROOT/rel
            require(p.resolve()==ROOT/rel and p.is_file() and 0<p.stat().st_size<=48_000_000,
                    "missing, linked or oversized private input "+rel)
            blobs["files/"+rel]=p
        for name in ENTRIES:
            p=temp/name
            p.write_bytes(subprocess.check_output(["git","-C",str(ROOT),"show",f"HEAD:tools/ace6/mac/local/{name}"]))
            blobs[name]=p
        meta=temp/"kit.json"
        meta.write_bytes((json.dumps(dict(version=1,revisions=revs,
            files={n:dict(bytes=p.stat().st_size,sha256=sha(p)) for n,p in sorted(blobs.items())}),indent=2)+"\n").encode())
        blobs["kit.json"]=meta
        zpath=temp/"transfer.zip"
        with zipfile.ZipFile(zpath,"x",allowZip64=True) as z:
            for n,p in sorted(blobs.items()):
                z.write(p,"ace6-macos/"+n,compress_type=zipfile.ZIP_STORED if n.endswith(".pack") else zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(zpath) as z:
            require(z.testzip() is None,"ZIP readback failed")
        zpath.rename(out)
    print(out.name,out.stat().st_size,"SHA256",sha(out))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out",required=True,type=Path)
    export(p.parse_args().out.resolve())
