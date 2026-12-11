#!/usr/bin/env python3
"""Verify and restore into a new workspace only. No access to the network or the phone."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from layout import CORE, ENTRIES, FILES, HOST_BROTLI, PINS, REPOS, require, sha

HERE=Path(__file__).resolve().parent


def git(repo,*args):
    return subprocess.check_output(["git","-C",str(repo),*args],text=True).strip()


def checked(kit):
    kit=kit.resolve()
    p=kit/"kit.json"
    require(not p.is_symlink() and p.stat().st_size<=65536,"invalid inventory")
    m=json.loads(p.read_bytes())
    names={name for name,*_ in REPOS}
    files={*(f"repos/{n}.pack" for n in names),*("files/"+n for n in FILES),*ENTRIES}
    require(m.get("version")==1 and set(m["files"])==files and set(m["revisions"])==names,"unexpected kit contents")
    for n,oid in m["revisions"].items():
        require(re.fullmatch("[0-9a-f]{40}",oid) and PINS.get(n,oid)==oid,"unexpected revision "+n)
    for n,stat in m["files"].items():
        p=kit/n
        require(p.resolve()==kit/n and p.is_file() and type(stat["bytes"]) is int and
                0<stat["bytes"]<=256<<20 and p.stat().st_size==stat["bytes"] and sha(p)==stat["sha256"],
                "incomplete or changed file "+n)
    return m


def restore_pack(kit,name,oid,dest):
    require(not dest.is_symlink() and (not dest.exists() or not any(dest.iterdir())),"nonempty Git destination")
    dest.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(["git","-c","core.autocrlf=false","init","-q",str(dest)],check=True)
    git(dest,"config","core.autocrlf","false")
    if os.name=="nt":
        git(dest,"config","core.longpaths","true")
    with (kit/"repos"/(name+".pack")).open("rb") as stream:
        subprocess.run(["git","-C",str(dest),"index-pack","--stdin"],stdin=stream,stdout=subprocess.DEVNULL,check=True)
    (dest/".git/shallow").write_bytes((oid+"\n").encode("ascii"))
    git(dest,"-c","advice.detachedHead=false","checkout","-q","--detach",oid)
    require(git(dest,"rev-parse","HEAD")==oid,"snapshot mismatch")
    git(dest,"fsck","--connectivity-only","--no-reflogs")


def prepare(kit,target):
    m=checked(kit); revs=m["revisions"]
    require(not target.exists() and not target.is_symlink(),"existing workspace left unchanged; choose a new directory")
    target.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ace6-prepare-",dir=target.parent) as td:
        work=Path(td)/"workspace"; repos={}
        for n,rel,parent,link in REPOS:
            if parent:
                require(git(repos[parent],"rev-parse","HEAD:"+link)==revs[n],"gitlink differs for "+n)
            dest=work/rel; restore_pack(kit,n,revs[n],dest); repos[n]=dest
        require(git(repos["core"],"rev-parse","HEAD:"+HOST_BROTLI)==revs["brotli"],"BaseTools Brotli pin differs")
        restore_pack(kit,"brotli",revs["brotli"],work/CORE/HOST_BROTLI)
        git(work,"switch","-q","-c","codex/ace6-macos")
        for n in FILES:
            dst=work/n
            require(not dst.exists() and not dst.is_symlink(),"unexpected private input in source tree")
            dst.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(kit/"files"/n,dst)
            require(sha(dst)==m["files"]["files/"+n]["sha256"],"copy differs: "+n)
        require(not target.exists(),"destination appeared during restoration")
        work.rename(target)
    print("Restored",revs["project"],"to",target)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("check","prepare"))
    parser.add_argument("--workspace",type=Path)
    a=parser.parse_args()
    if a.action=="check":
        checked(HERE); print("All kit hashes and fixed paths match")
    else:
        if not a.workspace: parser.error("prepare needs a new --workspace")
        # Do not follow a symlink in the final component.
        os.umask(0o077)
        prepare(HERE,a.workspace.parent.resolve()/a.workspace.name)
