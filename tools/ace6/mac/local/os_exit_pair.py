"""Rebuild a nonreturning one-CPU OS and add post-ready diagnostics in private host directories."""
import argparse
import json
import os
from pathlib import Path
import shutil

import os_board_loader as board
import os_exit_trace as trace
import os_loader as osload
from hardware import read_bounded
from layout import require

KERNEL=board.KERNEL.parent.parent/'board-progress-uc5mg0ac/mach.plq110.board-progress.bin'
KERNEL_SHA='4b176aeb09b8188caccf72905f8ac8064f508ade80d6007b4fc0ac052af76592'
SLOT_PA=0x9035467f0


def rebuild(prior,inputs,out):
    trusted=osload.pair.BASE/'mac-build'
    require(out==out.resolve(strict=True) and trusted in out.parents and not any(out.iterdir()),'fresh private output required')
    base,detached,paired=(out/n for n in ('base','diagnostic','pair'))
    for path in (base,detached):path.mkdir(mode=0o700)
    before=osload.build_linked(prior,inputs,base,kernel_path=KERNEL,kernel_sha=KERNEL_SHA,root_pa=board.ROOT_PA,slot_pa=SLOT_PA)
    before_hash=trace.st.sha(base/'profile.json')
    new=trace.build_child(base,detached,profile_sha256=before_hash)
    paired.mkdir(mode=0o700)
    for name in ('os-stage0.xnup','os-stage0.tree'):
        # Both carriers are immutable inputs. Linking avoids a second full file.
        os.link(base/name,paired/name)
    shutil.copytree(detached/'child-source',paired/'source')
    for suffix in ('efi','map','obj'):
        shutil.copyfile(detached/('exit-child.'+suffix),paired/('os-stage0.'+suffix))
    after=dict(before,efi_sha256=trace.hashb(new))
    require(after['efi_sha256']!=before['efi_sha256'] and trace.st.sha(paired/'os-stage0.xnup')==after['carrier_sha256']
            and trace.st.sha(paired/'os-stage0.tree')==after['tree_sha256'],'unexpected traced pair')
    for name in ('early-loader-contract.h','ram-root-profile.h'):
        loc=Path('source/devices/ace6')/name
        require(read_bounded(base/loc,16384)==read_bounded(paired/loc,16384),'changed loader/root contract')
    (paired/'profile.json').write_text(json.dumps(after,indent=2)+'\n')
    return {"source_profile_sha256":before_hash,"profile_sha256":trace.st.sha(paired/'profile.json'),
            "kernel_sha256":KERNEL_SHA,"efi_sha256":after['efi_sha256'],"carrier_sha256":after['carrier_sha256'],
            "tree_sha256":after['tree_sha256'],"slot_pa":hex(SLOT_PA),"root_pa":hex(board.ROOT_PA),
            "root_sha256":after['root_sha256'],"device_access":False}


if __name__=='__main__':
    q=argparse.ArgumentParser(description=__doc__)
    for n in ('prior','inputs','out'):q.add_argument(n,type=Path)
    a=q.parse_args();os.umask(0o077)
    print(json.dumps(rebuild(a.prior,a.inputs,a.out),indent=2))
