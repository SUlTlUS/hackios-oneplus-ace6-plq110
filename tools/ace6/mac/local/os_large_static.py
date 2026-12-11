"""Read the new ARM64 child and the finished firmware image. This never executes target instructions."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import os_ffs_review
import os_progress
from hardware import read_bounded
from layout import require


def audit(tag='osxlg'):
    require(tag in ('osxlg','osxen','osbsd','oscpua','osown','osbank','osview','osproof','osaux','osauxpe','osapfs','osufsp','osufsp2','osufsro','osufsro2','osufsro3','osufsro4','osufsro5','osufsro6','osufsro7'),'not a large GOP image')
    pin=os_progress.named_pin(tag);meta,_=os_progress.checked_pair(pin)
    package=os_progress.package(tag);manifest=package.inspect(tag)
    ffs=os_ffs_review.run(tag)
    p=pin.pair
    syms=read_bounded(p/'os-stage0.map',65536).decode()
    names=('PlqLargePhase','PlxLiveProbe','plq110_release_services','plq110_os_enter')
    names_at={}
    for name in names:
        hits=re.findall(r'\b'+name+r'\s+([0-9a-fA-F]{16})\s',syms)
        require(len(hits)==1,'missing or duplicated child symbol '+name)
        names_at[int(hits[0],16)]=name
    src=subprocess.check_output(['/usr/bin/xcrun','llvm-objdump','-d','--no-show-raw-insn',
                                 str(p/'os-stage0.efi')],text=True)
    order=[]
    for m in re.finditer(r'^\s*([a-f0-9]+):\s+(?:bl|b)\s+0x([a-f0-9]+) ',src,re.MULTILINE):
        target=int(m[2],16)
        if target in names_at:order.append([m[1],names_at[target]])
    require([item[1] for item in order]==[names[0],names[0],names[1],names[0],names[2],names[3]],
            'unexpected linked pre-exit diagnostic sequence')
    require(ffs['image_sha256']==manifest['sha256']['image'] and ffs['all_other_full_ffs_identical_to_rooted20b_and_osxa']
            and not manifest['physical_userland_attested'] and meta['kernel_sha256']==manifest['sha256']['kernel'],
            'different final image or firmware')
    return {'image_sha256':manifest['sha256']['image'],'bytes':manifest['bytes'],'child_sha256':meta['efi_sha256'],
            'kernel_sha256':meta['kernel_sha256'],'root_sha256':meta['root_sha256'],'linked_calls':order,
            'unchanged_firmware':manifest['unchanged'],'execution':'static disassembly only','device_access':False}


if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--tag',choices=('osxlg','osxen','osbsd','oscpua','osown','osbank','osview','osproof','osaux','osauxpe','osapfs','osufsp','osufsp2','osufsro','osufsro2','osufsro3','osufsro4','osufsro5','osufsro6','osufsro7'),default='osxlg')
    print(json.dumps(audit(p.parse_args().tag),indent=2))
