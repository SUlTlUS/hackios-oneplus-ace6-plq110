"""Pair the native CPU0 PLQ110 platform expert with a fresh normal OS child."""
import argparse
import os
from pathlib import Path
import os_loader as base
from layout import require

KERNEL=base.pair.BASE/'mac-build/board-expert-kt2_u0wz/mach.plq110.board-os.bin'
KERNEL_SHA='94e79871b41b126c2f73594681de2033a5484c305bcf4ecee9d939944586f045'
ROOT_PA=0x905940000
SLOT_PA=0x9035457f0


def new_inputs(where):
    require(where.is_dir() and where.resolve()==where and not any(where.iterdir()),'fresh private input directory required')
    run=os.urandom(8);seed=os.urandom(64)
    for name,data in [('run-id.bin',run),('tree-entropy.bin',seed),('os-tree.bin',base.make(ROOT_PA,run,seed))]:
        with (where/name).open('xb') as f:f.write(data)


def build(prior,inputs,out):
    return base.build_linked(prior,inputs,out,kernel_path=KERNEL,kernel_sha=KERNEL_SHA,
                             root_pa=ROOT_PA,slot_pa=SLOT_PA)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('prior','inputs','output'):p.add_argument(n,type=Path)
    p.add_argument('--new-inputs',action='store_true')
    a=p.parse_args();os.umask(0o077)
    if a.new_inputs:new_inputs(a.inputs)
    result=build(a.prior,a.inputs,a.output)
    print(result['efi_sha256'],result['carrier_sha256'])
