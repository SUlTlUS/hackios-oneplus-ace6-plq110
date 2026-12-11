"""Check the new, bootable rooted firmware's actual return to its C caller on the Mac."""
import argparse
import json
import os
from pathlib import Path
import struct

import rooted_loader as pair
import vm_return
import clock_vm_replay
from efi_vm_fixture import exercise_rooted
from efi_vm_return import state
from par_firmware import locations,section

PIN='bc6f47a20f901a552755b9d23ce4c540f037257353b34e4448574b0ab59a621e'


def inspect(candidate, reference):
    pair.require(pair.sha(candidate)==PIN and pair.sha(reference)==vm_return.EFI,'different compiled firmware')
    old,_=locations(reference,True)
    _,expected=locations(reference,False)
    layout,actual=locations(candidate,False)
    en,sects,(rva,code)=section(candidate)
    pair.require(en==0x2140 and old['entry']!=en and layout['save']==old['save'] and
            layout['ret']==old['ret'] and actual==expected,'save/stub instructions changed')
    pair.require(any(n=='.data' and flags&0x80000000 and not flags&0x20000000 and
            v<=layout['context']<=v+size-392 for n,v,size,flags,_ in sects),'incomplete saved frame')
    sites=[]
    for i,(op,) in enumerate(struct.iter_unpack('<I',code)):
        pc=rva+i*4
        if op>>26==0x25 and pc+4*((op&0x3ffffff)-((op>>25&1)<<26))==layout['save']:
            sites.append((pc,*struct.unpack_from('<2I',code,i*4)))
    pair.require(sites==[(0x5584,0x97ffee9f,0x34000340)],'actual C call or continuation changed')
    pair.require(candidate.count(pair.STAMP)==candidate.count(pair.DT_STAMP)==1,'unpaired EFI')
    return {**layout,'ctx_bytes':392}


def run(dest,seed=None):
    base=pair.BASE; known=pair.KNOWN
    raw=pair.checked(dest/'rooted-cp20.efi',PIN,2<<20)
    prior=base/'mac-build/par-firmware-6aeplwje/private.efi'
    layout=inspect(raw,pair.checked(prior,vm_return.EFI,2<<20))
    def observe(audit):
        before=state(audit.c)
        f=exercise_rooted(raw,layout,audit.c,audit.pages,audit.stub)
        pair.require(before==state(audit.c), 'historical kernel state changed')
        return f
    r=clock_vm_replay.replay(known/'mach.plq110.clock.bin',base/'private',
        known/'repeatable-cp14-cp16/bootstrap.json',known/'stage0-host.xnup',
        base/'mac-build/host-adt-ok-qqwm63bx/dt-root-0.bin',
        base/'observations/mac-cp10-clockcpu-ycx48nrk/round/usb/firmware.log',
        target=20,pram_efi=base/'xnu26-rootconfig/ace6-xnu26.efi',
        pram_log=base/'observations/mac-cp31-rootconfig-vlhmf2t3/round/usb/firmware.log',
        display_ptes=True,return_efi=prior,host_seed_case=seed,return_observer=observe)
    (vm_return.validate_seeded if seed else vm_return.validate)(r)
    f=r['paired_firmware_return'];v=f['valid']
    pair.require(v['c_landing_rva']=='0x5588' and v['saved_abi']==r['return_audit']['handoff']['abi'] and
        v['firmware_registers_and_stack_restored'] and v['verified_par_readback'] and
        all(not f[k]['fetched_c_landing'] for k in ('no_c_return','no_restored_context')) and
        f['timer_without_device']['rejected_by_timer_comparison'],'new fixture did not reach its own C caller')
    out=dict(firmware_sha256=PIN,kernel_sha256=pair.KERNEL,carrier_sha256=pair.CARRIER,
        baseline_firmware_sha256=vm_return.EFI,kernel_instructions=r['steps'],seed=seed or 'canonical',
        allocated_tables=r['pages_allocated'],returned_checkpoint=20,fixture=f,
        physical_device=False,apfs_mount_observed=False,pid1_observed=False)
    with (dest/('return-'+(seed or 'canonical')+'.json')).open('x') as p: json.dump(out,p,indent=2);p.write('\n')
    print(out['seed'],out['kernel_instructions'],v['c_landing_rva'])


if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path);p.add_argument('--seed',choices=('seed-a','seed-b'))
    o=p.parse_args();run(o.directory,o.seed)
