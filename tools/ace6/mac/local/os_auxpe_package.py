"""Bind the real dual-disk board matcher to exactly the same two APFS volumes used in batch 9/1."""
from dataclasses import replace
from pathlib import Path
from hashlib import sha256
import json
import os_aux_package as a
import os_auxpe_round as physical
from hardware import read_bounded
from layout import require

TAG='osauxpe'
DIR=Path('mac-build/rooted-cp20-lMF82VCj/os-auxpe-SHsh1qov')
PROFILE='8a5e18676a850fdb37d215f9bf1fc82c375f4f5c8598360830323cb9de6b3082'
HEAD='51f03db60cc7b95f8b31a3502ee06b90802ab0762ed4793a95e37278c2b45b03'
ROOT_HEAD='e952684431c1de8763c5fc5d319f5583078253cb1ba887d39918393a971848e5'
KERNEL='043c49d25780191e91f50c6cfaa9a87d4f8876b74c002926223c28c3704e31aa'
KREPORT=Path('mac-build/aux-board-mrn_5uwe/review.json')
KREVIEW='057d9f26d52d59182064bb02d0d9cd430ebec5ebf1ff0bc700383aa0618a2f50'
IMAGE_PIN='b2eeb22a8149a6bdec392d14c0b0dcdded7bb205981fab6f5d85ee94cfc61a4e'
ADMISSION='9b9d3c10953d4ee330bc2b3dd14e2d9858f09f5ad72f4e94b12f3a726a1a495c'
AUX=a.AUX
VREPORT=a.VREPORT

def pair_pin():
    require(all(a.gate.digest(x) for x in (PROFILE,HEAD,ROOT_HEAD,KERNEL,KREVIEW)),'new dual-disk board is not pinned')
    return replace(a.pair_pin(),pair=a.progress.old.D/DIR/'pair',profile_sha256=PROFILE,
                   launch_header_sha256=HEAD,root_header_sha256=ROOT_HEAD)

def check_kernel(pin,profile,prior):
    b=a.progress.old.D;r=a.reviews.sealed(b/KREPORT,KREVIEW)
    old=a.reviews.sealed(b/a.KREPORT,a.KREVIEW)
    disk=r['aux_disk'];expert=r['aux_board'];x=a.layout()
    require(r['sha256']==KERNEL==profile['kernel_sha256']==a.gate.sha((b/KREPORT).parent/'mach.plq110.bsd-panel.bin') and
            prior['kernel_sha256']==a.KERNEL==expert['previous_kernel_sha256']!=KERNEL and
            expert['kernel_sha256']==disk['kernel_sha256']==KERNEL and
            profile['aux_sha256']==prior['aux_sha256']==AUX and
            profile['root_sha256']==prior['root_sha256']==r['root_sha256']==old['root_sha256'] and
            profile['geometry']==prior['geometry'] and r['stage0_sha256']==old['stage0_sha256'] and
            r['geometry']==old['geometry'] and r['grant_commitment']==sha256(bytes.fromhex(profile['public_run_id'])).hexdigest()!=old['grant_commitment']
            and r['proof_display']['terminal_only'] and r['retained_code_signing_and_mount_checks'] and
            r['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            r['visible_completion_text']==old['visible_completion_text'] and not r['physical_claims'] and not r['guest_execution'],
            'changed original disks, physical geometry, fresh identity, or PID1 witness')
    require(expert['required_memory_map_keys']==['name','RAMDisk','RAMDisk1'] and expert['board_memory_map_children']==0 and
            expert['boot_args_copy_top_offset']==32 and expert['first_disk_pa']==hex(x['md0']) and expert['reserved_end']==hex(x['top']) and
            expert['compatible_unchanged'] and expert['panic_fallback_present'] and len(expert['compared_linked_functions'])==33 and
            expert['normal_superclass_dispatch']==['__ZN9IOService5probeEPS_Pi','__ZN16IOPlatformExpert5startEP9IOService'],
            'altered platform identity or missing geometry, superclass or panic validation')
    require(disk['first_available_pa']==hex(x['top']) and disk['properties']==['RAMDisk','RAMDisk1'] and
            disk['auto_minor_order']==[0,1] and disk['readonly_requires_mount_flag'] and
            not disk['raw_block_device_hardware_readonly'] and not expert['physical_claims'] and not expert['guest_execution'],
            'different RAM disk registration or physical claim')
    require(a.gate.sha((b/VREPORT).parent/'ace6-aux.apfs')==AUX and
            a.reviews.sealed(b/VREPORT,a.VREVIEW)['aux_init']['strict_codesign'],'different signed secondary init')
    a.check_tree(read_bounded(pin.pair/'os-stage0.tree',65536),
                 read_bounded(a.progress.PROOF_PIN.pair/'os-stage0.tree',65536),bytes.fromhex(profile['public_run_id']))
    return a.reviews.entry.check_transfer(pin,profile,prior,KERNEL)

def verified(base):
    return a.verify_image(base,TAG,2,'ace6-os-aux-platform-v1',a.IMAGE_PIN,KERNEL,IMAGE_PIN,ADMISSION)
