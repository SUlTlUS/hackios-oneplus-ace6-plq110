"""Bind the real Apple APFS working set, its read-only native driver and the stock RAM carrier."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import apple_boot_inputs as apple
import apple_source_blocks as source
import os_aux_package as a
import os_auxpe_package as passed
from hardware import read_bounded
from layout import require

TAG='osapfs'
DIR=Path('mac-build/rooted-cp20-lMF82VCj/os-apfs-HB8vwgFF')
PROFILE='e1b495c0e7d2d7e800a78cf0f0df9f0b9c72d1ca5ec027b705cac5118ee757d0'
ROOT_HEAD='370a2d8fcdf4eed88ee3f7fb7feb42674715594ad49b941d94134c91da1192c6'
KERNEL='8292abfc7556510c007fbffa9741d39900f8f430486bd4dfff83ae4744fa85a5'
KREPORT=Path('mac-build/apple-block-board-q9ps7d0f/review.json')
KREVIEW='1cdea66f950d8a4e7801edfafcab77dd91f8845432f99237675eed9b993c52c1'
VREPORT=Path('mac-build/apple-stage2-iIiQMduD/release/review.json')
VREVIEW='0e640f2b9b99135a7ab60e73ccf1ada1edbdde8e57ba67b40bb45b6478acc451'
DESCRIPTOR='8414a10fd0ba0c3bb2a2eaaf26601a34044d61f674a58e1ad99717b0019672a1'
SREPORT=Path('mac-build/apple-blocks-gdi6mIcu/source-blocks.json')
SREVIEW='5ad8dd539b7ca228cbe802a79a9adf1734874240555f1fb7994cf25c62cb7348'
PACK='6f3ad30878ab7facff7d1a7dc1a6be98d82401620e021807ce24ea644ea3c28f'
AUX='4c33431e8b177aba47464f20b5fe4e70ec061cd39fc058e5d82026ab520e3b89'
IMAGE_PIN='a8871fd55647fb50b9deaba493088411256d09e2bec04ded7c42424d398660c2'
ADMISSION='4a3e5d13300b45e6c5256ca0249014d3e33ff56fb5d5c399aef6083153187138'


def pair_pin():
    return replace(passed.pair_pin(),pair=a.progress.old.D/DIR/'pair',profile_sha256=PROFILE,root_header_sha256=ROOT_HEAD)


def check_kernel(pin,profile,prior):
    base=a.progress.old.D
    old=a.reviews.sealed(base/passed.KREPORT,passed.KREVIEW);r=a.reviews.sealed(base/KREPORT,KREVIEW)
    v=a.reviews.sealed(base/VREPORT,VREVIEW);s=a.reviews.sealed(base/SREPORT,SREVIEW)
    d=a.reviews.sealed(base/VREPORT.parent/'kernel-inputs.json',DESCRIPTOR)
    b=r['apple_blocks'];ds=b['source'];expected={p:dict(bytes=t[0],sha256=t[1]) for p,t in apple.FILES.items()}
    require(profile['kernel_sha256']==r['sha256']==b['kernel_sha256']==KERNEL==
            a.gate.sha(base/KREPORT.parent/'mach.plq110.bsd-panel.bin') and
            prior['kernel_sha256']==b['previous_kernel_sha256']==passed.KERNEL!=KERNEL and
            profile['geometry']==prior['geometry'] and r['geometry']==old['geometry'] and
            profile['root_sha256']==prior['root_sha256']==old['root_sha256']==r['root_sha256']==v['md0_sha256'] and
            r['stage0_sha256']==old['stage0_sha256'] and
            r['grant_commitment']==sha256(bytes.fromhex(profile['public_run_id'])).hexdigest()!=old['grant_commitment'] and
            prior['aux_sha256']==passed.AUX!=AUX==profile['aux_sha256']==v['sha256']==ds['md1_sha256']==d['md1_sha256'] and
            d['file_path']==ds['file_path']==v['block_file']['path']=='/etc/ios-root.blocks' and
            d['offset']==ds['offset']==v['block_file']['offset_bytes']==372736 and
            ds['pack_sha256']==d['pack_sha256']==v['block_file']['sha256']==s['sha256']==PACK and
            ds['present']==s['present_blocks']==v['source']['present_count']==340 and
            ds['source_sha256']==v['source']['source_sha256']==s['source_sha256']==source.DIGEST and
            ds['logical_bytes']==s['source_bytes']==source.SIZE and ds['length']==s['bytes']==v['block_file']['length_bytes']
            and v['source']['each_block_matches_verified_os'] and v['block_file']['single_plain_extent']
            and v['expected_files']==expected and v['aux_init']['strict_codesign'] and v['identical_cold_builds']==2 and
            b['block_node']==v['mount_device']=='/dev/osroot0' and v['mount_flags']==29 and
            v['mountpoint']=='/annibale/ios' and v['expected_os_nx_uuid']=='e28e7fb5863c4a96a2dc079fa23c1c46' and
            b['node_mode']=='0400' and b['sealed_md1_snapshot'] and b['missing_block_errno']=='EIO' and
            not b['partial_data_on_missing'] and not b['raw_character_node'] and not b['apple_exec_added'] and
            not r['physical_claims'] and not v['apple_executables_run'] and not s['complete_store'] and
            r['retained_code_signing_and_mount_checks'] and r['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            r['proof_display']['terminal_only'] and r['aux_disk']['auto_minor_order']==[0,1] and
            r['aux_board']['compatible_unchanged'] and r['aux_board']['panic_fallback_present'],
            'wrong Apple source, storage identity, boot geometry or native policy')
    md=read_bounded(base/VREPORT.parent/v['image'],4<<20)
    payload=read_bounded(base/SREPORT.parent/'ios-root.blocks',2<<20)
    require(len(md)==4<<20 and sha256(md).hexdigest()==AUX and
            len(payload)==ds['length'] and sha256(payload).hexdigest()==PACK and md[d['offset']:d['offset']+len(payload)]==payload and
            all(next(t['sha256'] for t in s['pack_read_commands'] if t['command']==['cat',p])==v['expected_files'][p]['sha256']
                for p in apple.FILES),'different on-image APFS file or file digest')
    a.check_tree(read_bounded(pin.pair/'os-stage0.tree',65536),read_bounded(a.progress.PROOF_PIN.pair/'os-stage0.tree',65536),
                 bytes.fromhex(profile['public_run_id']))
    return a.reviews.entry.check_transfer(pin,profile,prior,KERNEL)


def verified(base):
    image,digest=a.verify_image(base,TAG,3,'ace6-os-original-apfs-read-v1',passed.IMAGE_PIN,KERNEL,IMAGE_PIN,ADMISSION,
                                original_volume_aux=AUX)
    record=a.gate.checked_json(image.parent/'static-admission.json',16384,ADMISSION)
    require(record['source_digest']==source.DIGEST and record['source_working_set_sha256']==PACK and
            record['complete_source']==record['apple_exec_observed']==record['physical_original_files_observed']==False and
            (record['evidence']['kernel']['sha256'],record['evidence']['volume']['sha256'])==(KREVIEW,VREVIEW),
            'incorrect source projection or physical claim')
    return image,digest
