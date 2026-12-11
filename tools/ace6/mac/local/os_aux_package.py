"""Offline admission for the PLQ110's unmodified stage0 and its own auxiliary APFS volume."""
from hashlib import sha256
from pathlib import Path
import json
import struct

import os_bsd_review as reviews
import os_proof_package as previous
import os_large_round as packed
import os_progress as progress
import os_round as gate
from hardware import read_bounded
from layout import require
from aux_kernel import layout
import os_tree

TAG='osaux'
DIR=Path('mac-build/rooted-cp20-lMF82VCj/os-aux-VyTiZxbR')
PROFILE='e1ca320aa4c0c7148d49396fde8f391627197f726addc6f43d1983796e52eb0b'
HEAD='51f03db60cc7b95f8b31a3502ee06b90802ab0762ed4793a95e37278c2b45b03'
ROOT_HEAD='933439a7a65d7fb7e3f5476e17d43a68f07528140af3e4dc6a5324675d5e5c54'
KERNEL='edf7b649fcc2f039797a1f99d7b3983af43acd6f165d477dfe3b9416341cc5a8'
KREVIEW='5640b1e1fccded97633227e46a7d2d2aee193848c72cb8d6840c4ee3807795bf'
KREPORT=Path('mac-build/aux-disk-w5cabf49/review.json')
VREPORT=Path('mac-build/aux-stage2-lpMEH7lp/candidate/review.json')
VREVIEW='417a2ac11f775c6feb7c22d6474c9223bef9a9be5beacf1773752664d3085a8c'
AUX='4d296462cefd6373f932ecd2f194a8c73ad24750ee46847257d0196fed244183'
IMAGE_PIN='434016ffffe2f84394b1e89c3309d3f549c350f948fa73aaf092d723ec009583'
ADMISSION='eaaa84985acc142d7b3f56f9cbdc64864fa5837de0d00ff63581c4952fee0907'

def pair_pin():
    b=progress.old.D
    require(all(gate.digest(x) for x in (PROFILE,HEAD,ROOT_HEAD,AUX,KERNEL,KREVIEW,VREVIEW)),'dual-disk inputs not pinned')
    return progress.PairPin(b/DIR/'pair',PROFILE,HEAD,ROOT_HEAD,progress.PROOF_PIN.core_tag,progress.PROOF_PIN.core_sha256)

def check_tree(raw,prior,run):
    tree=os_tree.decode(raw);old=os_tree.decode(prior)
    def child(n,name):
        hits=[p for p in n[1] if p[0]['name']==name.encode()+b'\0']
        require(len(hits)==1,'ambiguous node '+name)
        return hits[0]
    c=child(tree,'chosen');m=child(c,'memory-map')[0];pc=child(old,'chosen')[0]
    x=layout()
    require(m=={'name':b'memory-map\0','RAMDisk':struct.pack('<QQ',x['md0'],x['md0_size']),
             'RAMDisk1':struct.pack('<QQ',x['md1'],x['md1_size'])} and
             'boot-ramdmg-size' not in c[0] and c[0]['plq110-run-id']==run!=pc['plq110-run-id']
             and len(c[0]['random-seed'])==64 and c[0]['random-seed']!=pc['random-seed'],
             'wrong disk ranges or stale board identity')
    del m['RAMDisk1']
    for key in ('plq110-run-id','random-seed'):c[0][key]=pc[key]
    require(tree==old,'existing board description or first RAM disk changed')

def check_kernel(pin,profile,prior):
    base=progress.old.D;x=layout()
    r=reviews.sealed(base/KREPORT,KREVIEW)
    v=reviews.sealed(base/VREPORT,VREVIEW)
    kpath=(base/KREPORT).parent/'mach.plq110.bsd-panel.bin'
    require(gate.sha(kpath)==r['sha256']==profile['kernel_sha256']==KERNEL and
            prior['kernel_sha256']==previous.KERNEL!=KERNEL and profile['aux_sha256']==AUX!=profile['root_sha256'] and
            r['stage0_sha256']=='bb3b04389e487dce789078fa4752a8321fdef99cfef9c3d75d0965e4e2b66c0d' and
            r['root_sha256']==profile['root_sha256']==prior['root_sha256']==packed.APFS and
            r['grant_commitment']==sha256(bytes.fromhex(profile['public_run_id'])).hexdigest() and
            r['geometry']['top']==hex(x['top']) and r['geometry']['md1']==hex(x['md1']) and
            r['aux_disk'] and r['retained_code_signing_and_mount_checks'] and not r['physical_claims'] and
            not r['guest_execution'] and not r['device_access'] and r['proof_display']['terminal_only'] and
            r['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            r['visible_completion_text']==['PLQ110 <16 hex>','APFS MD0 PID1 EL0 OPEN'],
            'unreviewed kernel, disk or existing PID1 witness')
    a=r['aux_disk']
    require(a['kernel_sha256']==KERNEL and a['previous_kernel_sha256']==previous.KERNEL and
            a['properties']==['RAMDisk','RAMDisk1'] and a['auto_minor_order']==[0,1] and
            a['userspace_mount_device']=='/dev/md1' and a['root_mount_device']=='md0' and
            a['first_available_pa']==hex(x['top']) and a['two_initial_table_pas']==[hex(x['top']),hex(x['top']+4096)] and
            a['readonly_requires_mount_flag'] and not a['raw_block_device_hardware_readonly'] and
            not a['physical_claims'] and not a['guest_execution'] and not a['device_access'],
            'unreviewed memory disk, page allocation or VFS path')
    require(gate.sha((base/VREPORT).parent/'ace6-aux.apfs')==v['sha256']==AUX and
            v['original_md0_sha256']==packed.APFS and v['identical_cold_builds']==2 and v['bytes']==4<<20 and
            v['root_owned_entries']['/sbin/init']=='0o100555' and v['root_owned_entries']['/etc/plq110-ram.conf']=='0o100444' and
            v['aux_init']['standalone_arm64_unixthread'] and v['aux_init']['strict_codesign'] and not v['aux_init']['entitlements']
            and v['same_bytes_with_sevenzip'] and not v['guest_execution'] and not v['full_apple_system_or_services'],
            'auxiliary volume differs from the two reviewed builds')
    g={k:int(v,16) for k,v in profile['geometry'].items()}
    require((g['root'],g['dt'],g['ba'],g['md1'],g['top'])==
            (x['md0'],x['dt'],x['boot_args'],x['md1'],x['top']),'different EFI and XNU geometries')
    check_tree(read_bounded(pin.pair/'os-stage0.tree',65536),
               read_bounded(progress.PROOF_PIN.pair/'os-stage0.tree',65536),bytes.fromhex(profile['public_run_id']))
    return reviews.entry.check_transfer(pin,profile,prior,KERNEL)

def verified(base):
    return verify_image(base,TAG,1,'ace6-os-aux-apfs-v1',previous.IMAGE_PIN,KERNEL,IMAGE_PIN,ADMISSION)

def verify_image(base,tag,slot,schema,prior_image,kernel,image_pin,admission,*,original_volume_aux=None,batch=9):
    require(batch==9 or (tag=='osufsp' and batch==10 and slot==1 and schema=='ace6-os-ufs-probe-v1') or
            (tag=='osufsp2' and batch==10 and slot==2 and schema=='ace6-os-ufs-probe-v2') or
            (tag=='osufsro' and batch==10 and slot==3 and schema=='ace6-os-ufs-ro-v1') or
            (tag=='osufsro2' and batch==11 and slot==1 and schema=='ace6-os-ufs-ro-v2') or
            (tag=='osufsro3' and batch==11 and slot==2 and schema=='ace6-os-ufs-ro-v3') or
            (tag=='osufsro4' and batch==11 and slot==3 and schema=='ace6-os-ufs-ro-v4') or
            (tag=='osufsro5' and batch==12 and slot==1 and schema=='ace6-os-ufs-ro-v5') or
            (tag=='osufsro6' and batch==12 and slot==2 and schema=='ace6-os-ufs-ro-v6') or
            (tag=='osufsro7' and batch==12 and slot==3 and schema=='ace6-os-ufs-ro-v7'),'wrong batch')
    require(original_volume_aux is None or
            ((tag=='osapfs' and slot==3 and schema=='ace6-os-original-apfs-read-v1') or
             (tag=='osufsro7' and batch==12 and slot==3 and schema=='ace6-os-ufs-ro-v7'))
            and gate.digest(original_volume_aux) and original_volume_aux!=AUX,'wrong original volume profile')
    aux=AUX if original_volume_aux is None else original_volume_aux
    require(base==progress.old.D and all(gate.digest(x) for x in (image_pin,admission)),'final image/admission not pinned')
    p=progress.package(tag);m=p.inspect(tag);d=base/('os-image-'+tag)
    image=d/p.IMAGE;record=gate.checked_json(d/'static-admission.json',16384,admission)
    require(m==gate.checked_json(d/'manifest.json',16384) and record['manifest_sha256']==gate.sha(d/'manifest.json') and
            record['image_sha256']==m['sha256']['image']==gate.sha(image)==image_pin and
            record['schema']==schema and (record['batch'],record['slot'],record['profile'])==(batch,slot,tag) and
            record['previous_image_sha256']==prior_image and record['kernel_sha256']==m['sha256']['kernel']==kernel and
            record['root_sha256']==m['sha256']['apfs']==packed.APFS and record['aux_sha256']==m['sha256']['aux_apfs']==aux and
            record['static_only'] and not record['physical_md1_mount_proven'] and not record['secondary_init_exec_proven'] and
            not m['physical_userland_attested'] and not m['usb_result_protocol'],'wrong auxiliary package or evidence scope')
    require(set(record['evidence'])=={'kernel','volume','child','firmware','static','carrier'},'missing artifact checks')
    for name,it in record['evidence'].items():
        rel=Path(it['path']);require(not rel.is_absolute() and '..' not in rel.parts and rel.parts[0]=='mac-build','unexpected evidence path')
        gate.checked_json(base/rel,65536,it['sha256'])
    packed.packed_members(image,m['sha256'],kernel_sha=kernel,aux_sha=aux)
    return image,image_pin
