"""Check the actual camera record, normal project init, two packed RAM disks and stock Android recovery."""
from hashlib import sha256
import json
import re
import zlib
import os_aux_package as first
import os_auxpe_package as fixed
import os_round as gate
import os_auxpe_round as Op
from layout import require

PHOTO='6109e29479e434b40af353975d71b6d8ceabe8b60252ccc0b776cdc8c02702bb'
TRANSCRIPT='a9452762f59e605066ecd23778d42714f6ed94e67a66500c91bddf7925484f9b'
RECOVERY='fc33cdbfb37a83a6a89c738b46bbe44bab640cd22ed3ef4d4e9d55772e38d510'

def verify(base):
    _,pin=fixed.verified(base);obs=base/'observations';d=gate.claimed_round(obs,pin)
    saved=gate.checked_json(gate.batch_slot(obs,2,batch=9))
    require(saved==dict(batch=9,slot=2,profile=fixed.TAG,round=d.name,image_sha256=pin),'different physical slot')
    before,after=gate.boot_change(d);require(before!=after and before==gate.boot_change(gate.claimed_round(obs,first.IMAGE_PIN))[1],
                                             'non-contiguous physical transport')
    r=gate.checked_json(d/'independent-recovery.json',8192,RECOVERY)
    raw=gate.private_bytes(d/'stock-fastboot-response.bin',4096)
    require((r['model'],r['platform'],r['original_android_slot'],r['submissions'],r['extra_factory_reboot_commands'])==
            ('PLQ110','sun','a',1,0) and all(r[k] for k in ('original_bound_device','authorized_adb','android_boot_completed',
            'changed_boot_id_verified','no_partition_commands','no_slot_commands')) and sha256(raw).hexdigest()==r['stock_raw_sha256'] and
            f'{zlib.crc32(raw)&0xffffffff:08x}'==r['stock_raw_crc32'] and
            all(re.search(i+rb'[^\n]*OKAY',raw,re.I) for i in (b'Sending',b'Booting')),'different board or stock evidence')
    picture=gate.private_bytes(d/'owner-stage2-original.jpg',1<<20);t=gate.checked_json(d/'owner-stage2-result.json',8192,TRANSCRIPT)
    require(t['photo_sha256']==sha256(picture).hexdigest()==PHOTO and t['photo_bytes']==len(picture)==862633 and
            t['image_sha256']==r['image_sha256']==pin and t['lines']==[
              '=== init: process 1, started as /annibale/sbin/init ===',
              'init: /annibale APFS reports source /dev/disk1s1',
              'PLQ110 AUX INIT PID1 MD1 RO FILE OK',
              'init: no system image or service backend is configured; halting'],'different camera photo or its actual ordinary output')
    v=first.reviews.sealed(base/first.VREPORT,first.VREVIEW)
    require(v['runtime_success_string']==t['lines'][2] and v['sha256']==first.AUX and
            v['aux_init']['strict_codesign'] and v['original_md0_sha256']==first.packed.APFS and
            not v['full_apple_system_or_services'] and not t['original_apple_launchd_observed'],'unexpected executable identity')
    return dict(real_project_stage2_init_pid1=True,real_md1_mounted_readonly_at='/annibale',
                auxiliary_configuration_contents_verified_from_EL0=True,planned_halt_visible=True,
                auxiliary_init_sha256=v['aux_init']['sha256'],photo_sha256=PHOTO,
                original_android_a_completed_seconds=r['elapsed_original_android_a'],photo_code_claimed=False,
                apple_launchd_executed=False,springboard_observed=False,no_flash_or_slot_change=True)

if __name__=='__main__':
    print(json.dumps(verify(gate.BASE),indent=2))
