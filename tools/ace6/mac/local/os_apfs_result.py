"""Verify the owner's four-OK report, the corresponding image and the original Android A recovery."""
import json
import re
from hashlib import sha256
import zlib

import os_apfs_package as package
import os_apfs_round as physical
import os_round as gate
from layout import require

CLOSURE='005dafea90244a0c0b5476f7c024b36ab3fde0d6efbf713bcf812b51094029cb'
ROUND='315390055f9f02d0f9e878ab7bb810ff11132c3b18cc414cdd522f2006e5a9a0'
OWNER='95fc3fa953a9c2a6b86471c668e72b32f62101f6d4fe0616da9b1d6d3f476eeb'
RECOVERY='366f841444bba1f7fafb9b34735bba238eaad2e579c7edf16c972902fdc02b2f'
LINES=['APPLE 23G90 APFS MOUNT RO NOEXEC OK','APPLE LAUNCHD SHA256 OK','APPLE DYLD SHA256 OK',
       'APPLE 23G90 RO LAUNCHD DYLD SHA256 OK']


def verify(base):
    image,pin=package.verified(base)
    obs=base/'observations';rd=gate.claimed_round(obs,pin)
    slot=gate.checked_json(gate.batch_slot(obs,3,batch=9))
    require(slot==dict(batch=9,slot=3,profile=package.TAG,round=rd.name,image_sha256=pin),'incorrect slot assignment')
    closed=gate.checked_json(obs/'.normal-os-batch09-closed.json',16384,CLOSURE)
    run=gate.checked_json(rd/'round-manifest.json',8192,ROUND)
    r=gate.checked_json(rd/'independent-recovery.json',8192,RECOVERY)
    owner=gate.checked_json(rd/'owner-apple-lines.json',8192,OWNER)
    vol=package.a.reviews.sealed(base/package.VREPORT,package.VREVIEW)
    raw=gate.private_bytes(rd/'stock-fastboot-response.bin',4096);before,after=gate.boot_change(rd)
    require(before==physical.previous_recovery(base) and before!=after and (r['model'],r['platform'],r['original_android_slot'])==('PLQ110','sun','a')
            and closed['closed'] and (closed['batch'],closed['submissions'],closed['remaining'])==(9,3,0) and
            r['image_sha256']==owner['image_sha256']==run['image_sha256']==pin and
            r['submissions']==run['submissions']==1 and r['android_boot_completed'] and r['original_bound_device'] and
            r['changed_boot_id_verified'] and r['no_partition_commands'] and r['no_slot_commands'] and
            r['extra_factory_reboot_commands']==closed['extra_reboots']==0 and
            all(re.search(part+rb'[^\n]*OKAY',raw,re.I) for part in (b'Sending',b'Booting')) and
            'FAILED' not in raw.decode(errors='replace').upper() and (len(raw),sha256(raw).hexdigest(),f'{zlib.crc32(raw)&0xffffffff:08x}')==
            (r['stock_raw_bytes'],r['stock_raw_sha256'],r['stock_raw_crc32']),'transport, slot or USB evidence differs')
    require(owner['owner_report']=='4 行 APPLE 都显示 OK' and owner['evidence_kind']=='owner-transcription-summary' and
            owner['expected_program_sequence']==LINES and owner['expected_program_sequence'][-1]==vol['success_line'] and
            owner['project_init_sha256']==vol['aux_init']['sha256'] and package.KERNEL==owner['kernel_sha256'] and
            not any(owner[k] for k in ('owner_transcribed_each_line','photo_supplied','per_run_code_reported','apple_code_executed',
                                       'services_started','springboard_seen','full_system_volume_available')) and
            closed['userland']==run['userland'] and closed['userland']['four_program_lines_reported_ok'] and
            run['owner_record']==dict(path='owner-apple-lines.json',sha256=OWNER),'different screen evidence or scope')
    return dict(image_sha256=pin,kernel_sha256=package.KERNEL,evidence='owner-transcription-summary',owner_report=owner['owner_report'],
                photo_supplied=False,individual_lines_transcribed=False,original_os_mount=vol['mountpoint'],
                source_blocks=vol['source']['present_count'],os_nx_uuid=vol['expected_os_nx_uuid'],mount_flags=vol['mount_flags'],
                project_process_read_files=vol['expected_files'],apple_launchd_executed=False,complete_ios_booted=False,
                original_android_a_elapsed_seconds=r['elapsed_original_android_a'],no_partition_or_slot_change=True,
                batch_closed=True,additional_boots=0)


if __name__=='__main__':print(json.dumps(verify(gate.BASE),indent=2,ensure_ascii=False))
