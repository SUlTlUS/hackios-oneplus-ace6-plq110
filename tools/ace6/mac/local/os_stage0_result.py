"""Check the two complementary physical PID1 observations. No ADB, fastboot or guest execution."""
import hashlib
import hmac
import json
import re
import zlib

import os_proof_package as package
import os_proof_round as final
import os_progress as cfg
import os_round as gate
from layout import require

PHOTO='58deace80f53d068c6388cd01bbe3aaab068109fdfadcb96d75c3f033d347951'
VIEW='57d48d50b6d5c2c074f7778c3c81015468a85bdbcd07200c4e0af42e0c1d96ae'
FINAL={'owner-color-readout.json':'8eb6026c9cdd56d6f652fef1cc3c5dcaea089c252e63e2557da7052beff75560',
       'independent-recovery.json':'2c0bd84f84996f000b2cbcdfe04446d7ea94a006ed20fed3100791661cf18cb2',
       'independent-stock.json':'27f354defdff200dadbb205fc314df17c11101cc9713b8f2038cd69260f8df35',
       'recovery.json':'8335cf07bc345c17b263098d447996278a6de3b70b8bae7bed68fc50898a9f75'}


def verify(base):
    obs=base/'observations'
    _,pin=final.static(base)
    previous=final.previous_recovery(base)
    earlier=gate.claimed_round(obs,final.view.IMAGE_PIN)
    photo=gate.checked_json(earlier/'physical-project-stage0.json',8192,VIEW)
    require(gate.sha(earlier/'owner-original.jpg')==photo['original_photo_sha256']==PHOTO and
            photo['actual_signed_project_pid1_output_observed'] and photo['apfs_md0_and_first_el0_open_observed_by_native_panel'] and
            photo['all_readable_positions_match'] and photo['unreadable_one_based_positions']==[4] and
            not photo['all_sixteen_characters_physically_resolved'] and not photo['missing_digit_inferred'],
            'wrong previous physical photo or substituted optical identity')
    # The two physical attempts, their screen evidence and their boot IDs stay separate.
    d=gate.claimed_round(obs,pin);slot=gate.checked_json(gate.batch_slot(obs,3,batch=8),2048)
    require(slot==dict(batch=8,slot=3,profile=package.TAG,image_sha256=pin,round=d.name) and
            gate.boot_change(d)[0]==previous, 'different physical attempt or original Android device boot')
    data={n:gate.checked_json(d/n,8192,h) for n,h in FINAL.items()}
    scr=data['owner-color-readout.json'];rec=data['independent-recovery.json'];stock=data['independent-stock.json']
    raw=gate.private_bytes(d/'stock-fastboot-response.bin',8192)
    require(stock['image_sha256']==rec['image_sha256']==data['recovery.json']['image_sha256']==pin and
            stock['sending_okay'] and stock['booting_okay'] and stock['raw_sha256']==hashlib.sha256(raw).hexdigest() and
            stock['raw_crc32']==f'{zlib.crc32(raw)&0xffffffff:08x}' and
            b'FAILED' not in raw.upper() and all(re.search(w+rb'[^\n]*OKAY',raw,re.I) for w in (b'Sending',b'Booting')) and
            (rec['model'],rec['platform'],rec['original_android_slot'],rec['submissions'],rec['extra_factory_reboot_commands'])==
            ('PLQ110','sun','a',1,0) and all(rec[n] for n in ('android_boot_completed','changed_boot_id_verified','original_bound_device','authorized_adb','no_partition_commands')),
            'one named RAM image and return to the original Android A are required')
    seen=re.fullmatch(r'([0-9a-fA-F]{16}) 彩条没拍完重启了',scr['owner_verbatim'])
    profile=cfg.checked_pair(cfg.PROOF_PIN)[0]
    require(seen and scr['full_id_matches'] and hmac.compare_digest(bytes.fromhex(seen[1]),bytes.fromhex(profile['public_run_id'])) and
            scr['owner_reported_color_bands_and_restart'] and not scr['photo_received_for_this_attempt'] and
            not scr['second_line_transcribed_verbatim'] and not scr['optical_crc_decoded_from_photo'],'final owner readout incomplete')
    audit=gate.checked_json(base/package.REPORT,32768,package.REPORT_SHA)
    require(audit['proof_display']['terminal_only'] and audit['proof_display']['published_el0']==audit['addresses']['published_el0'] and
            audit['retained_code_signing_and_mount_checks'] and audit['visible_completion_text']==['PLQ110 <16 hex>','APFS MD0 PID1 EL0 OPEN'] and
            not audit['first_open_return_verified'] and not audit['physical_claims'],'color output lacks the independent process witness')
    return dict(physical_project_pid1_el0_verified=True,root='APFS md0 read-only',initial_console_open_entry_seen=True,
                photographed_stage0_secondary_mount_error=True,secondary_md1_mount_succeeded=False,
                console_open_return_value_observed=False,apple_launchd_or_graphical_session_observed=False,
                prior_photo_id_readable=15,prior_photo_id_unresolved_position=4,repeat_owner_id_matches=16,
                repeat_owner_reported_terminal_only_color_bands=True,repeat_photo_or_optical_crc_observed=False,
                original_android_a_recovered=True,no_flash_or_slot_change=True)


if __name__=='__main__':
    print(json.dumps(verify(gate.BASE),indent=2))
