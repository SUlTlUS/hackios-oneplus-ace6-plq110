"""Fresh batch 7 PLQ110 BSD/EL0 attempt. Verify a closed batch before any USB access."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import stat

import os_entry_round as entry
import os_round as gate
from layout import require

PROFILE='osbsd'
BATCH,SLOT=7,1
IMAGE='os-image-osbsd/ace6-os-stage0.img'
IMAGE_PIN='b38e76b2897372161bdee19075af7e0b139db95b4aa9124d0d04d5da7f8c7fc5'
KERNEL_PIN='17a26ef180837ec046de42c2296e7c729b60833dcc0f7c6e76bd0d46fe0e6741'
REVIEW_PIN='3b55606e9b37ab0cd34cfc8e6c07c7ba0f1ce42646e1249963e2076b957b3209'
CLOSED='5b45615298549319b0047ac43990fb225011bedda1782b77db3efc6f556732cf'
LAST_RECOVERY='1295262064fdf8ebc8c5923863e98d8c1aea96170358bcd8ca3321ad78ad475b'
LAST_SCREEN='574243aed11884278f53beaeaf27774b30f85f6f817e2bc0230b109e4e06281f'


def previous_recovery(obs):
    before_xnu=entry.previous_recovery(obs)
    d=gate.claimed_round(obs,entry.IMAGE_PIN);before,after=gate.boot_change(d)
    require(before==before_xnu,'hardware boot IDs are not continuous at the end of batch 6')
    closed=gate.checked_json(obs/'.normal-os-batch06-closed.json',32768,CLOSED)
    require(closed['schema']=='ace6-normal-os-closed-batch-v1' and closed['batch']==6 and closed['closed'] is True and
            closed['submissions']==3 and closed['extra_reboots']==0 and closed['no_partition_commands'] and
            closed['original_android_a_after_each'] and closed['continuous_changed_boot_ids'] and
            closed['owner_confirmed_xnu_native_vm_and_display'] and not closed['bsd_root_or_userland_proven'],
            'batch 6 is incomplete or has an inconsistent outcome')
    expected=[(1,'osxtr',gate.TRACE_PIN),(2,'osxlg',entry.large.IMAGE_PIN),(3,'osxen',entry.IMAGE_PIN)]
    require([(r['slot'],r['profile'],r['image_sha256']) for r in closed['slots']]==expected,'incorrect batch 6 claim list')
    for row in closed['slots']:
        i=row['slot'];old=gate.claimed_round(obs,row['image_sha256']);slot=gate.batch_slot(obs,i,batch=6)
        actual=gate.checked_json(slot);require(actual==dict(batch=6,slot=i,profile=row['profile'],image_sha256=row['image_sha256'],round=old.name),
                'archived slot disagreement')
        for name,digest in row['receipt_sha256'].items():
            p=obs/name;rel=Path(name)
            require(not rel.is_absolute() and '..' not in rel.parts and p.parent in (obs,old) and rel.as_posix()==name and
                    sha256(gate.private_bytes(p,16384)).hexdigest()==digest,'a closed-batch claim or physical receipt changed')
    ind=gate.checked_json(d/'independent-recovery.json',pin=LAST_RECOVERY);screen=gate.checked_json(d/'owner-screen-native.json',pin=LAST_SCREEN)
    require((ind['batch'],ind['batch_slot'],ind['model'],ind['platform'],ind['original_android_slot'],ind['submissions'],
            ind['extra_factory_reboot_commands'])==(6,3,'PLQ110','sun','a',1,0) and ind['image_sha256']==entry.IMAGE_PIN and
            all(ind[k] is True for k in ('original_bound_device','authorized_adb','android_boot_completed','changed_boot_id_verified',
            'no_partition_commands','physical_xnu_entry','native_vm_and_display_proven')) and
            (screen['observed_white'],screen['observed_green'])==(2,3) and screen['physical_xnu_entry'] and screen['arm_init_reached'] and
            screen['native_ttbr_switched_and_display_mapping_read_back'] and not screen['bsd_root_mount_confirmed'] and not screen['pid1_or_el0_confirmed'],
            'missing physical XNU witness or original A recovery')
    return after


def prepared(base,output):
    pins=(IMAGE_PIN,KERNEL_PIN,REVIEW_PIN)
    require(all(gate.digest(k) for k in pins) and len(set(pins))==len(pins) and
            not any(k in (gate.PIN,gate.PROGRESS_PIN,gate.TRACE_PIN,entry.large.IMAGE_PIN,entry.IMAGE_PIN,
                          entry.large.KERNEL,entry.KERNEL_PIN,entry.large.APFS) for k in pins),
            'no fixed osbsd image, new kernel and static admission are registered')
    require((BATCH,SLOT,gate.MAX_BATCH_SLOTS)==(7,1,3),'invalid first slot in the new batch')
    obs=base/'observations';require(base.is_absolute() and base.resolve()==base and obs.resolve()==obs and obs.is_dir() and
            stat.S_IMODE(obs.stat().st_mode)==0o700,'observations must be private')
    require(output.parent==obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}',output.name) and
            not os.path.lexists(output),'use a new private observation directory')
    for p in [obs/('.normal-os-'+IMAGE_PIN+'.claimed'),*(gate.batch_slot(obs,i,batch=7) for i in (1,2,3))]:
        if os.path.lexists(p):raise FileExistsError('osbsd image or new batch slot is spent')
    image=base/IMAGE;require(image.resolve(strict=True)==image and image.is_file() and
            0<image.stat().st_size<=16<<20 and gate.sha(image)==IMAGE_PIN,'wrong named osbsd image')
    review=gate.checked_json(image.parent/'static-admission.json',16384,pin=REVIEW_PIN);prior=previous_recovery(obs)
    manifest_path=image.parent/'manifest.json';manifest=gate.checked_json(manifest_path,8192)
    require(review['schema']=='ace6-os-static-admission-v1' and (review['profile'],review['batch'],review['slot'])==(PROFILE,BATCH,SLOT) and
            review['image_sha256']==manifest['sha256']['image']==IMAGE_PIN and review['previous_image_sha256']==entry.IMAGE_PIN and
            review['manifest_sha256']==gate.sha(manifest_path) and review['kernel_sha256']==KERNEL_PIN and review['root_sha256']==entry.large.APFS and
            all(review[k] is True for k in ('static_only','normal_single_cpu_irq_bsd_path','el0_evidence_separate_from_kernel','no_efi_calls_after_exit')) and
            manifest['abi']==5 and manifest['selector']==0x31534f36 and manifest['fallback_checkpoint']==1 and
            manifest['usb_result_protocol'] is False and manifest['physical_userland_attested'] is False,
            'admission does not bind normal single-CPU BSD, separate EL0 evidence and the original root')
    entry.large.packed_members(image,manifest['sha256'],kernel_sha=KERNEL_PIN)
    return image,obs,IMAGE_PIN,prior


def one(output,*,run=gate.device.cmd,wait=gate.device.until):
    return gate._operate(output,profile=PROFILE,run=run,wait=wait)


if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path)
    p.add_argument('--check-only',action='store_true',help='verify the static package and the closed physical batch without USB')
    args=p.parse_args();out=args.out.absolute()
    if args.check_only:prepared(gate.BASE,out);print('Static osbsd admission and closed batch with physical XNU and original A verified.')
    else:one(out);print('Original Android A returned. Check the separately observed physical OS stage.')
