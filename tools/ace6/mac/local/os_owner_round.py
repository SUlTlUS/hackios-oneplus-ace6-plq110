"""Batch seven, third and final single-use slot. Prior evidence checks are offline and read-only."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import zlib

import os_cpu_round as previous
import os_progress
import os_round as gate
from layout import require

BATCH,SLOT,PROFILE=7,3,'osown'
IMAGE='os-image-osown/ace6-os-stage0.img'
# Independent acceptance of the final, fixed batch-seven image.
IMAGE_PIN='7a17d4cc38b759b925df956282697863c6e40ede6a9f9511cab96575b4138710'
SCREEN_PIN='01b3917f5e1af4ab62313ad6b696e917c24e18001faf418ec28a300d51a377a1'
RECOVERY_PIN='6ec2f1db372c1ff180a855543467060c1fe1a9445f778447720099bcd6e78fde'
STOCK_PIN='3b3c47669c06959a16f817bd05c581ee586180c4931c6b5512ba04af17d56c64'
RAW_PIN='14b10f8dd5c651cf94a27710c943276a1b630ab956820c41275f146acb379e85'
OPERATOR_PIN='919a82927fa6cb7049f8b118e3f67e94a837b866af557c1b5b2776a67c33c5f2'
BOOT_RECORD_PINS=('61bb83461835ac226e95041ea59a9491f82f927daf278f921ac39cff8afa759e',
                  'ce759ab284c53b75cfe1ac6edcdf64af996774681189f8529c07b32a1db1e360')
SLOT_ONE_RECOVERY='a00f4844ca8c38991fd4f6aa464f4efdcf55a94df86fa01e5ae7457e913e56ba'


def yes(v,names):return all(v.get(k) is True for k in names)

def screen(r,expected):
    """Keep the single label typo verbatim. The sixteen challenge digits must match exactly."""
    require(type(expected) is str and re.fullmatch(r'[0-9a-f]{16}',expected) and
            type(r.get('owner_verbatim')) is str and len(r['owner_verbatim'])<64,'invalid physical readout')
    parsed=re.fullmatch(r'([0-9a-fA-F]{16}) (GIC OWMERS)',r['owner_verbatim'])
    require(parsed and parsed[1].lower()==expected and parsed[2]==r.get('label_as_reported') and
       (r.get('schema'),r.get('profile'),r.get('batch'),r.get('slot'),r.get('image_sha256'))==
       ('ace6-normal-os-owner-readout-v1',previous.PROFILE,BATCH,2,previous.IMAGE_PIN) and
       r.get('provenance')=='owner transcribed the running phone screen' and r.get('display_label')=='GIC OWNERS' and
       r.get('nonce_nibbles_equal')==16 and yes(r,('nonce_complete_match','gic_ownership_call_about_to_run')) and
       r.get('all_ownership_checks_passed') is False and r.get('root_or_el0_proven') is False,
       'previous physical label or complete challenge does not match the deployed kernel')


def stock(s,raw):
    crc=f'{zlib.crc32(raw)&0xffffffff:08x}';sha=hashlib.sha256(raw).hexdigest()
    require(sha==s.get('raw_sha256')==RAW_PIN and len(raw)==s.get('raw_bytes') and crc==s.get('raw_crc32') and
       (s.get('image_sha256'),s.get('batch'),s.get('slot'),s.get('original_qualified_slot'))==(previous.IMAGE_PIN,BATCH,2,'a') and
       yes(s,('sending_okay','booting_okay','independently_read_original_raw_response')) and s.get('physical_userland_proof') is False and
       b'FAILED' not in raw.upper() and all(len(re.findall(w+rb'[^\n]*OKAY',raw,re.I))==1 for w in (b'Sending',b'Booting')),
       'previous raw single stock RAM submission is unverified')


def original_a(r,operator,s):
    require((r.get('batch'),r.get('batch_slot'),r.get('model'),r.get('platform'),r.get('original_android_slot'),
             r.get('image_sha256'),r.get('submissions'),r.get('extra_factory_reboot_commands'),r.get('supervisor_exit'))==
            (BATCH,2,'PLQ110','sun','a',previous.IMAGE_PIN,1,0,0) and r.get('physical_panel_stage')=='GIC OWNERS' and
            r.get('physical_evidence_file')=='owner-screen-gic-owners.json' and
            (r.get('stock_raw_bytes'),r.get('stock_raw_crc32'))==(s['raw_bytes'],s['raw_crc32']) and
            yes(r,('original_bound_device','authorized_adb','android_boot_completed','changed_boot_id_verified',
                   'no_partition_commands','physical_root_or_el0_not_inferred_from_recovery')),
            'the independent original Android A recovery is incomplete')
    require((operator.get('batch'),operator.get('slot'),operator.get('image_sha256'),operator.get('submissions'))==
            (BATCH,2,previous.IMAGE_PIN,1) and yes(operator,('acknowledged','stock_raw_saved','returned_to_original_android_a','no_partition_command')) and
            operator.get('physical_stage0_proof') is False,'the independent and operator return reports disagree')


def previous_recovery(base):
    """Return the recovered OS boot-ID digest only to the common identity gate. Never display it."""
    obs=base/'observations';previous.static(base);old=previous.old_readout(obs)
    old_before,old_after=gate.boot_change(old)
    require(old_before==previous.previous.previous_recovery(obs),'discontinuous hardware history before batch seven')
    v=gate.checked_json(old/'post-timeout-original-a.json',4096,SLOT_ONE_RECOVERY)
    require((v['profile'],v['image_sha256'],v['model'],v['platform'],v['original_android_slot'],v['submissions'],v['extra_factory_reboot_commands'])==
            (previous.previous.PROFILE,previous.previous.IMAGE_PIN,'PLQ110','sun','a',1,0) and
            yes(v,('authorized_adb','original_bound_device','android_boot_completed','changed_boot_id_verified','read_only_queries','no_partition_commands')),
            'slot one original A return not proven')
    d=gate.claimed_round(obs,previous.IMAGE_PIN)
    require(gate.checked_json(gate.batch_slot(obs,2,batch=BATCH))==dict(batch=BATCH,slot=2,profile=previous.PROFILE,
            image_sha256=previous.IMAGE_PIN,round=d.name),'slot two did not claim its own image')
    for name,digest in zip(('boot-id-before.json','boot-id-after.json'),BOOT_RECORD_PINS):
        gate.checked_json(d/name,4096,digest)
    before,after=gate.boot_change(d);require(before==old_after,'slot two Android boot IDs are not continuous')
    s=gate.checked_json(d/'independent-stock.json',4096,STOCK_PIN);stock(s,gate.private_bytes(d/'stock-fastboot-response.bin',8192))
    profile,_=os_progress.checked_pair(os_progress.CPU_PIN)
    require(profile['kernel_sha256']==previous.reviewed.KERNEL,'different CPU startup witness')
    screen(gate.checked_json(d/'owner-screen-gic-owners.json',4096,SCREEN_PIN),profile['public_run_id'])
    original_a(gate.checked_json(d/'independent-recovery.json',4096,RECOVERY_PIN),gate.checked_json(d/'recovery.json',4096,OPERATOR_PIN),s)
    return after


def static(base):
    require(isinstance(base,Path) and base.is_absolute() and base.resolve(strict=True)==base,'canonical private workspace required')
    require(gate.digest(IMAGE_PIN) and IMAGE_PIN not in (previous.IMAGE_PIN,previous.previous.IMAGE_PIN,
            previous.previous.entry.IMAGE_PIN,previous.previous.entry.large.IMAGE_PIN,gate.TRACE_PIN,previous.reviewed.KERNEL),
            'final packed osown image has not been pinned')
    from os_owner_package import verified
    image,pin=verified(base)
    require(image==base/IMAGE and image.resolve(strict=True)==image and 0<image.stat().st_size<=16<<20 and
            pin==IMAGE_PIN and gate.sha(image)==IMAGE_PIN,'different independently verified final package')
    return image,pin


def available(obs,pin):
    require(gate.digest(pin),'invalid image digest')
    for q in (gate.batch_slot(obs,SLOT,batch=BATCH),obs/('.normal-os-'+pin+'.claimed'),obs/'.normal-os-batch07-closed.json'):
        if os.path.lexists(q):raise FileExistsError('the final slot or its reviewed image is already spent')


def prepared(base,output):
    require((BATCH,SLOT,gate.MAX_BATCH_SLOTS)==(7,3,3),'wrong final batch slot')
    obs=base/'observations'
    require(base.is_absolute() and base.resolve(strict=True)==base and obs.resolve(strict=True)==obs and
            obs.is_dir() and stat.S_IMODE(obs.stat().st_mode)==0o700 and obs.stat().st_uid==os.getuid(),'nonprivate observation root')
    require(output.parent==obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}',output.name) and
            not os.path.lexists(output),'a new private observation directory is required')
    image,pin=static(base)
    available(obs,pin)
    return image,obs,pin,previous_recovery(base)


def main():
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('static','check','boot'))
    p.add_argument('--out',type=Path);a=p.parse_args()
    if a.action=='static':
        static(gate.BASE);previous_recovery(gate.BASE);print('Verified the fixed package, earlier screen and original Android A recovery.');return
    require(a.out is not None,'a new --out is required');output=a.out.absolute()
    if a.action=='check':prepared(gate.BASE,output);print('Verified the final batch slot without a device command.');return
    gate._operate(output,profile=PROFILE,run=gate.device.cmd,wait=gate.device.until)

if __name__=='__main__':main()
