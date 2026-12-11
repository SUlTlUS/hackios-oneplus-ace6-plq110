"""Batch 7 slot 2. Keep the two physical IRQ readings verbatim and require original Android A."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import zlib

import os_bsd_round as previous
import os_cpu_review as reviewed
import os_progress
import os_round as gate
from layout import require

BATCH,SLOT,PROFILE=7,2,'oscpua'
IMAGE='os-image-oscpua/ace6-os-stage0.img'
IMAGE_PIN='5d70fcd67867a6b58cd24d0065d97eb80880eea4f618779604bf1c038d7cb134'
ADMISSION='e2ac010e8050dd0584b3a015149cfd0554b89da03cb7e25ce896af0edc11f447'
FIRST='7096ee57896cde85072ec354b15c6ba36b08e1e7fe76434c6872179f50068ca4'
FOLLOWUP='b141024ce29057b54d04906d7f76f5751ce9bb0f214ccf1f6075ac7f9a3aaf55'
STOCK='184aa22c53e0989cd070ab53a3e271e10a4428a4ea7c84d6610096380af5f547'


def static(base):
    image=base/IMAGE
    require(image.resolve(strict=True)==image and 0<image.stat().st_size<=16<<20 and gate.sha(image)==IMAGE_PIN,'different candidate')
    r=gate.checked_json(image.parent/'static-admission.json',8192,ADMISSION)
    m=gate.checked_json(image.parent/'manifest.json',8192)
    require((r['batch'],r['slot'],r['profile'])==(BATCH,SLOT,PROFILE) and
            r['schema']=='ace6-normal-os-cpu-review-v1' and r['image_sha256']==m['sha256']['image']==IMAGE_PIN and
            r['kernel_sha256']==m['sha256']['kernel']==reviewed.KERNEL and r['root_sha256']==m['sha256']['apfs']==previous.entry.large.APFS and
            r['previous_image_sha256']==previous.IMAGE_PIN and r['manifest_sha256']==gate.sha(image.parent/'manifest.json') and
            r['static_only'] and r['independent_el0_witness_unchanged'] and not r['physical_userland_proof'] and
            not m['physical_userland_attested'] and not m['usb_result_protocol'] and m['abi']==5 and m['selector']==0x31534f36,
            'different kernel, root, evidence contract or OS selector')
    require(set(r['evidence'])=={'static','firmware','child','build','cpu'},'missing native, firmware or package evidence')
    for item in r['evidence'].values():
        rel=Path(item['path']);require(not rel.is_absolute() and '..' not in rel.parts and rel.parts[0]=='mac-build','unexpected evidence path')
        gate.checked_json(base/rel,32768,item['sha256'])
    previous.entry.large.packed_members(image,m['sha256'],kernel_sha=reviewed.KERNEL)
    return image


def old_readout(obs):
    d=gate.claimed_round(obs,previous.IMAGE_PIN)
    require(gate.checked_json(gate.batch_slot(obs,1,batch=7))==
            dict(batch=7,slot=1,profile='osbsd',image_sha256=previous.IMAGE_PIN,round=d.name),'previous attempt not reserved')
    st=gate.checked_json(d/'independent-stock.json',4096,STOCK);raw=gate.private_bytes(d/'stock-fastboot-response.bin',8192)
    require(st['sending_okay'] and st['booting_okay'] and len(raw)==st['raw_bytes'] and
            f'{zlib.crc32(raw)&0xffffffff:08x}'==st['raw_crc32'] and
            all(re.search(x+rb'[^\n]*OKAY',raw,re.I) for x in (b'Sending',b'Booting')),'stock response mismatch')
    a=gate.checked_json(d/'owner-screen-irq-first.json',4096,FIRST)
    b=gate.checked_json(d/'owner-screen-irq-followup.json',4096,FOLLOWUP)
    expected=os_progress.checked_pair(os_progress.BSD_PIN)[0]['public_run_id'].lower()
    word,subtitle=a['owner_verbatim'].lower().split(None,1);correction=b['owner_verbatim'].lower()
    require(subtitle=='irq return' and len(word)==16 and word[:15]==expected[:15] and word!=expected and
            len(correction)==17 and correction.startswith(word) and correction[-1]==expected[-1] and
            not a['nonce_exact'] and not b['full_literal_exact'] and not a['pid1_el0_proven'] and not b['pid1_el0_proven'],
            'both original readings must remain independently recorded; they do not attest PID1')
    return d


def recover_once(base,run=gate.device.cmd):
    """Read-only. Make no assumption about the cause of the late Android reboot."""
    obs=base/'observations';d=old_readout(obs);binding=gate.checked_json(base/'mac-transfer/macos-device-binding.json',65536)
    _,boot=gate.device.identity(binding,run);after=hashlib.sha256(boot.encode('ascii')).hexdigest()
    before=gate.checked_json(d/'boot-id-before.json')
    require(before['sha256']!=after and before['observed_unix_seconds']<time.time(),'old or inconsistent boot')
    p=d/'boot-id-after.json'
    if not p.exists():gate.reserve(p,json.dumps(dict(sha256=after,observed_unix_seconds=time.time(),changed_from_before=True),indent=2)+'\n')
    require(gate.boot_change(d)==(before['sha256'],after),'matched device boot changed again')
    r=d/'post-timeout-original-a.json'
    v=dict(model='PLQ110',platform='sun',original_android_slot='a',authorized_adb=True,original_bound_device=True,
           android_boot_completed=True,changed_boot_id_verified=True,read_only_queries=True,submissions=1,
           extra_factory_reboot_commands=0,no_partition_commands=True,profile='osbsd',image_sha256=previous.IMAGE_PIN)
    if not r.exists():gate.reserve(r,json.dumps(v,indent=2)+'\n')
    require(gate.checked_json(r)==v,'late original A receipt changed')
    return after


def prepared(base,output):
    image=static(base);obs=base/'observations'
    require(base.resolve()==base and obs.resolve()==obs and stat.S_IMODE(obs.stat().st_mode)==0o700 and
            output.parent==obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}',output.name) and
            not os.path.lexists(output),'new private observation directory required')
    for p in [obs/('.normal-os-'+IMAGE_PIN+'.claimed'),*(gate.batch_slot(obs,i,batch=BATCH) for i in (2,3))]:
        if os.path.lexists(p):raise FileExistsError('image or batch slot spent')
    d=old_readout(obs);before,after=gate.boot_change(d);r=gate.checked_json(d/'post-timeout-original-a.json')
    require(before==previous.previous_recovery(obs) and r['image_sha256']==previous.IMAGE_PIN and
            (r['model'],r['platform'],r['original_android_slot'],r['submissions'],r['extra_factory_reboot_commands'])==('PLQ110','sun','a',1,0)
            and all(r[k] is True for k in ('authorized_adb','original_bound_device','android_boot_completed','changed_boot_id_verified',
                                           'read_only_queries','no_partition_commands')),'unconfirmed original A after slot 1')
    return image,obs,IMAGE_PIN,after


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('static','recovery','check','boot'))
    p.add_argument('--out',type=Path);opts=p.parse_args()
    if opts.action=='static':static(gate.BASE);old_readout(gate.BASE/'observations');print('Verified packed image and both reported IRQ readings.')
    elif opts.action=='recovery':recover_once(gate.BASE);print('Read-only original A recovery confirmed.')
    else:
        require(opts.out is not None,'a new --out is required');out=opts.out.absolute()
        if opts.action=='check':prepared(gate.BASE,out);print('Verified recovery and single RAM boot admission.')
        else:gate._operate(out,profile=PROFILE,run=gate.device.cmd,wait=gate.device.until)


if __name__=='__main__':main()
