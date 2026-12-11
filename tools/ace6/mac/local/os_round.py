"""One temporary PLQ110 normal-OS boot. Android recovery never implies EL0 success."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import zlib

import device
from fw_survey_round import record_android_boot_ids
from hardware import read_bounded
from layout import ACE,require,sha

BASE=device.ROOT/ACE
IMAGE='os-image-osxa/ace6-os-stage0.img'
PIN='e37678e058a8d93f5510371538525d7c96ce9ce8d06b0ebab484454fcd4da9fa'
PROGRESS_IMAGE='os-image-osgopd/ace6-os-stage0.img'
PROGRESS_PIN='da53150106ea88ad44262b49868b969e82bba104c8caabc744366177ba189e28'


# Batch 6 only accepts a named, offline-reviewed trace package. No default hash
# is usable. Its local admission report pins the actual review files as well.
TRACE_PROFILE='osxtr'
TRACE_IMAGE='os-image-osxtr/ace6-os-stage0.img'
TRACE_PIN='80ad1b643f6034e8d55d0fa33442e229bf52a1baa87cb4329604fe84f6496f21'
TRACE_ADMISSION_PIN='9e176fa656c1b3c470194d057974f77ac25d898fdc34c5cfe9f24cadecb26410'
TRACE_BATCH=6
TRACE_SLOT=1
MAX_BATCH_SLOTS=3
PROGRESS_RECOVERY_PIN='29561676f249c732221b9d7b7bb688aafe95a3a5c68d4fff24e4c1c1286a802d'
PROGRESS_STOCK_PIN='562ac4ab417c81cf16d8afe4bd7f86adac9f4e8aad0a04ed8a9fbe4b9828f7c7'
EVIDENCE_ROLES=('packed_image','efi_trace','kernel_and_root')


def digest(s):
    return isinstance(s,str) and re.fullmatch('[0-9a-f]{64}',s) is not None


def target(profile):
    require(profile==TRACE_PROFILE,'retired or unknown OS image is not eligible for a device boot')
    require(digest(TRACE_PIN) and digest(TRACE_ADMISSION_PIN) and
            len({PIN,PROGRESS_PIN,TRACE_PIN,TRACE_ADMISSION_PIN})==4,
            'no reviewed osxtr image and admission report are registered')
    require(TRACE_BATCH==6 and 1<=TRACE_SLOT<=MAX_BATCH_SLOTS==3 and TRACE_SLOT==1,
            'osxtr must use the first of three available batch slots')
    return TRACE_IMAGE,TRACE_PIN


def private_bytes(path,limit):
    st=path.lstat()
    require(path.resolve()==path and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and
            stat.S_IMODE(st.st_mode)==0o600 and st.st_uid==os.getuid(),
            'expected a private regular record: '+path.name)
    return read_bounded(path,limit)


def checked_json(path,limit=4096,pin=None):
    raw=private_bytes(path,limit)
    if pin is not None:
        require(hashlib.sha256(raw).hexdigest()==pin,'unverified record: '+path.name)
    return json.loads(raw)


def claimed_round(obs,pin):
    name=private_bytes(obs/('.normal-os-'+pin+'.claimed'),128).decode('ascii').strip()
    require(re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}',name),'invalid prior round name')
    d=obs/name
    require(d.resolve(strict=True)==d and d.is_dir() and stat.S_IMODE(d.stat().st_mode)==0o700,
            'invalid prior observation directory')
    return d


def boot_change(d):
    a,b=checked_json(d/'boot-id-before.json'),checked_json(d/'boot-id-after.json')
    require(all(digest(x['sha256']) for x in (a,b)) and a['sha256']!=b['sha256'] and
            b['changed_from_before'] is True and b['observed_unix_seconds']>a['observed_unix_seconds'],
            'no new original Android boot was observed')
    return a['sha256'],b['sha256']


def prior_recovery(obs):
    d=claimed_round(obs,PIN);_,after=boot_change(d)
    r=checked_json(d/'recovery-after-timeout.json')
    require(all(r[k] is True for k in ('original_bound_device','authorized_adb','android_boot_completed',
            'changed_boot_id_verified','read_only_queries')) and r['original_slot']=='a' and r['extra_boot_commands']==0,
            'prior recovery missing original Android A')
    return after


def progress_recovery(obs):
    previous=prior_recovery(obs)
    d=claimed_round(obs,PROGRESS_PIN);before,after=boot_change(d)
    require(before==previous,'prior Android recovery records do not form one chain')
    r=checked_json(d/'recovery.json');ind=checked_json(d/'independent-recovery.json',pin=PROGRESS_RECOVERY_PIN)
    stock=checked_json(d/'independent-stock.json',pin=PROGRESS_STOCK_PIN)
    require(r['image_sha256']==PROGRESS_PIN and r['submissions']==1 and all(r[k] is True for k in
            ('acknowledged','returned_to_original_android_a','no_partition_command')),
            'missing official osgopd stock boot and original Android A recovery')
    require((ind['model'],ind['platform'],ind['original_android_slot'],ind['submissions'],ind['extra_factory_reboot_commands'])
            ==('PLQ110','sun','a',1,0) and all(ind[k] is True for k in ('authorized_adb','original_bound_device',
            'android_boot_completed','changed_boot_id_verified','no_partition_commands','sending_and_booting_okay')) and
            stock['sending_okay'] is True and stock['booting_okay'] is True and stock['original_qualified_slot']=='a' and
            ind['stock_raw_bytes']==stock['raw_bytes'] and ind['stock_raw_crc32']==stock['raw_crc32'],
            'missing independent osgopd same-device A recovery and stock response')
    return after


def reviewed(base,image,pin):
    r=checked_json(image.parent/'device-admission.json',8192,TRACE_ADMISSION_PIN)
    require(r['schema']=='ace6-os-ram-admission-v1' and r['profile']==TRACE_PROFILE and
            (r['batch'],r['slot'])==(TRACE_BATCH,TRACE_SLOT) and r['image_sha256']==pin and
            r['previous_image_sha256']==PROGRESS_PIN and r['host_only'] is True and
            set(r['evidence'])==set(EVIDENCE_ROLES),'admission does not cover this reviewed profile')
    seen=set()
    for role in EVIDENCE_ROLES:
        e=r['evidence'][role];q=Path(e['path']);p=base/q
        require(not q.is_absolute() and len(q.parts)>=2 and q.as_posix()==e['path'] and '..' not in q.parts and
                q.parts[0] in ('mac-build',image.parent.name) and p.resolve(strict=True)==p and
                p.name!='device-admission.json' and p not in seen and digest(e['sha256']),
                'invalid or duplicate admission evidence for '+role)
        seen.add(p);raw=private_bytes(p,2<<20)
        require(bool(raw) and hashlib.sha256(raw).hexdigest()==e['sha256'],'changed host evidence for '+role)


def batch_slot(obs,i,*,batch=6):
    require(batch in (6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21) and 1<=i<=MAX_BATCH_SLOTS==3,'out-of-range batch or slot')
    return obs/f'.normal-os-batch{batch:02d}-round{i:02d}.claimed'


def available(obs,pin):
    # There are exactly three possible slot names. Never enumerate observations.
    # A partial claim after interruption is spent and must not be removed.
    for p in [obs/('.normal-os-'+pin+'.claimed'),*(batch_slot(obs,i) for i in range(TRACE_SLOT,MAX_BATCH_SLOTS+1))]:
        if os.path.lexists(p):raise FileExistsError('image or batch slot already claimed')


def prepared(base,output,profile=TRACE_PROFILE):
    path,pin=target(profile);obs=base/'observations'
    require(base.is_absolute() and base.resolve()==base and obs.resolve()==obs and obs.is_dir() and
            stat.S_IMODE(obs.stat().st_mode)==0o700,'noncanonical or nonprivate observations')
    require(output.parent==obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}',output.name) and
            not os.path.lexists(output),'use a new private mac-os-stage0 observation directory')
    image=base/path
    require(image.resolve(strict=True)==image and image.is_file() and 0<image.stat().st_size<=16<<20 and
            sha(image)==pin,'OS image differs from the pinned build')
    reviewed(base,image,pin);available(obs,pin)
    return image,obs


def reserve(path,data):
    with path.open('x') as f:
        f.write(data);f.flush();os.fsync(f.fileno())


def _operate(output,*,profile,run,wait):
    os.umask(0o077)
    batch=TRACE_BATCH
    live_usb = profile in ('osios17', 'osios18', 'osios19', 'osios20', 'osios21', 'osios22')
    if live_usb:
        from os_live_usb import PROFILES
        from os_live_usb_round import prepared as prepare_live
        image,obs,pin,previous=prepare_live(BASE,output,profile)
        batch,slot,_=PROFILES[profile]
    elif profile=='osios16':
        from os_ios16_round import prepared as prepare_ios16, BATCH, SLOT
        image,obs,pin,previous=prepare_ios16(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios15':
        from os_ios15_round import prepared as prepare_ios15, BATCH, SLOT
        image,obs,pin,previous=prepare_ios15(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios14':
        from os_ios14_round import prepared as prepare_ios14, BATCH, SLOT
        image,obs,pin,previous=prepare_ios14(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios13':
        from os_ios13_round import prepared as prepare_ios13, BATCH, SLOT
        image,obs,pin,previous=prepare_ios13(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios12':
        from os_ios12_round import prepared as prepare_ios12, BATCH, SLOT
        image,obs,pin,previous=prepare_ios12(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios11':
        from os_ios11_round import prepared as prepare_ios11, BATCH, SLOT
        image,obs,pin,previous=prepare_ios11(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios10':
        from os_ios10_round import prepared as prepare_ios10, BATCH, SLOT
        image,obs,pin,previous=prepare_ios10(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios9':
        from os_ios9_round import prepared as prepare_ios9, BATCH, SLOT
        image,obs,pin,previous=prepare_ios9(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios8':
        from os_ios8_round import prepared as prepare_ios8, BATCH, SLOT
        image,obs,pin,previous=prepare_ios8(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios7':
        from os_ios7_round import prepared as prepare_ios7, BATCH, SLOT
        image,obs,pin,previous=prepare_ios7(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios6':
        from os_ios6_round import prepared as prepare_ios6, BATCH, SLOT
        image,obs,pin,previous=prepare_ios6(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios5':
        from os_ios5_round import prepared as prepare_ios5, BATCH, SLOT
        image,obs,pin,previous=prepare_ios5(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios4':
        from os_ios4_round import prepared as prepare_ios4, BATCH, SLOT
        image,obs,pin,previous=prepare_ios4(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios3':
        from os_ios3_round import prepared as prepare_ios3, BATCH, SLOT
        image,obs,pin,previous=prepare_ios3(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios2':
        from os_ios2_round import prepared as prepare_ios2, BATCH, SLOT
        image,obs,pin,previous=prepare_ios2(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osios1':
        from os_ios1_round import prepared as prepare_ios1, BATCH, SLOT
        image,obs,pin,previous=prepare_ios1(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='oslaunchd3':
        from os_launchd3_round import prepared as prepare_launchd3, BATCH, SLOT
        image,obs,pin,previous=prepare_launchd3(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='oslaunchd2':
        from os_launchd2_round import prepared as prepare_launchd2, BATCH, SLOT
        image,obs,pin,previous=prepare_launchd2(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='oslaunchd1':
        from os_launchd_round import prepared as prepare_launchd1, BATCH, SLOT
        image,obs,pin,previous=prepare_launchd1(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsro7':
        from os_ufsro7_round import prepared as prepare_ufsro7, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsro7(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsro6':
        from os_ufsro6_round import prepared as prepare_ufsro6, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsro6(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsro5':
        from os_ufsro5_round import prepared as prepare_ufsro5, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsro5(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsro4':
        from os_ufsro4_round import prepared as prepare_ufsro4, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsro4(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsro3':
        from os_ufsro3_round import prepared as prepare_ufsro3, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsro3(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsro2':
        from os_ufsro2_round import prepared as prepare_ufsro2, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsro2(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsro':
        from os_ufsro_round import prepared as prepare_ufsro, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsro(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsp2':
        from os_ufsp2_round import prepared as prepare_ufsp2, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsp2(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osufsp':
        from os_ufsp_round import prepared as prepare_ufsp, BATCH, SLOT
        image,obs,pin,previous=prepare_ufsp(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osapfs':
        from os_apfs_round import prepared as prepare_apfs, BATCH, SLOT
        image,obs,pin,previous=prepare_apfs(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osauxpe':
        from os_auxpe_round import prepared as prepare_auxpe, BATCH, SLOT
        image,obs,pin,previous=prepare_auxpe(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osaux':
        from os_aux_round import prepared as prepare_aux, BATCH, SLOT
        image,obs,pin,previous=prepare_aux(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osproof':
        from os_proof_round import prepared as prepare_proof, BATCH, SLOT
        image,obs,pin,previous=prepare_proof(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osview':
        from os_view_round import prepared as prepare_view, BATCH, SLOT
        image,obs,pin,previous=prepare_view(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osbank':
        from os_bank_round import prepared as prepare_bank, BATCH, SLOT
        image,obs,pin,previous=prepare_bank(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osown':
        from os_owner_round import prepared as prepare_owner, BATCH, SLOT
        image,obs,pin,previous=prepare_owner(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='oscpua':
        from os_cpu_round import prepared as prepare_cpu, BATCH, SLOT
        image,obs,pin,previous=prepare_cpu(BASE,output);batch,slot=BATCH,SLOT
    elif profile=='osbsd':
        from os_bsd_round import prepared as prepare_bsd, BATCH, SLOT
        image,obs,pin,previous=prepare_bsd(BASE,output)
        batch,slot=BATCH,SLOT
    elif profile=='osxen':
        from os_entry_round import prepared as prepare_entry, SLOT
        image,obs,pin,previous=prepare_entry(BASE,output)
        slot=SLOT
    elif profile=='osxlg':
        from os_large_round import prepared as prepare_large, SLOT
        image,obs,pin,previous=prepare_large(BASE,output)
        slot=SLOT
    else:
        image,obs=prepared(BASE,output,profile)
        _,pin=target(profile)
        previous=progress_recovery(obs)
        slot=TRACE_SLOT
    binding=json.loads(read_bounded(BASE/'mac-transfer/macos-device-binding.json',65536))
    serial,old=device.identity(binding,run)
    require(hashlib.sha256(old.encode('ascii')).hexdigest()==previous,'Android boot changed since the recovered observation')
    output.mkdir(mode=0o700)
    run=record_android_boot_ids(run,output)
    serial2,old2=device.identity(binding,run)
    require((serial,old)==(serial2,old2),'device identity changed before boot')
    t=time.monotonic()
    def event(kind,**facts):
        with (output/'events.jsonl').open('a') as f:
            f.write(json.dumps({'elapsed_seconds':round(time.monotonic()-t,3),'event':kind,**facts})+'\n');f.flush();os.fsync(f.fileno())
    def factory():
        rc,b=run(['fastboot','devices'],4)
        return device.identifier(b,'fastboot',binding['serial_sha256']) if rc==0 else None
    def authorized(f):
        require(f and f.upper()==serial.upper(),'wrong bootloader')
        for k,v in (('product','sun'),('current-slot','a'),('unlocked','yes'),('is-userspace','no')):
            require(device.value(run,f,k)==v,'stock fastboot mismatch for '+k)
    def returned():
        s,b=device.identity(binding,run)
        return s.upper()==serial.upper() and b!=old
    claim=obs/('.normal-os-'+pin+'.claimed')
    reserve(batch_slot(obs,slot,batch=batch),json.dumps(dict(batch=batch,slot=slot,profile=profile,image_sha256=pin,round=output.name))+'\n')
    reserve(claim,output.name+'\n')
    event('qualified',image_sha256=pin,slot='a')
    submitted=False
    try:
        rc,_=run(['adb','-s',serial,'reboot','bootloader'],6)
        require(rc==0,'could not request stock bootloader')
        f=wait(factory,45);authorized(f)
        require(sha(image)==pin,'image changed before boot')
        event('one RAM boot submitted');submitted=True
        try:rc,reply=run(['fastboot','-s',f,'boot',str(image)],40)
        except subprocess.TimeoutExpired as exc:rc,reply=-1,exc.output or b''
        stock_save_errno=None
        try:
            with (output/'stock-fastboot-response.bin').open('xb') as f:
                f.write(reply);f.flush();os.fsync(f.fileno())
        except OSError as exc:
            # The boot request has already left the host. Continue the original
            # A-slot recovery even when the response file cannot be saved.
            stock_save_errno=exc.errno if exc.errno is not None else -1
        ack=(rc==0 and b'FAILED' not in reply.upper() and
             all(re.search(word+rb'[^\n]*OKAY',reply,re.I) for word in (b'Sending',b'Booting')))
        event('boot response',acknowledged=bool(ack),raw_bytes=len(reply),raw_crc32=f'{zlib.crc32(reply)&0xffffffff:08x}',
              raw_save_errno=stock_save_errno)
        # Poll both endpoints serially so log collection cannot race the
        # identity check when the device returns to its original Android slot.
        snapshots=0
        next_snapshot=0.0
        def observed():
            nonlocal snapshots,next_snapshot
            if live_usb and time.monotonic()>=next_snapshot:
                from os_live_usb_round import capture
                next_snapshot=time.monotonic()+5
                try:
                    target=output/f'live-kernel-{snapshots + 1:03d}.log'
                    if capture(run,target):
                        snapshots+=1
                        event('live kernel log saved',bytes=target.stat().st_size)
                except (OSError,ValueError,subprocess.TimeoutExpired):
                    pass
            return returned()

        try:wait(observed,240)
        except ValueError:
            event('original Android not seen in first observation window')
            # The osxtr release permits only the initial ADB mode change and
            # one stock RAM boot. Never reset the phone, even if it is visible
            # in its factory bootloader. Keep observing while the owner sees it.
            event('continuing read-only recovery',registered_factory_seen=bool(factory()),extra_reboots=0)
            wait(observed,360)
        event('original Android A completed new boot',adb_verified=True)
        receipt=dict(image_sha256=pin,acknowledged=bool(ack),submissions=1,batch=batch,slot=slot,
            stock_raw_saved=stock_save_errno is None,
            returned_to_original_android_a=True,no_partition_command=True,physical_stage0_proof=False)
        if live_usb:
            receipt['usb_live_log_snapshots']=snapshots
        (output/'recovery.json').write_text(json.dumps(receipt,indent=2)+'\n')
        return receipt
    except Exception:
        event('operator stopped',submitted=submitted)
        raise


def one(output,*,profile=TRACE_PROFILE,run=device.cmd,wait=device.until):
    return _operate(output,profile=profile,run=run,wait=wait)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path)
    p.add_argument('--profile',choices=(TRACE_PROFILE,),default=TRACE_PROFILE)
    p.add_argument('--check-only',action='store_true',help='verify the package, admission, claims and prior recovery without USB')
    a=p.parse_args();output=a.out.absolute()
    if a.check_only:
        _,observations=prepared(BASE,output,a.profile);progress_recovery(observations)
        print('The named package and prior recovery are verified locally. No device was accessed.')
    else:
        one(output,profile=a.profile)
        print('Original Android A recovered. Use the independent physical screen observation to determine the OS result.')
