"""A named final batch slot for the first XNU instruction witness. No emulator."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import zlib

import os_large_round as large
import os_round as gate
from layout import require

PROFILE='osxen'
SLOT=3
IMAGE='os-image-osxen/ace6-os-stage0.img'
IMAGE_PIN='2ad6aa7b0a582520db2ff59ffdf5b8b6bea3e457c93a696062666a1072fa0a1a'
KERNEL_PIN='e4bfdd0627c8d29760ad43ed59c2f5b693898fc95cde7c798e0b2f5c7283938f'
REVIEW_PIN='e2a913d50de5a261887a857f92dbb10f9cada67de8d7ba7fef4b2ee4cf2615fd'
PREVIOUS_STOCK='8fffea6c01542a1688f07762f3577a9091cd9aa171949edf31f03ae268ff39f2'
PREVIOUS_RECOVERY='5726e8f8df6f31fa19e4437d42d3defd38fc36094af480139841fc350eb0c179'
PREVIOUS_SCREEN=('de2f5c65fdea2ca230e60ff3ac5555878fba3f1f104d65c255132b98f325b0af',
                 '2ed11123808f170da5dacf9c7be530c7129660be5846c6e31361f66cc3e72599')


def previous_recovery(obs):
    prior=large.previous_recovery(obs);d=gate.claimed_round(obs,large.IMAGE_PIN);before,after=gate.boot_change(d)
    slot=gate.checked_json(gate.batch_slot(obs,2));r=gate.checked_json(d/'recovery.json')
    require(slot==dict(batch=6,slot=2,profile='osxlg',image_sha256=large.IMAGE_PIN,round=d.name) and
            before==prior and (r['batch'],r['slot'],r['submissions'])==(6,2,1) and r['image_sha256']==large.IMAGE_PIN and
            all(r[k] is True for k in ('acknowledged','stock_raw_saved','returned_to_original_android_a','no_partition_command')),
            'original slot 2 claim or original Android recovery is absent')
    ind=gate.checked_json(d/'independent-recovery.json',pin=PREVIOUS_RECOVERY)
    stock=gate.checked_json(d/'independent-stock.json',pin=PREVIOUS_STOCK)
    raw=gate.private_bytes(d/'stock-fastboot-response.bin',65536)
    require((ind['batch'],ind['batch_slot'],ind['model'],ind['platform'],ind['original_android_slot'],
            ind['submissions'],ind['extra_factory_reboot_commands'])==(6,2,'PLQ110','sun','a',1,0) and
            ind['image_sha256']==stock['image_sha256']==large.IMAGE_PIN and all(ind[k] is True for k in
            ('authorized_adb','original_bound_device','android_boot_completed','changed_boot_id_verified','no_partition_commands')) and
            stock['bytes_match_two_recorders'] and stock['sending_okay'] and stock['booting_okay'] and
            len(raw)==ind['stock_raw_bytes']==stock['raw_bytes'] and sha256(raw).hexdigest()==stock['raw_sha256'] and
            f'{zlib.crc32(raw)&0xffffffff:08x}'==ind['stock_raw_crc32']==stock['raw_crc32'],
            'osxlg independent A recovery or stock response differs')
    first=gate.checked_json(d/'owner-screen-3000.json',pin=PREVIOUS_SCREEN[0])
    next_report=gate.checked_json(d/'owner-screen-second.json',pin=PREVIOUS_SCREEN[1])
    require(first['owner_verbatim']=='3000' and first['exit_boot_services_success_observed_on_screen'] is True and
            next_report['owner_verbatim']=='loding dexcore at...  EFI 0B  3000' and next_report['firmware_map_preview_seen'] is True and
            next_report['successful_exit_boot_services_seen'] is True and next_report['first_xnu_instruction_or_userland_confirmed'] is False and
            ind['screen_report_count']==2 and ind['physical_efi_preflight_and_exit_observed'] is True and ind['first_xnu_instruction_proven'] is False,
            'prior physical exit marks are absent or incorrectly classified')
    return after


def prepared(base,output):
    pins=(IMAGE_PIN,KERNEL_PIN,REVIEW_PIN)
    require(all(gate.digest(v) for v in pins) and len(set(pins))==len(pins) and
            not any(v in (gate.PIN,gate.PROGRESS_PIN,gate.TRACE_PIN,large.IMAGE_PIN,large.KERNEL,large.APFS) for v in pins),
            'no reviewed new kernel, osxen image and static admission are registered')
    require(gate.TRACE_BATCH==6 and SLOT==gate.MAX_BATCH_SLOTS==3,'osxen is the final slot of batch 6')
    obs=base/'observations';require(base.is_absolute() and base.resolve()==base and obs.resolve()==obs and obs.is_dir() and
            stat.S_IMODE(obs.stat().st_mode)==0o700,'observations must be private')
    require(output.parent==obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}',output.name) and
            not os.path.lexists(output),'use a new private observation directory')
    for p in (gate.batch_slot(obs,3),obs/('.normal-os-'+IMAGE_PIN+'.claimed')):
        if os.path.lexists(p):raise FileExistsError('batch slot or image is spent')
    image=base/IMAGE;require(image.resolve(strict=True)==image and image.is_file() and
            0<image.stat().st_size<=16<<20 and gate.sha(image)==IMAGE_PIN,'wrong fixed osxen image')
    review=gate.checked_json(image.parent/'static-admission.json',16384,pin=REVIEW_PIN);prior=previous_recovery(obs)
    manifest_path=image.parent/'manifest.json';manifest=gate.checked_json(manifest_path,8192)
    require(review['schema']=='ace6-os-static-admission-v1' and (review['profile'],review['batch'],review['slot'])==(PROFILE,6,SLOT) and
            review['image_sha256']==manifest['sha256']['image']==IMAGE_PIN and review['previous_image_sha256']==large.IMAGE_PIN and
            review['manifest_sha256']==gate.sha(manifest_path) and review['kernel_sha256']==KERNEL_PIN and review['root_sha256']==large.APFS and
            all(review[k] is True for k in ('static_only','x6_x7_display_authority','native_xnu_entry_witness','no_efi_calls_after_exit')) and
            manifest['abi']==5 and manifest['selector']==0x31534f36 and manifest['fallback_checkpoint']==1 and
            manifest['usb_result_protocol'] is False and manifest['physical_userland_attested'] is False,
            'admission does not bind the native XNU witness and unchanged RAM root')
    large.packed_members(image,manifest['sha256'],kernel_sha=KERNEL_PIN)
    return image,obs,IMAGE_PIN,prior


def one(output,*,run=gate.device.cmd,wait=gate.device.until):
    return gate._operate(output,profile=PROFILE,run=run,wait=wait)


if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path)
    p.add_argument('--check-only',action='store_true',help='check static package and original recovery files without USB')
    args=p.parse_args();out=args.out.absolute()
    if args.check_only:prepared(gate.BASE,out);print('Static osxen admission, physical exit marks and original Android A verified.')
    else:one(out);print('Original Android A returned. Physical XNU evidence is separate from the stock receipt.')
