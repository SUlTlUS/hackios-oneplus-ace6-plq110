"""Batch 6, slot 2, PLQ110 large pre-map text. Static inputs and stock USB only."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import struct
import zlib

import os_round as gate
from layout import require

PROFILE='osxlg'
SLOT=2
IMAGE='os-image-osxlg/ace6-os-stage0.img'
IMAGE_PIN='0411b031bf6d91915d600804c7a7b580b77246677e4af61d2206ed6af60a2325'
REVIEW_PIN='5283db9f342724a01f9a334dda2d33eef10853eaff5bde5df8ca1c287670005a'
KERNEL='4b176aeb09b8188caccf72905f8ac8064f508ade80d6007b4fc0ac052af76592'
APFS='83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb'
PREVIOUS_STOCK='34f12546421773265c7ad00766c6a392c0cd5e60c1136d099f99700f8f99b1ce'
PREVIOUS_RECOVERY='68e1b7a3a9569c28308db4ce99e7bbf4563f47115755fc5d2d347aa7f19d08f6'


def previous_recovery(obs):
    previous=gate.progress_recovery(obs);d=gate.claimed_round(obs,gate.TRACE_PIN)
    before,after=gate.boot_change(d)
    slot=gate.checked_json(gate.batch_slot(obs,1));saved=gate.checked_json(d/'recovery.json')
    require(slot==dict(batch=6,slot=1,profile='osxtr',image_sha256=gate.TRACE_PIN,round=d.name) and
            before==previous and (saved['batch'],saved['slot'],saved['submissions'])==(6,1,1) and
            saved['image_sha256']==gate.TRACE_PIN and all(saved[k] is True for k in ('acknowledged',
            'stock_raw_saved','returned_to_original_android_a','no_partition_command')),
            'osxtr did not complete from the prior Android boot')
    ind=gate.checked_json(d/'independent-recovery.json',pin=PREVIOUS_RECOVERY)
    stock=gate.checked_json(d/'independent-stock.json',pin=PREVIOUS_STOCK)
    raw=gate.private_bytes(d/'stock-fastboot-response.bin',65536)
    require((ind['batch'],ind['batch_slot'],ind['model'],ind['platform'],ind['original_android_slot'],
            ind['submissions'],ind['extra_factory_reboot_commands'])==(6,1,'PLQ110','sun','a',1,0) and
            ind['image_sha256']==stock['image_sha256']==gate.TRACE_PIN and all(ind[k] is True for k in
            ('authorized_adb','original_bound_device','android_boot_completed','changed_boot_id_verified','no_partition_commands'))
            and len(raw)==ind['stock_raw_bytes']==stock['raw_bytes'] and sha256(raw).hexdigest()==stock['raw_sha256'] and
            f'{zlib.crc32(raw)&0xffffffff:08x}'==ind['stock_raw_crc32']==stock['raw_crc32'] and
            stock['bytes_match_two_recorders'] and stock['sending_okay'] and stock['booting_okay'],
            'missing independent trace recovery, changed boot ID or original stock reply')
    return after


def packed_members(image,m,*,kernel_sha=KERNEL,aux_sha=None):
    # Verify the final compressed image itself. No firmware or guest code runs.
    with image.open('rb') as f:
        header=f.read(4096)
        require(len(header)==4096 and header[:8]==b'ANDROID!' and struct.unpack_from('<I',header,40)[0]==4 and
                struct.unpack_from('<I',header,12)[0]==0 and struct.unpack_from('<I',header,1580)[0]==0,
                'not the reviewed normal Android v4 RAM container')
        n=struct.unpack_from('<I',header,8)[0];require(0<n<16<<20,'unbounded compressed kernel');compressed=f.read(n)
        require(len(compressed)==n and not any(f.read()),'truncated or unexpected trailing Android data')
    z=zlib.decompressobj(31);binary=z.decompress(compressed,32<<20);dtb=z.unused_data
    require(z.eof and not z.unconsumed_tail and len(dtb)>=8 and struct.unpack_from('>II',dtb)==(0xd00dfeed,len(dtb)) and
            sha256(dtb).hexdigest()==m['dtb'],'wrong compressed ARM64 data or appended board DTB')
    whole=memoryview(binary);shim=whole[:288];fd=whole[288:288+(4<<20)];carrier=whole[288+(4<<20):]
    require(len(carrier)>8 and tuple(sha256(x).hexdigest() for x in (shim,fd,carrier))==(m['shim'],m['fd'],m['carrier']) and
            struct.unpack_from('<Q',shim,16)[0]==len(whole) and struct.unpack_from('<Q',shim,256)[0]==len(carrier) and
            struct.unpack_from('<4sI',carrier)==(b'XNUP',len(carrier)-8),'wrong packed BootShim, FD or carrier')
    pos=8
    disks=('ramdisk','ramdisk1') if aux_sha else ('ramdisk',)
    for name in ('kernel',*disks,'cmdline','checkpoint'):
        require(pos+24<=len(carrier),'truncated XNUP header');label,n,flags=struct.unpack_from('<16sII',carrier,pos)
        start=pos+24;end=start+n;pos=start+((n+15)&~15)
        require(label==name.encode().ljust(16,b'\x00') and n>0 and flags==0 and end<=pos<=len(carrier) and
                not any(carrier[end:pos]),'bad XNUP member: '+name)
        data=carrier[start:end]
        if name=='kernel':require(sha256(data).hexdigest()==m['kernel']==kernel_sha,'kernel changed')
        elif name=='ramdisk':require(n==4<<20 and sha256(data).hexdigest()==m['apfs']==APFS,'RAM root changed')
        elif name=='ramdisk1':require(n==4<<20 and sha256(data).hexdigest()==m['aux_apfs']==aux_sha!=APFS
                    and data[32:36]==b'NXSB','second APFS changed')
        else:require(data==(b'cpus=1 bootcpu=0 -v\0' if name=='cmdline' else b'1\0'),'fallback or CPU options changed')
    require(carrier[pos:]==bytes(24),'unexpected XNUP tail')


def prepared(base,output):
    require(gate.digest(IMAGE_PIN) and gate.digest(REVIEW_PIN) and
            len({gate.PIN,gate.PROGRESS_PIN,gate.TRACE_PIN,IMAGE_PIN,REVIEW_PIN})==5,
            'no fixed osxlg image and static admission are registered')
    require(gate.TRACE_BATCH==6 and SLOT==2 and gate.MAX_BATCH_SLOTS==3,'wrong batch slot for osxlg')
    obs=base/'observations'
    require(base.is_absolute() and base.resolve()==base and obs.resolve()==obs and obs.is_dir() and
            stat.S_IMODE(obs.stat().st_mode)==0o700,'observations must be private')
    require(output.parent==obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}',output.name) and
            not os.path.lexists(output),'use a new private observation directory')
    for p in (gate.batch_slot(obs,2),gate.batch_slot(obs,3),obs/('.normal-os-'+IMAGE_PIN+'.claimed')):
        if os.path.lexists(p):raise FileExistsError('batch slot or image is spent')
    image=base/IMAGE;require(image.resolve(strict=True)==image and image.is_file() and
            0<image.stat().st_size<=16<<20 and gate.sha(image)==IMAGE_PIN,'wrong fixed osxlg image')
    review=gate.checked_json(image.parent/'static-admission.json',16384,pin=REVIEW_PIN)
    prior=previous_recovery(obs);manifest_path=image.parent/'manifest.json';manifest=gate.checked_json(manifest_path,8192)
    require(review['schema']=='ace6-os-static-admission-v1' and (review['profile'],review['batch'],review['slot'])==(PROFILE,6,SLOT) and
            review['image_sha256']==manifest['sha256']['image']==IMAGE_PIN and review['previous_image_sha256']==gate.TRACE_PIN and
            review['manifest_sha256']==gate.sha(manifest_path) and review['kernel_sha256']==KERNEL and review['root_sha256']==APFS and
            review['static_only'] is True and review['large_text_before_final_map'] is True and
            manifest['abi']==5 and manifest['selector']==0x31534f36 and manifest['fallback_checkpoint']==1 and
            manifest['usb_result_protocol'] is False and manifest['physical_userland_attested'] is False,
            'static review does not bind the requested OS and display path')
    packed_members(image,manifest['sha256'])
    return image,obs,IMAGE_PIN,prior


def one(output,*,run=gate.device.cmd,wait=gate.device.until):
    return gate._operate(output,profile=PROFILE,run=run,wait=wait)


if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path)
    p.add_argument('--check-only',action='store_true',help='validate the static package and prior Android recovery, without USB')
    args=p.parse_args();out=args.out.absolute()
    if args.check_only:prepared(gate.BASE,out);print('Static osxlg admission and prior original Android A verified.')
    else:one(out);print('Original Android A returned. Physical OS evidence is independent of the stock reply.')
