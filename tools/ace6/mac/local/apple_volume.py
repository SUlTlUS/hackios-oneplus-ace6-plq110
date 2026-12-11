"""Build the normal project init for a read-only, no-exec Apple VFS audit. No target execution."""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from contextlib import closing

import aux_volume as a
import apple_boot_inputs as apple

HERE = Path(__file__).resolve().parent
IMAGE = 'ace6-apple-aux.apfs'
VOLUME = 'PLQ110AppleAux'
STORE = '/etc/ios-root.blocks'
MOUNT = '/annibale/ios'
NX = hashlib.sha256((IMAGE+'container').encode()).digest()[:16]
OS_NX = bytes.fromhex('e28e7fb5863c4a96a2dc079fa23c1c46')
FS_UUID = '8b502f54-95fa-40d0-b5cc-2cefa737dfd0'
FLAGS = 0x1d
SUCCESS = 'APPLE 23G90 RO LAUNCHD DYLD SHA256 OK'
MODE = (a.MODE + b'040555\t0\t0\tios\n100444\t0\t0\tetc/ios-root.blocks\n')
BLOCK_PIN = '6f3ad30878ab7facff7d1a7dc1a6be98d82401620e021807ce24ea644ea3c28f'
MD1_PIN = '4c33431e8b177aba47464f20b5fe4e70ec061cd39fc058e5d82026ab520e3b89'
SOURCE_SHA = '6fd8b6cfea6cdca8b3ef6e6e5847cd12f7a301207cd8c31b1877600d3dfcb2e7'
SOURCE_SIZE = 9758048256
MAX_BUFFER = 916*4096
PROGRAM_PIN = '780dc493be87ff70423dced9ec4ab87ad2bc4f77c710ada736c3c67cd2f44c4c'


def pinned(path, limit, sha):
    b = a.take(path, limit)
    a.need(a.sha(b)==sha, 'changed '+path.name)
    return b


def compile_init(work):
    work = Path(work)
    a.sources()
    work.mkdir(mode=0o700)
    (work/'init.c').write_text(a.board_source())
    old = pinned(HERE/'aux_init.inc', 8192, '4bd79a38cc159cacdebd9e9b7c9f5a2b392f838018bc52f4eb16a3ba4ad14e6c').decode()
    pinned(HERE/'aux_mount_info.c', 8192, 'b20615eb78fd6031b402d8627c29ddbb49ba0db56c1387824ee3c63195051874')
    before = '    printf("init: no system image or service backend is configured; halting\\n");\n    result = 0;'
    combined = a.once(old, before, '    result = plq110_apple_profile();')
    (work/'aux_init.inc').write_text('#include "apple_files.inc"\n'+combined)
    asm = a.take(a.MINI/'start.S',4096).decode()
    left = '/* fork returns twice;'
    right = 'Lerror:'
    a.need(asm.count(left)==asm.count(right)==1 and asm.index(left)<asm.index(right), 'unexpected start assembly')
    (work/'start.S').write_text(asm[:asm.index(left)]+asm[asm.index(right):])
    (work/'aux-volumes.h').write_text(a.header('PLQ_ROOT_NX',a.ROOT_ID)+a.header('PLQ_AUX_NX',NX))
    hdr = a.header('PLQ_APPLE_NX',OS_NX)
    for key, path in (('LAUNCH', apple.LAUNCH),('DYLD', apple.DYLD)):
        hdr += a.header('PLQ_'+key+'_SHA',bytes.fromhex(apple.FILES[path][1]))
        hdr += f'#define PLQ_{key}_SIZE {apple.FILES[path][0]}U\n'
    (work/'apple-volume.h').write_text(hdr)
    cc = a.xcrun('clang')
    sdk = a.run(['/usr/bin/xcrun','--sdk','iphoneos','--show-sdk-path']).decode().strip()
    ver = a.run(['/usr/bin/xcrun','--sdk','iphoneos','--show-sdk-version']).decode().strip()
    flags = [cc,'-target','arm64-apple-ios16.0','-isysroot',sdk,'-Os','-ffreestanding','-fno-stack-protector',
             '-fno-builtin','-fno-common','-ffunction-sections','-fdata-sections','-DPLQ110_RAM_ONLY=1',
             '-I',work,'-I',HERE,'-I',a.MINI,'-I',a.BOOT]
    objects = []
    for name,path in (('init',work/'init.c'),('base-mount',HERE/'aux_mount_info.c'),('apple-mount',HERE/'apple_mount.c'),
                      ('mini',a.MINI/'mini.c'),('start',work/'start.S')):
        obj = work/(name+'.o')
        a.run([*flags,'-c',path,'-o',obj])
        objects.append(obj)
    exe = work/'init'
    a.run([a.xcrun('ld-classic'),'-arch','arm64','-static','-e','_start','-no_uuid','-dead_strip','-pagezero_size',
           '0x100000000','-platform_version','ios','16.0',ver,'-o',exe,*objects])
    a.run(['/usr/bin/codesign','--force','--sign','-','--identifier',a.IDENT,'--timestamp=none',exe])
    return exe


def signed_init(exe):
    data = a.take(exe,192<<10)
    a.need(struct.unpack_from('<IIII',data) == (0xfeedfacf,0x100000c,0,2), 'wrong arm64 program')
    count, size = struct.unpack_from('<II',data,16)
    a.need(0<count<=32 and 32+size <= len(data), 'bad load command table')
    i, cmds, sig, entry, spans = 32, [], None, None, []
    for _ in range(count):
        cmd, n = struct.unpack('<II',apple.window(data,i,8))
        a.need(n>=8 and n%8==0 and i+n<=32+size,'invalid load command')
        row=apple.window(data,i,n); i+=n;cmds.append(cmd)
        if cmd==0x1d:
            a.need(sig is None and n==16,'repeated signature')
            sig=apple.window(data,*struct.unpack_from('<II',row,8))
        if cmd==5:
            a.need(n==288 and struct.unpack_from('<2I',row,8)==(6,68),'wrong entry state')
            entry,=struct.unpack_from('<Q',row,16+32*8)
        if cmd==0x19:
            va,vm_sz,off,fs=struct.unpack_from('<4Q',row,24)
            mx,prot=struct.unpack_from('<II',row,56)
            a.need(off+fs<=len(data) and fs<=vm_sz and prot&6!=6,'invalid program segment')
            if prot&4:spans.append((va,va+fs))
    a.need(i==size+32 and cmds.count(5)==1 and not set(cmds)&{0xc,0xe,0x80000018,0x80000028} and
           any(lo<=entry<hi for lo,hi in spans) and sig is not None,'non-static or invalid entry')
    magic,limit,n=struct.unpack_from('>III',sig)
    a.need(magic==0xfade0cc0 and 1<=n<=12 and 12+8*n<=limit<=len(sig),'bad signature bounds')
    entries=[struct.unpack_from('>II',sig,12+j*8) for j in range(n)]
    a.need(len([o for k,o in entries if k==0])==1 and not any(k in (5,7) for k,_ in entries),'entitlement or duplicate CD')
    pos=next(o for k,o in entries if k==0)
    m,l,_,flags,ho,io,_,ns,cl=struct.unpack_from('>9I',sig,pos)
    cd=apple.window(sig[:limit],pos,l);w,t,_,page=struct.unpack_from('>4B',cd,36)
    a.need(m==0xfade0c02 and flags==2 and apple.string(cd,io,128)==a.IDENT and w==32 and t==2 and 12<=page<=16 and
           cl==len(data)-len(sig) and ns==(cl+(1<<page)-1)>>page,'bad CodeDirectory')
    for j in range(ns):
        a.need(hashlib.sha256(data[j<<page:min((j+1)<<page,cl)]).digest()==apple.window(cd,ho+j*w,w),'changed signed page')
    a.run(['/usr/bin/codesign','--verify','--strict',exe])
    syms=set(a.run([a.xcrun('llvm-nm'),'-j',exe]).decode().split())
    a.need({'_plq110_aux_mounts','_plq110_apple_mount','_plq110_apple_filemount','_mount','_getpid','_read','_open','_reboot'}<=syms and
           not syms&(a.FORBIDDEN-{'_mount'}) and all(n not in data for n in a.UNWANTED if n!=b'/sbin/launchd'),
           'unexpected syscall, storage or entry route')
    for marker in (a.SUCCESS,SUCCESS,'APPLE 23G90 APFS MOUNT RO NOEXEC OK','APPLE STOP MOUNT errno %d',
                   'APPLE STOP %s READ errno %d at %u','APPLE STOP %s SHA256'):
        a.need(data.count(marker.encode()+b'\n\0')==1,'unbound project marker')
    return {'sha256':a.sha(data),'bytes':len(data),'cdhash':a.sha(cd)[:40],'code_directory_sha256':a.sha(cd),
            'identifier':a.IDENT,'entitlements':False,'strict_codesign':True,'real_static_arm64_unixthread':True}


def create_image(work, exe, buffer):
    root=work/'root';root.mkdir()
    for p in ('sbin','etc','ios'): (root/p).mkdir()
    (root/'sbin/init').write_bytes(a.take(exe,192<<10))
    (root/'etc/plq110-ram.conf').write_bytes(a.CONF)
    (root/STORE[1:]).write_bytes(buffer)
    mode=work/'mode.tsv';mode.write_bytes(MODE);root.chmod(0o555)
    image=work/IMAGE
    try:
        a.run([sys.executable,a.APFS/'mkapfs.py','--blocks','1024','--time','1683900000','-o',image,
               VOLUME+'='+str(root)+',manifest='+str(mode)])
    finally:
        root.chmod(0o700)
    return image


def readback(image,buffer):
    raw=a.take(image,a.SIZE)
    a.need(len(raw)==a.SIZE and a.sha(raw)==MD1_PIN and raw[32:36]==b'NXSB' and raw[72:88]==NX,
           'wrong released auxiliary image, geometry or UUID')
    sys.path.insert(0,str(a.APFS))
    try: ap=importlib.import_module('apfs_reader')
    finally: sys.path.pop(0)
    a.need(Path(ap.__file__).resolve()==a.APFS/'apfs_reader.py','wrong APFS reader')
    with closing(ap.Container(str(image))) as c:
        vols=c.volumes();a.need(c.block_size==4096 and len(vols)==1 and vols[0].volname==VOLUME,'unexpected auxiliary volume')
        v=vols[0];data={};occupied={};wanted={'/':{'sbin','etc','ios'},'/etc':{'plq110-ram.conf','ios-root.blocks'},'/ios':set(),'/sbin':{'init'}}
        for name in (*wanted,'/sbin/init','/etc/plq110-ram.conf',STORE):
            hit=v.lookup(name);a.need(hit is not None,'missing '+name);ino=v.inode(hit[0])
            mode=0o40555 if name in wanted else 0o100555 if name=='/sbin/init' else 0o100444
            a.need((ino.mode,ino.owner,ino.group)==(mode,0,0),'wrong inode ownership or type '+name)
            if name in wanted:
                a.need({s for s,_,_ in v.dir_entries(hit[0])}==wanted[name],'unexpected siblings '+name);continue
            a.need(ino.is_reg and ino.nlink==1 and 0<ino.size<=a.SIZE,'wrong regular file')
            data[name]=ino.contents()
            a.need(len(data[name])==ino.size and a.run([a.SEVEN,'x','-tAPFS','-spd','-so',image,name[1:]])==data[name],
                   'independent APFS readback failed')
            extents=v.extents(ino.private_id)
            for _,n,b in extents:
                a.need(n>0 and n%4096==0 and 0<b<1024 and b+n//4096<=1024,'out-of-range file allocation')
                for k in range(b,b+n//4096):
                    a.need(k not in occupied,'overlapping normal file extents')
                    occupied[k]=name
            if name==STORE:
                ext=extents
                a.need(len(buffer)%4096==0 and not ino.is_sparse and not ino.decmpfs and len(ext)==1 and
                       ext[0][0]==0 and ext[0][1]==len(buffer),'block table has multiple or invalid extents')
                offset=ext[0][2]*4096
                a.need(offset==0x5b000 and ext[0][1]==0x155000 and offset+ext[0][1]<=len(raw) and
                       raw[offset:offset+len(buffer)]==buffer,
                       'extent outside regular file')
        a.need(data[STORE]==buffer and data['/etc/plq110-ram.conf']==a.CONF,'changed auxiliary data')
    with tempfile.TemporaryDirectory(dir=image.parent) as tmp:
        exe=Path(tmp)/'init';exe.write_bytes(data['/sbin/init']);signed=signed_init(exe)
    return {'image':IMAGE,'bytes':len(raw),'sha256':a.sha(raw),'md0_sha256':a.MD0_SHA,'nx_uuid':NX.hex(),
            'aux_init':signed,'root_owned':True,'block_file':{'path':STORE,'offset_bytes':offset,'length_bytes':len(buffer),
            'extent_allocated_bytes':ext[0][1],'sha256':a.sha(buffer),'single_plain_extent':True},
            'mount_device':'/dev/osroot0','mountpoint':MOUNT,'mount_flags':FLAGS,'expected_os_nx_uuid':OS_NX.hex(),
            'source_filesystem_uuid':FS_UUID,'expected_files':{k:{'bytes':v[0],'sha256':v[1]} for k,v in apple.FILES.items()},
            'success_line':SUCCESS,'apple_executables_run':False,'guest_execution':False,'device_access':False}


def source_buffer(block_file):
    path=Path(block_file)
    a.need(not path.is_symlink(),'refusing a source symlink')
    data=a.take(path,MAX_BUFFER)
    magic,version,bs,logical,count,off,src=struct.unpack('<8sIIQII32s',apple.window(data,0,64))
    a.need(magic==b'PLQOSRC1' and version==1 and bs==4096 and logical==SOURCE_SIZE and
           src.hex()==SOURCE_SHA and 0<count<MAX_BUFFER//bs and off==((64+4*count+bs-1)&~(bs-1)) and
           off+count*bs==len(data),'bad source package dimensions or identity')
    lbas=struct.unpack('<'+str(count)+'I',apple.window(data,64,4*count))
    a.need(lbas[0]==0 and lbas[-1]<logical//bs and all(x<y for x,y in zip(lbas,lbas[1:])) and
           not any(data[64+4*count:off]),'unexpected source map order, range or padding')
    volume=a.ROOT/apple.INPUT/'os.dmg'
    a.need(not volume.is_symlink() and volume.is_file() and volume.stat().st_size==logical,'wrong local source')
    receipt=json.loads(apple.take(volume.parent/'verified-volumes.json',4096,apple.VOLUME_RECEIPT))
    a.need(receipt['volumes']['os']['sha256']==SOURCE_SHA and receipt['volumes']['os']['aea_content_authenticated'],
           'source authentication receipt missing')
    with volume.open('rb') as original:
        for i,lba in enumerate(lbas):
            original.seek(lba*bs)
            a.need(original.read(bs)==data[off+i*bs:off+(i+1)*bs], 'source differs at original logical block '+str(lba))
    a.need(data[off+32:off+36]==b'NXSB' and data[off+72:off+88]==OS_NX,'different Apple NX superblock')
    a.need(BLOCK_PIN is not None and a.sha(data)==BLOCK_PIN,'source block set has not been approved')
    return data, {'format':'PLQOSRC1','source_logical_bytes':logical,'source_sha256':SOURCE_SHA,'present_count':count,
                  'data_offset':off,'sha256':a.sha(data),'each_block_matches_verified_os':True,
                  'missing_blocks_are_not_covered':True}


def descriptor(out,block_file,review):
    f=review['block_file']
    return {'md1_path':str((out/IMAGE).absolute()),'pack_path':str(Path(block_file).resolve(strict=True)),
            'file_path':f['path'],'md1_sha256':review['sha256'],'pack_sha256':f['sha256'],'offset':f['offset_bytes'],
            'source_path':str(a.ROOT/apple.INPUT/'os.dmg')}


def build(out,block_file):
    out=Path(out).absolute()
    a.need(not os.path.lexists(out),'choose a fresh private output directory')
    buffer,source=source_buffer(block_file)
    out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        temp=Path(tmp);reports=[]
        for i in (1,2):
            w=temp/str(i);w.mkdir(mode=0o700)
            exe=compile_init(w/'obj');program=signed_init(exe)
            a.need(program['sha256']==PROGRAM_PIN,'changed reviewed signed project init')
            image=create_image(w,exe,buffer)
            r=readback(image,buffer);a.need(r['aux_init']==program,'embedded program mismatch')
            reports.append(r)
        a.need(reports[0]==reports[1],'two independent cold builds differ')
        record=dict(reports[0],schema='plq110-original-apple-ro-volume-v1',source=source,identical_cold_builds=2)
        publish=temp/'release';publish.mkdir(mode=0o700)
        (publish/IMAGE).write_bytes(a.take(image,a.SIZE));(publish/'project-init').write_bytes(a.take(exe,192<<10))
        (publish/'review.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
        (publish/'kernel-inputs.json').write_text(json.dumps(descriptor(out,block_file,record),indent=2,sort_keys=True)+'\n')
        publish.rename(out)
    return record


def check(out,block_file):
    out=Path(out)
    buffer,source=source_buffer(block_file)
    published=json.loads(a.take(out/'review.json',16384))
    verified=dict(readback(out/IMAGE,buffer),schema='plq110-original-apple-ro-volume-v1',source=source,identical_cold_builds=2)
    a.need(verified==published and signed_init(out/'project-init')==verified['aux_init'] and
           verified['aux_init']['sha256']==PROGRAM_PIN and json.loads(a.take(out/'kernel-inputs.json',4096))==
           descriptor(out,block_file,verified),'release does not match actual source/readback')
    return verified


if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('build','check'))
    p.add_argument('--out',required=True,type=Path);p.add_argument('--block-file',required=True,type=Path)
    args=p.parse_args();r=(build if args.action=='build' else check)(args.out,args.block_file)
    print(r['image'],r['bytes'],r['sha256'],r['block_file']['offset_bytes'],r['block_file']['length_bytes'])
