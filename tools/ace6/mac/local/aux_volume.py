"""Build and read back the PLQ110 project init on a 4 MiB APFS auxiliary disk. Never execute a guest."""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
U=ROOT/'hackios-xnu-userland'
USR=U/'userland'
BOOT=USR/'src/boot'
MINI=USR/'libmini'
APFS=U/'tools/apfs'
IMAGE='ace6-aux.apfs'
MD0=ROOT/'out/ace6/mac-build/stage0-mac/ace6-stage0.apfs'
SEVEN=ROOT/'out/ace6/mac-tools/bin/7zz'
VOLUME='PLQ110Aux'
SIZE=4194304
MD0_SHA='83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb'
IMAGE_SHA='4d296462cefd6373f932ecd2f194a8c73ad24750ee46847257d0196fed244183'
INIT_SHA='2e7dfcc5c4d1261075ff5ff8394b7b3b5f2d33a64c172755cac999bd254baede'
CD_SHA='fa521c16d54bc7a331ef2a4b11296571af7c768e0afb9f82cf4ef48417eff337'
ROOT_ID=bytes.fromhex('127d301f9a9d1f022e46bdd101ee18b9')
AUX_ID=bytes.fromhex('b5d8cd1623ea24b74551a838d3306b41')
CONF=b'board=PLQ110\nroot=md0\naux=md1\nbackend=none\n'
SUCCESS='PLQ110 AUX INIT PID1 MD1 RO FILE OK'
IDENT='org.ace6.plq110.ram-init'
MODE=b'040555\t0\t0\tetc\n040555\t0\t0\tsbin\n100444\t0\t0\tetc/plq110-ram.conf\n100555\t0\t0\tsbin/init\n'
SOURCES={BOOT/'init.c':'87c60325bda67f087a3edae96a9542cf29ecdf0d687a1ad3f45eef02696e301f',
         MINI/'mini.c':'9a03953fcd552a1243cb80b8cec706319240b3e6e5b453d17e3834b229b70f9e',
         MINI/'mini.h':'39d376b39c395158203ba2322f0953a6887e9b8963a4ba7451def159593fe19f',
         MINI/'start.S':'75024af4f60a89ff82269a7076be303bcb50779f9f1d4ef504231bcf4ea1012c',
         APFS/'mkapfs.py':'7617330d26d353d7bc8129896eefb364791c36572f5cfd912cb2ccf3749c3038',
         APFS/'apfs_super.py':'65e5a0bcb9e320f98e0a352a76030c83fa6bf7acda93567ff80861e891d95463',
         APFS/'apfs_reader.py':'320166219e83fcf3db2fc2c0b9ff374d77921e8fc1ff864dbeaff36408ca33ae'}
UNWANTED=(b'/dev/ufs',b'/dev/rufs',b'/dev/disk',b'/private/var',b'/System/Library',b'/dev/mem',b'/dev/kmem',
          b'kern.apfs_synthetic',b'/dev/rdisk',b'/sbin/launchd',b'/annibale/LaunchDaemons',b'configure_inject')
FORBIDDEN={'_mount','_unmount','_mknod','_symlink','_unlink','_chroot','_execve','_ioctl','_sysctlbyname',
           '_chmod','_mmap','_pwrite','_mkdir','_open_dprotected_np','_posix_spawn','_system','_socket','_fork','_pipe'}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def take(p,n):
    size=p.stat().st_size;need(p.is_file() and 0<size<=n,'missing or unexpectedly large '+p.name)
    return p.read_bytes()
def sha(data): return hashlib.sha256(data).hexdigest()
def run(args):
    result=subprocess.run([str(a) for a in args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    if result.returncode:
        raise ValueError(Path(str(args[0])).name+' failed: '+result.stderr.decode('utf8','replace')[-1800:])
    return result.stdout
def xcrun(a): return run(['/usr/bin/xcrun','-f',a]).decode().strip()
def once(s,old,new):
    need(s.count(old)==1,'unexpected project init source')
    return s.replace(old,new)
def sources():
    for path,pin in SOURCES.items():
        need(sha(take(path,128<<10))==pin,'changed project source '+path.name)
    need(sha(take(SEVEN.resolve(strict=True),4<<20))=='e65198aa8adae83dc9ac78cdbc77639bfc23023c59c57827beb2b64d9663bc49','independent APFS reader changed')
    disk=take(MD0,SIZE)
    need(len(disk)==SIZE and sha(disk)==MD0_SHA and disk[72:88]==ROOT_ID and ROOT_ID!=AUX_ID,'incorrect original RAM root')
    need(hashlib.sha256((IMAGE+'container').encode()).digest()[:16]==AUX_ID,'auxiliary container seed changed')
def board_source():
    s=take(BOOT/'init.c',65536).decode()
    start='/* ---- the iOS root volume on the phone\'s flash'
    s=once(s,start,'#ifndef PLQ110_RAM_ONLY\n'+start)
    main='int\nmain(int argc, char **argv, char **envp)'
    s=once(s,main,'#endif\n#ifdef PLQ110_RAM_ONLY\n#include "aux_init.inc"\n#endif\n'+main)
    dup='\tdup2(fd, 0);\n\tdup2(fd, 1);\n\tdup2(fd, 2);\n\tif (fd > 2)'
    s=once(s,dup,'#ifdef PLQ110_RAM_ONLY\n\tint d0=dup2(fd,0), d1=dup2(fd,1), d2=dup2(fd,2);\n#else\n'+dup.split('\tif')[0]+'#endif\n\tif (fd > 2)')
    mark='\t/* Not process 1: a command runner'
    s=once(s,mark,'#ifdef PLQ110_RAM_ONLY\n\treturn plq110_aux_profile(argc,argv,fd>=0 && d0==0 && d1==1 && d2==2);\n#else\n'+mark)
    return once(s,'\treturn failures != 0;\n}', '\treturn failures != 0;\n#endif\n}')
def header(name,data): return '#define '+name+' {'+','.join(str(b) for b in data)+'}\n'
def compile_init(work):
    work.mkdir(mode=0o700)
    (work/'init.c').write_text(board_source())
    # Keep the project's original entry, BSD syscall trampoline and errno return. This
    # profile has no child processes or pipes, so it needs neither extra entry point.
    asm=take(MINI/'start.S',4096).decode()
    left='/* fork returns twice;'; right='Lerror:'
    need(asm.count(left)==asm.count(right)==1 and asm.index(left)<asm.index(right),'unrecognized startup assembly')
    (work/'start.S').write_text(asm[:asm.index(left)]+asm[asm.index(right):])
    (work/'aux-volumes.h').write_text(header('PLQ_ROOT_NX',ROOT_ID)+header('PLQ_AUX_NX',AUX_ID))
    cc=xcrun('clang');ld=xcrun('ld-classic')
    sdk=run(['/usr/bin/xcrun','--sdk','iphoneos','--show-sdk-path']).decode().strip()
    ver=run(['/usr/bin/xcrun','--sdk','iphoneos','--show-sdk-version']).decode().strip()
    clang=[cc,'-target','arm64-apple-ios16.0','-isysroot',sdk,'-Os','-ffreestanding','-fno-stack-protector','-fno-builtin',
           '-fno-common','-ffunction-sections','-fdata-sections','-DPLQ110_RAM_ONLY=1','-I',HERE,'-I',work,'-I',MINI,'-I',BOOT]
    objs=[]
    for name,src in [('init',work/'init.c'),('mount-info',HERE/'aux_mount_info.c'),('mini',MINI/'mini.c'),('start',work/'start.S')]:
        obj=work/(name+'.o');run([*clang,'-c',src,'-o',obj]);objs.append(obj)
    exe=work/'init'
    run([ld,'-arch','arm64','-static','-e','_start','-no_uuid','-dead_strip','-pagezero_size','0x100000000',
         '-platform_version','ios','16.0',ver,'-o',exe,*objs])
    run(['/usr/bin/codesign','--force','--sign','-','--identifier',IDENT,'--timestamp=none',exe])
    return exe

def macho(path):
    data=take(path,192<<10)
    need(len(data)>=32 and struct.unpack_from('<4I',data)==(0xfeedfacf,0x100000c,0,2),'wrong arm64 executable')
    count,csz=struct.unpack_from('<II',data,16);need(0<count<=32 and 32+csz<=len(data),'bad Mach-O commands')
    p=32;cmds=[];sig=None;segments=[];entry=None
    for _ in range(count):
        c,s=struct.unpack_from('<II',data,p);need(s>=8 and p+s<=32+csz,'invalid load command')
        cmds.append(c)
        if c==0x19:
            seg=data[p+8:p+24].split(b'\0')[0].decode();va,span,off,fs=struct.unpack_from('<4Q',data,p+24)
            maxprot,prot=struct.unpack_from('<II',data,p+56);need(not (prot&2 and prot&4) and off+fs<=len(data),'W+X mapping or invalid file extent')
            segments.append((seg,va,span,off,fs,prot))
        if c==5:
            need(s==288 and struct.unpack_from('<II',data,p+8)==(6,68),'arm64 UNIXTHREAD required')
            entry=struct.unpack_from('<Q',data,p+16+32*8)[0]
        if c==0x1d:
            need(sig is None and s==16,'duplicate code signature')
            off,sz=struct.unpack_from('<II',data,p+8);need(0<off and off+sz<=len(data),'invalid code signature range')
            sig=(off,sz)
        p+=s
    need(p==32+csz and cmds.count(5)==1 and 0xe not in cmds and 0xc not in cmds and 0x80000028 not in cmds and sig,
         'requires dyld, dependencies, or a missing static entry')
    need(any(seg=='__TEXT' and prot&4 and va<=entry<va+fs for seg,va,_,_,fs,prot in segments),'entry outside real executable segment')
    off,sz=sig;blob=data[off:off+sz];magic,total,num=struct.unpack_from('>III',blob)
    need(magic==0xfade0cc0 and 1<=num<=12 and 12+8*num<=total<=len(blob),'bad signed superblob')
    # Project signing is ad-hoc. It establishes code identity, never target authorization.
    slots=[struct.unpack_from('>II',blob,12+8*i) for i in range(num)]
    need(len([i for kind,i in slots if kind==0])==1 and all(kind not in (5,7) for kind,_ in slots),'unexpected entitlement or CodeDirectory')
    pos=next(i for kind,i in slots if kind==0);need(pos+44<=total,'bad CodeDirectory offset')
    mg,ln,ver,flags,ho,io,special,n,limit=struct.unpack_from('>9I',blob,pos)
    hsize,ht,platform,page=struct.unpack_from('>4B',blob,pos+36);cd=blob[pos:pos+ln]
    need(mg==0xfade0c02 and ver>=0x20100 and flags&2 and 0<io<ln and cd[io:].split(b'\0')[0]==IDENT.encode() and
         ht==2 and hsize==32 and 12<=page<=16 and limit==off and 0<n==(limit+(1<<page)-1)//(1<<page) and
         ho+n*hsize<=ln<=total-pos,'unexpected CodeDirectory format')
    for i in range(n):
        need(hashlib.sha256(data[i*(1<<page):min((i+1)*(1<<page),limit)]).digest()==cd[ho+i*hsize:ho+(i+1)*hsize],
             'invalid signed executable page')
    run(['/usr/bin/codesign','--verify','--strict',path])
    syms={line.split()[-1] for line in run([xcrun('llvm-nm'),'-j',path]).decode().splitlines() if line}
    need(not (syms&FORBIDDEN) and not any(x in data for x in UNWANTED) and data.count(SUCCESS.encode()+b'\n\0')==1,
         'unexpected donor syscall, storage path, system handoff or evidence line')
    need({'_start','_main','_getpid','_read','_open','_close','_fstat','_lstat','_mini_syscall','_reboot','_plq110_aux_mounts'}<=syms,
         'missing project entry, identity, filesystem or terminal call')
    return dict(bytes=len(data),sha256=sha(data),identifier=IDENT,code_directory_sha256=sha(cd),cdhash=sha(cd)[:40],
                signed_pages=n,page_bytes=1<<page,standalone_arm64_unixthread=True,entitlements=False,signature='ad-hoc',strict_codesign=True)
def create_image(work,image,exe):
    root=work/'root';root.mkdir(mode=0o700)
    for name in ('sbin','etc'):(root/name).mkdir()
    (root/'sbin/init').write_bytes(take(exe,192<<10));(root/'etc/plq110-ram.conf').write_bytes(CONF)
    root.chmod(0o555)
    mode=work/'mode.tsv';mode.write_bytes(MODE)
    run([sys.executable,APFS/'mkapfs.py','--blocks','1024','--time','1683900000','-o',image,VOLUME+'='+str(root)+',manifest='+str(mode)])
    root.chmod(0o700)

def readback(image):
    need(image.name==IMAGE and image.is_file() and not image.is_symlink() and image.stat().st_size==SIZE,'wrong auxiliary size/path')
    raw=take(image,SIZE);need(raw[32:36]==b'NXSB' and raw[72:88]==AUX_ID and struct.unpack_from('<IQ',raw,36)==(4096,1024),
                              'wrong APFS container geometry or UUID')
    sys.path.insert(0,str(APFS))
    try: reader=importlib.import_module('apfs_reader')
    finally:sys.path.pop(0)
    need(Path(reader.__file__).resolve()==APFS/'apfs_reader.py','unexpected filesystem reader')
    c=reader.Container(str(image))
    try:
        vols=list(c.volumes());need(len(vols)==1 and vols[0].volname==VOLUME,'incorrect APFS volume')
        vol=vols[0];files={}
        expected={'/':0o40555,'/sbin':0o40555,'/etc':0o40555,'/sbin/init':0o100555,'/etc/plq110-ram.conf':0o100444}
        for name,mode in expected.items():
            hit=vol.lookup(name);need(hit is not None,'missing normal APFS path');ino=vol.inode(hit[0])
            need((ino.mode,ino.owner,ino.group)==(mode,0,0),'bad APFS inode metadata '+name)
            if ino.is_dir:
                children={n for n,_,_ in vol.dir_entries(hit[0])}
                need(children=={'/':{'sbin','etc'},'/sbin':{'init'},'/etc':{'plq110-ram.conf'}}[name], 'unexpected files on the APFS')
            else:
                need(ino.is_reg,'non-regular project object');data=ino.contents();need(len(data)==ino.size,'incorrect file read')
                independent=run([SEVEN,'x','-so',image,name[1:]])
                need(data==independent,'the two APFS readers disagree')
                files[name]=data
    finally:c.close()
    need(files['/etc/plq110-ram.conf']==CONF,'incorrect board configuration bytes')
    with tempfile.TemporaryDirectory() as td:
        extract=Path(td)/'init';extract.write_bytes(files['/sbin/init']);program=macho(extract)
    return dict(image=IMAGE,bytes=SIZE,sha256=sha(raw),container_nx_uuid=AUX_ID.hex(),volume=VOLUME,apfs_block_size=4096,
                original_md0_sha256=MD0_SHA,original_md0_nx_uuid=ROOT_ID.hex(),aux_init=program,file_sha256=sha(CONF),
                root_owned_entries={k:oct(v) for k,v in expected.items()},same_bytes_with_sevenzip=True,
                runtime_success_string=SUCCESS,target_exec_authorization='unproven; unchanged native kernel policy decides',
                read_only_mount_by_original_stage0=True,full_apple_system_or_services=False,guest_execution=False,device_access=False)

def build(output):
    need(not os.path.lexists(output),'choose a new private output directory')
    sources();output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as td:
        tmp=Path(td);reports=[];names=[]
        for count in (1,2):
            w=tmp/str(count);w.mkdir();exe=compile_init(w/'obj');macho(exe)
            image=w/IMAGE;create_image(w,image,exe);reports.append(readback(image));names.append(image)
        need(reports[0]==reports[1] and reports[0]['sha256']==IMAGE_SHA and reports[0]['aux_init']['sha256']==INIT_SHA and
             reports[0]['aux_init']['code_directory_sha256']==CD_SHA,'cold compiles disagree with the pinned release')
        result=tmp/'final';result.mkdir(mode=0o700);(result/IMAGE).write_bytes(take(names[0],SIZE))
        reports[0]['identical_cold_builds']=2
        (result/'review.json').write_text(json.dumps(reports[0],indent=2)+'\n');result.rename(output)
    return reports[0]
def check(out):
    report=json.loads(take(out/'review.json',16384));expected=readback(out/IMAGE)
    need(report==dict(expected,identical_cold_builds=2) and expected['sha256']==IMAGE_SHA and
         expected['aux_init']['sha256']==INIT_SHA and expected['aux_init']['code_directory_sha256']==CD_SHA,
         'review or actual auxiliary disk differs from the independently pinned release')
    return report

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=('build','check'))
    parser.add_argument('--out',type=Path,required=True);a=parser.parse_args()
    r=(build if a.action=='build' else check)(a.out.absolute())
    print(IMAGE,r['bytes'],r['sha256'])
