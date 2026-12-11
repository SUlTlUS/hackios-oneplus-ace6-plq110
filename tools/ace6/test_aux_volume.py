"""Compile and inspect the genuine project init and its APFS. Never execute the target process."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'mac/local'))
import aux_volume as v

CALLS={'_plq110_aux_mounts':(345,346),'_nx_uuid':(220,),'__exit':(1,),'_read':(3,),'_open':(5,),
       '_close':(6,),'_dup2':(90,),'_getpid':(20,),'_lstat':(340,),'_fstat':(339,),'_reboot':(55,),'_out_flush':(4,)}


def linked(dis):
    symbols={};name=None
    for line in dis.splitlines():
        m=re.fullmatch(r'[0-9a-f]+ <([^>]+)>:',line)
        if m:
            name=m[1];symbols[name]=[];continue
        m=re.fullmatch(r'\s*([0-9a-f]+):\s+(\S+)\s*(.*)',line)
        if m and name:symbols[name].append((int(m[1],16),m[2],m[3].split(';')[0].strip()))
    calls={};svc=[];opens=[];halts=[]
    def literal(inst,i,reg):
        # Look back within one basic block. The first write to that register must be a constant.
        for _,op,args in inst[max(0,i-16):i][::-1]:
            if op.startswith('b') or op in ('ret','cbz','cbnz','tbz','tbnz'):
                break
            if re.match(r'[xw]'+str(reg)+r',',args):
                m=re.fullmatch(r'w'+str(reg)+r', #(0x[0-9a-f]+|[0-9]+)',args)
                v.need(op=='mov' and m is not None,'variable argument before call')
                return int(m[1],0)
        raise ValueError('no literal call argument in basic block')
    for name,inst in symbols.items():
        for i,(pc,op,args) in enumerate(inst):
            v.need(op not in ('blr','blraa','blrab','smc','hvc','msr'),'different indirect or privileged instruction')
            if op=='svc':svc.append((name,args))
            if op in ('b','bl') and args.endswith('<_mini_syscall>'):calls.setdefault(name,[]).append(literal(inst,i,0))
            if name=='_main' and op=='bl' and args.endswith('<_open>'):opens.append(literal(inst,i,1))
            if name=='_main' and op=='bl' and args.endswith('<_reboot>'):halts.append(literal(inst,i,0))
    result={k:tuple(x) for k,x in calls.items()}
    v.need(result==CALLS and svc==[('_mini_syscall','#0x80')] and opens==[2,0] and halts==[8],
           'unexpected reachable system interface, open mode or terminal reboot action')
    return dict(callsites=sum(map(len,result.values())),syscall_numbers=sorted(n for seq in result.values() for n in seq),
                one_svc80=True,console_and_file_open_flags=opens,sole_reboot_flags=halts)


def native_readback(tmp,image):
    p=Path(tmp);tool=p/'apfs-tool';kernel=v.ROOT/'hackios-xnu-kernel'
    build=v.APFS/'build-tool.sh'
    v.need(v.sha(v.take(build,4096))=='5e5cb4dd92dca55650693bd129ff2e269a2875b17fe7c4e94f4529c51cee242a','changed host build recipe')
    for s,h in [('apfs_lib.c','241e4aceb0ddae4511e0ab0675f3c918d0fa5e376e5cd58e7df58e235fbb968b'),
                ('apfs_format.h','b6133e8d6b022e167f2acc431d565d0a811c7cdf11c5d9e503bfd43d40d64dfb')]:
        v.need(v.sha(v.take(kernel/'xnu/files/bsd/miscfs/apfs'/s,300000))==h,'wrong kernel APFS reader')
    e={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','TMPDIR':str(p),'LC_ALL':'C'}
    def run(cmd):
        return subprocess.run([str(a) for a in cmd],cwd=p,env=e,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              check=True,timeout=150).stdout
    run(['/bin/bash',build,tool])
    info=run([tool,'info',image]).decode()
    v.need('APFS container, block size 4096, 1024 blocks' in info and 'newest checkpoint xid 1' in info and
           v.VOLUME in info,'different APFS container/checkpoint')
    directory=set(line.split()[-1] for line in run([tool,'ls',image,'/']).decode().splitlines())
    v.need(directory=={'sbin','etc'},'unexpected directory contents')
    rows={}
    for path,mode,digest in [('/sbin/init','100555',v.INIT_SHA),('/etc/plq110-ram.conf','100444',v.sha(v.CONF))]:
        meta=run([tool,'stat',image,path]).decode()
        v.need(re.search(r'^mode\s+'+mode+r'\s+uid 0\s+gid 0$',meta,re.M),'unexpected kernel-reader mode or ownership')
        raw=run([tool,'cat',image,path]);v.need(v.sha(raw)==digest,'kernel APFS reader found different file bytes')
        rows[path]=dict(mode=mode,uid=0,gid=0,bytes=len(raw),sha256=digest)
    v.need(v.sha(v.take(image,v.SIZE))==v.IMAGE_SHA,'read-only image changed')
    return rows


@unittest.skipUnless(sys.platform=='darwin' and v.MD0.is_file() and v.SEVEN.is_file(),'requires the local Xcode and fixed RAM inputs')
class AuxiliaryVolume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup);cls.base=Path(cls.tmp.name).resolve()
        cls.out=cls.base/'release';cls.result=v.build(cls.out);cls.image=cls.out/v.IMAGE
        cls.exe=cls.base/'readback-init';cls.exe.write_bytes(v.run([v.SEVEN,'x','-so',cls.image,'sbin/init']))
        cls.dis=v.run([v.xcrun('llvm-objdump'),'-d','--no-show-raw-insn',cls.exe]).decode()

    def test_repeatable_apfs_and_binary_signatures(self):
        r=v.check(self.out)
        self.assertEqual((r['sha256'],r['bytes'],r['identical_cold_builds']),(v.IMAGE_SHA,4194304,2))
        self.assertEqual((r['aux_init']['sha256'],r['aux_init']['code_directory_sha256']),(v.INIT_SHA,v.CD_SHA))
        self.assertNotEqual(r['container_nx_uuid'],r['original_md0_nx_uuid'])
        self.assertFalse(r['device_access'] or r['guest_execution'] or r['full_apple_system_or_services'])

    def test_native_kernel_apfs_reader_reads_the_real_files(self):
        with tempfile.TemporaryDirectory(dir=self.base) as t:
            members=native_readback(t,self.image)
        self.assertEqual(members['/sbin/init']['bytes'],51968)
        self.assertEqual(members['/etc/plq110-ram.conf']['bytes'],len(v.CONF))

    def test_actual_machine_code_limits_the_system_calls(self):
        self.assertEqual(linked(self.dis)['callsites'],13)
        changed,n=re.subn(r'(mov\s+w0, #)0x159\b',r'\g<1>0x15b',self.dis)
        self.assertEqual(n,1)
        with self.assertRaises(ValueError):linked(changed)

    def test_rejects_a_changed_signed_page(self):
        damaged=self.base/'damaged-init';raw=bytearray(v.take(self.exe,192<<10));raw[0x3000]^=1;damaged.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'signed executable page'):v.macho(damaged)

    def test_rejects_a_different_container_uuid(self):
        d=self.base/'different-nx';d.mkdir();path=d/v.IMAGE;raw=bytearray(v.take(self.image,v.SIZE));raw[72]^=1;path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'geometry or UUID'):v.readback(path)

    def test_rejects_a_writable_manifest_or_different_configuration(self):
        for num,(attr,value) in enumerate([('MODE',v.MODE.replace(b'100444',b'100644')),('CONF',v.CONF+b'extension=1\n')]):
            d=self.base/f'altered-{num}';d.mkdir();image=d/v.IMAGE
            with patch.object(v,attr,value):v.create_image(d,image,self.exe)
            with self.assertRaisesRegex(ValueError,'inode metadata|configuration bytes'):v.readback(image)

    def test_existing_package_may_not_be_overwritten(self):
        with self.assertRaisesRegex(ValueError,'new private output'):v.build(self.out)


if __name__=='__main__':unittest.main()
