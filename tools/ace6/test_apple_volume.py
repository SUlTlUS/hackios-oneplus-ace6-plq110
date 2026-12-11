"""Static target checks and a native host test of the hash algorithm. No guest execution."""
from pathlib import Path
import hashlib
import importlib
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'mac/local'))
import apple_volume as v
SOURCE=Path(os.environ.get('PLQ110_APPLE_SOURCE_BLOCKS',
                           v.a.ROOT/v.apple.BUILD/'apple-blocks-gdi6mIcu/ios-root.blocks'))


def sections(dis):
    rows={}; name=None
    for line in dis.splitlines():
        heading=re.match(r'^[\da-f]+ <([^>]+)>:',line)
        if heading: name=heading[1];rows[name]=[];continue
        row=re.match(r'^([\da-f]+):\s+[\da-f]{8}\s+(\S+)\s*(.*)',line)
        if row and name:rows[name].append((row[2],row[3].split(';')[0].strip()))
    return rows


def flow(dis):
    s=sections(dis)
    def calls(n,target):
        return [i for i,(op,arg) in enumerate(s[n]) if op=='bl' and arg.endswith('<'+target+'>')]
    name='_plq110_apple_profile'
    m=calls(name,'_plq110_apple_mount');files=calls(name,'_plq110_apple_hash_file');done=calls(name,'_printf')
    v.a.need(len(m)==len(done)==1 and len(files)==2 and m[0]<files[0]<files[1]<done[0],'unverified completion sites')
    v.a.need([s[name][i+1][0] for i in (m[0],*files)]==['cbnz','cbnz','cbz'],'missing error branch')
    n='_plq110_apple_mount';call=calls(n,'_mount')
    v.a.need(len(call)==1 and s[n][call[0]-1]==('mov','w2, #0x1d') and s[n][call[0]+1][0]=='cbz',
             'different mount flags or skipped errno')
    n='_plq110_apple_hash_file'
    v.a.need(len(calls(n,'_open'))==1 and len(calls(n,'_read'))==2 and len(calls(n,'_fstat'))==1 and
             len(calls(n,'_plq110_apple_filemount'))==1 and len(calls(n,'_memcmp'))==1 and
             calls(n,'_read')[-1]<calls(n,'_apple_sha_end')[0]<calls(n,'_memcmp')[0],'different file verifier')
    v.a.need(sum(1 for rows in s.values() for op,arg in rows if op=='svc' and arg=='#0x80')==1,'wrong BSD entry')
    return True


class AppleVolume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(dir=v.a.ROOT/v.apple.BUILD)
        cls.addClassCleanup(cls.tmp.cleanup);cls.d=Path(cls.tmp.name)
        cls.exe=v.compile_init(cls.d/'obj')
        cls.dis=v.a.run([v.a.xcrun('llvm-objdump'),'-d',cls.exe]).decode()

    def test_signed_real_profile_and_machine_error_branches(self):
        self.assertEqual(v.signed_init(self.exe)['sha256'],v.PROGRAM_PIN)
        self.assertTrue(flow(self.dis))
        with self.assertRaises(ValueError):flow(self.dis.replace('w2, #0x1d','w2, #0x1'))

    def test_cold_recompile(self):
        other=v.compile_init(self.d/'second')
        self.assertEqual(v.signed_init(self.exe),v.signed_init(other))

    def test_damaged_project_code_page_is_rejected(self):
        data=bytearray(v.a.take(self.exe,192<<10));data[0x2100]^=1
        bad=self.d/'corrupt';bad.write_bytes(data)
        with self.assertRaises(ValueError):v.signed_init(bad)

    def test_native_sha256_empty_boundaries_and_two_real_originals(self):
        src=self.d/'host-sha.c';bin=self.d/'host-sha'
        src.write_text('#include <stdio.h>\n#include "apple_sha256.h"\n'
                       'int main(void){struct apple_sha256 s;unsigned char b[257],out[32];size_t n;'
                       'apple_sha_init(&s);while((n=fread(b,1,sizeof(b),stdin)))apple_sha_add(&s,b,n);'
                       'apple_sha_end(&s,out);return fwrite(out,1,32,stdout)!=32;}\n')
        sdk=v.a.run(['/usr/bin/xcrun','--sdk','macosx','--show-sdk-path']).decode().strip()
        v.a.run([v.a.xcrun('clang'),'-isysroot',sdk,'-O2','-I',v.HERE,src,'-o',bin])
        p=v.a.ROOT/v.apple.INPUT/'os.dmg';self.assertEqual(p.stat().st_size,v.SOURCE_SIZE)
        sys.path.insert(0,str(v.a.APFS))
        try: reader=importlib.import_module('apfs_reader')
        finally:sys.path.pop(0)
        with v.closing(reader.Container(str(p))) as c:
            vol=c.volumes()[0];originals=[]
            for path,spec in v.apple.FILES.items():
                ino=vol.inode(vol.lookup(path)[0]);self.assertEqual(ino.size,spec[0])
                data=ino.contents();self.assertEqual(hashlib.sha256(data).hexdigest(),spec[1]);originals.append(data)
        for data in [b'',b'abc',bytes(55),bytes(56),bytes(63),bytes(64),bytes(65),*originals]:
            res=subprocess.run([bin],input=data,capture_output=True,check=True,timeout=5)
            self.assertEqual(res.stdout,hashlib.sha256(data).digest())

    def test_rejects_unsigned_block_list_or_existing_target(self):
        invalid=self.d/'invalid-list';invalid.write_bytes(b'PLQOSRC1'+bytes(64))
        with self.assertRaises(ValueError):v.source_buffer(invalid)
        with self.assertRaises(ValueError):v.build(self.d,invalid)

    @unittest.skipUnless(SOURCE.is_file(),'real completed source map not supplied')
    def test_real_image_and_extent(self):
        source=SOURCE
        out=self.d/'new';r=v.build(out,source)
        self.assertEqual(v.check(out,source),r)
        f=r['block_file'];raw=v.a.take(out/v.IMAGE,v.a.SIZE)
        self.assertEqual(raw[f['offset_bytes']:f['offset_bytes']+f['length_bytes']],v.a.take(source,v.MAX_BUFFER))
        self.assertEqual(f['length_bytes'],f['extent_allocated_bytes'])
        self.assertTrue(f['single_plain_extent'])
        build=v.a.APFS/'build-tool.sh'
        v.pinned(build,4096,'5e5cb4dd92dca55650693bd129ff2e269a2875b17fe7c4e94f4529c51cee242a')
        tool=self.d/'apfs-tool'
        subprocess.run(['/bin/bash',build,tool],cwd=self.d,
                       env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','TMPDIR':str(self.d),'LC_ALL':'C'},
                       capture_output=True,check=True,timeout=120)
        self.assertEqual(v.a.run([tool,'cat',out/v.IMAGE,v.STORE]),v.a.take(source,v.MAX_BUFFER))
        self.assertEqual(v.a.run([tool,'cat',out/v.IMAGE,'/sbin/init']),v.a.take(self.exe,192<<10))
        change=bytearray(v.a.take(source,v.MAX_BUFFER));change[-1]^=1;bad=self.d/'wrong-block';bad.write_bytes(change)
        with self.assertRaises(ValueError):v.source_buffer(bad)


if __name__=='__main__':
    unittest.main()
