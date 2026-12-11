"""Test the pure pack parser and read planner, without starting XNU or a device."""
import ctypes
import errno
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE/'mac/ram'),str(HERE/'mac/local'),str(HERE)]
import apple_block_kernel as b


def make(lbas):
    count=len(lbas);start=(64+4*count+4095)&~4095
    h=b.HEADER.pack(b.MAGIC,1,b.BLOCK,b.LOGICAL,count,start,bytes.fromhex(b.ORIGINAL))
    ids=b''.join(struct.pack('<I',x) for x in lbas)
    return (h+ids).ljust(start,b'\0')+b''.join(bytes([i%251+1])*b.BLOCK for i in range(count))


class PackFormat(unittest.TestCase):
    def test_exact_format_and_bounds(self):
        ids=(0,2,b.LOGICAL//4096-1);raw=make(ids);self.assertEqual(b.unpack(raw),(ids,4096))
        for idx in (0,8,12,16,24,28,32,64+4*len(ids)):
            bad=bytearray(raw);bad[idx]^=1
            with self.subTest(offset=idx),self.assertRaises(ValueError):b.unpack(bytes(bad))
        for bad in (raw[:-1],raw+b'x',make((1,1)),make((4,2)),make((b.LOGICAL//4096,))):
            with self.assertRaises(ValueError):b.unpack(bad)

    def test_only_post_devfs_success_site_changes(self):
        src=b.e.read(b.SRC_MAIN/'src'/b.BSD,96<<10)
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp);p=out/'src'/b.BSD;p.parent.mkdir(parents=True);p.write_bytes(src)
            b.startup_source(out);new=p.read_bytes()
            self.assertEqual(new.replace(b'\n        else { annibale_sparse_init(); }',b''),src)
            with self.assertRaises(ValueError):b.startup_source(out)


class ActualCReadPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();d=Path(cls.tmp.name)
        ids=tuple(range(100,133))+(135,b.LOGICAL//4096-1);cls.raw=make(ids)
        cls.info=dict(offset=4096,length=len(cls.raw),present=len(ids),data_offset=4096,pack_sha256='00'*32)
        src=b.e.read(b.INC,32<<10).decode()
        constants=src[src.index('#define PLQ_SRC_BLOCK'):src.index('static const uint8_t *plq_src_pack;')]
        code=src[src.index('/* arm64 is little endian.'):src.index('static int plq_src_open(')]
        # Compile only the ordinary byte parser and range/copy loops for this host.
        c='#include <stdint.h>\n#include <string.h>\n#include <stdbool.h>\n#include <errno.h>\n'
        c+=b._header(cls.info).decode()+constants+code
        c+='\nint shape(const uint8_t*p) {return plq_src_table(p);}\n'
        c+='int readbuf(const uint8_t*p,uint64_t sector,uint32_t n,uint8_t*d) {return plq_src_copy(p,sector,n,d);}\n'
        (d/'native.c').write_text(c)
        subprocess.run(['/usr/bin/xcrun','clang','-std=c11','-O2','-dynamiclib',str(d/'native.c'),'-o',str(d/'native.dylib')],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=25)
        cls.lib=ctypes.CDLL(str(d/'native.dylib'));cls.lib.shape.argtypes=[ctypes.c_char_p]
        cls.lib.readbuf.argtypes=[ctypes.c_char_p,ctypes.c_uint64,ctypes.c_uint32,ctypes.c_void_p]

    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def test_c_parser_and_original_ranges(self):
        self.assertEqual(self.lib.shape(self.raw),1)
        for offset in (0,8,12,16,24,28,32,65,64+35*4):
            corrupt=bytearray(self.raw);corrupt[offset]^=1
            with self.subTest(offset=offset):self.assertEqual(self.lib.shape(bytes(corrupt)),0)
        for first,size,expected in ((100*8,512,b'\1'*512),(100*8+7,1024,b'\1'*512+b'\2'*512),
               (100*8+1,b.MAX_IO,self.raw[4096+512:4096+512+b.MAX_IO]),
               (b.LOGICAL//512-1,512,bytes([35])*512),(b.LOGICAL//512,0,b'')):
            out=ctypes.create_string_buffer(max(1,size))
            with self.subTest(first=first,size=size):
                self.assertEqual(self.lib.readbuf(self.raw,first,size,out),0);self.assertEqual(out.raw[:size],expected)

    def test_missing_or_invalid_request_never_writes_its_destination(self):
        for first,n in ((99*8,4096),(132*8,8192),(132*8,4*4096),(133*8,512),(135*8+7,1024),
                       (100*8,513),(100*8,b.MAX_IO+512),(b.LOGICAL//512,512),
                       (b.LOGICAL//512-1,1024),((1<<64)-1,512)):
            dest=ctypes.create_string_buffer(b'\xab'*n,n)
            with self.subTest(first=first,count=n):
                self.assertEqual(self.lib.readbuf(self.raw,first,n,dest),errno.EIO);self.assertEqual(dest.raw,b'\xab'*n)


class LinkedRelease(unittest.TestCase):
    """Static counterexamples for the exact historical source-block build, never run."""
    kernel=b.e.BUILD/'apple-block-board-q9ps7d0f'/b.aux.FIRST.name
    info=dict(offset=372736,length=1396736,present=340,data_offset=4096,
              pack_sha256='6f3ad30878ab7facff7d1a7dc1a6be98d82401620e021807ce24ea644ea3c28f')

    @classmethod
    def setUpClass(cls):
        from verify import MachO
        if not cls.kernel.is_file():raise unittest.SkipTest('sealed local link unavailable')
        cls.m=MachO(cls.kernel)
        if b.e.sha(cls.m.data)!='8292abfc7556510c007fbffa9741d39900f8f430486bd4dfff83ae4744fa85a5':
            raise ValueError('different linked reference')

    def test_linked_extent_holes_and_readonly_registration(self):
        r=b.driver_instructions(self.m,self.kernel,self.info)
        self.assertTrue(r['devfs_success_only'] and r['block_dump_rejected'])
        self.assertEqual(b.link_objects(self.kernel.parent)['unchanged_paths'],1155)

    def test_reversed_real_digest_absence_and_write_branches_are_rejected(self):
        from verify import MachO
        import ownership_static as code
        import shutil
        # Only temporary, never-bootable host inspection copies are changed.
        cases=[('_annibale_sparse_init',71,1<<24),('_annibale_sparse_init',74,1<<24),
               ('_plq_src_copy',65,1),('_plq_src_strategy',29,1<<24)]
        with tempfile.TemporaryDirectory() as tmp:
            dst=Path(tmp)/'rejected-only.bin';shutil.copyfile(self.kernel,dst)
            for name,j,flip in cases:
                q=code.code(self.m,self.kernel,name);va=q[j].va;original=q[j].word
                file_offset=next(off+va-lo for lo,hi,off in self.m.exec_segments if lo<=va<hi)
                with self.subTest(name=name,word=j):
                    with dst.open('r+b') as f:f.seek(file_offset);f.write(struct.pack('<I',original^flip))
                    try:
                        with self.assertRaisesRegex(ValueError,'inverted or substituted condition'):
                            b.driver_instructions(MachO(dst),dst,self.info)
                    finally:
                        with dst.open('r+b') as f:f.seek(file_offset);f.write(struct.pack('<I',original))


if __name__=='__main__':
    os.umask(0o077);unittest.main()
