"""The checked original source projection, including fail-closed reads. No guest execution."""
import errno
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

LOCAL=Path(__file__).resolve().parent/'mac/local'
sys.path.insert(0,str(LOCAL))
import apple_source_blocks as s

BASE=s.BUILD/'apple-blocks-gdi6mIcu'
PACK=BASE/'ios-root.blocks'
PIN='6f3ad30878ab7facff7d1a7dc1a6be98d82401620e021807ce24ea644ea3c28f'


@unittest.skipUnless(PACK.is_file() and s.SOURCE.is_file(),'requires the private authentic Apple source bundle')
class AppleBlocks(unittest.TestCase):
    def setUp(self):
        self.data=PACK.read_bytes();self.ids,self.start=s.decode(self.data)
        self.assertEqual((hashlib.sha256(self.data).hexdigest(),len(self.ids)),(PIN,340))

    def test_aggregate_reads_fail_for_one_missing_block(self):
        k=next(i for i in self.ids if i+1 not in self.ids)
        for off,n in ((k*s.BS+37,8192),((k+1)*s.BS,1),(s.SIZE-1,2),(-1,1)):
            with self.assertRaises(OSError) as cx:s.checked_read(self.data,off,n)
            self.assertEqual(cx.exception.errno,errno.EIO)
        self.assertEqual(s.checked_read(self.data,s.SIZE,0),b'')

    def test_original_ranges_and_exact_end(self):
        with s.SOURCE.open('rb') as f:
            for k in self.ids:
                self.assertEqual(s.checked_read(self.data,k*s.BS+11,4085),s.read_at(f.fileno(),k*s.BS+11,4085))
        for bad in (self.data[:-1],self.data+b'\x00',b'z'+self.data[1:]):
            with self.assertRaises(ValueError):s.decode(bad)
        for pos,raw in [(64+4,struct.pack('<I',0)),(64+4*len(self.ids),b'!'),(28,struct.pack('<I',8192))]:
            tampered=bytearray(self.data);tampered[pos:pos+len(raw)]=raw
            with self.assertRaises(ValueError):s.decode(tampered)

    @unittest.skipUnless(sys.platform=='darwin','requires native macOS compiler')
    def test_native_file_reader_has_no_original_image_descriptor(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d);s.compile_reader(out)
            _,observed=s.inspect(out,s.SOURCE)
            _,rows=s.inspect(out,out/'absent-original.dmg',PACK)
            self.assertEqual([(x['bytes'],x['sha256']) for x in observed],[(x['bytes'],x['sha256']) for x in rows])
            assert not (out/'absent-original.dmg').exists()
        expected=json.loads((BASE/'source-blocks.json').read_text())['pack_read_commands']
        self.assertEqual(rows[1:],expected[1:])

if __name__=='__main__':unittest.main()
