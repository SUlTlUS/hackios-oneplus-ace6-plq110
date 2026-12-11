"""Read actual 23G90 cache metadata and test interval and dependency semantics. No target execution."""
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'mac/local'))
import apple_cache_closure as c


@unittest.skipUnless((c.ORIGINAL/'review.json').is_file(),'requires the private authenticated 23G90 inputs')
class Closure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out=c.a.ROOT/c.a.BUILD/('cache-closure-test-'+secrets.token_hex(8))
        cls.addClassCleanup(shutil.rmtree,cls.out,ignore_errors=True)
        cls.r=c.build(cls.out,rehash=False)
        def read(ref):
            p=cls.out/ref['file']
            return json.loads(c.a.take(p,1<<20,ref['sha256']))
        cls.g=read(cls.r['graph']);cls.s=read(cls.r['segments'])

    def test_closed_graph_and_original_launchd(self):
        r,g=self.r,self.g
        self.assertEqual((r['required_images_excluding_main_and_interpreter'],r['unique_required_image_uuids']), (124,124))
        self.assertEqual(g['missing_required'],[])
        self.assertEqual(r['edge_counts'],{'required':801,'reexport':46,'upward':91,'weak':155})
        self.assertEqual(g['standalone_os_files'][c.a.LAUNCH]['load_dylinker'],c.a.DYLD)
        self.assertEqual(g['standalone_os_files'][c.a.DYLD]['libraries'],{})
        for e in g['edges']:
            if e['kind'] in c.REQUIRED:self.assertIn(e['to'],g['images'])
        self.assertEqual(r['libSystem_immediate_reexports'],36)
        self.assertEqual(r['reachable_if_all_delayed_initialization_edges_are_excluded'],49)

    def test_independent_direct_dependencies_and_optional_flags(self):
        directly=json.loads(c.a.take(c.ORIGINAL/'review.json',32768,c.REVIEW))['cache']['direct_dependency_images']
        for name,row in directly.items():
            if name in self.g['images']:
                new=self.g['images'][name]
                self.assertEqual((new['uuid'],new['member'],new['header_offset']),
                                 (row['mach_uuid'],row['member'],row['subcache_file_offset']))
        self.assertEqual((self.r['alternate_encoding_edges'], self.r['delayed_initialization_edges']), (69,63))
        self.assertTrue(any(e['kind']=='weak' and e['upward'] and e['delayed_init'] for e in self.g['edges']))
        self.assertEqual(self.r['weak_missing_from_primary_index'],['/usr/lib/libobjc-env.dylib'])
        self.assertEqual(len(self.g['weak_only_names']),63)

    def test_real_source_subcache_boundary_with_second_apfs_reader(self):
        lib=self.s['/usr/lib/libSystem.B.dylib']
        t=next(s for s in lib if s['name']=='__TEXT')['ranges'][0]
        self.assertEqual((t['member'],t['offset'],t['bytes']),('.77',0xd9d000,0x1cb0))
        le=next(s for s in lib if s['name']=='__LINKEDIT')['ranges'][0]
        self.assertEqual((le['member'],le['offset'],le['bytes']),('.83.dyldlinkedit',0x4000,0xd89c000))
        seven=(c.a.ROOT/c.a.SEVEN).resolve(strict=True)
        c.a.take(seven,4<<20,'e65198aa8adae83dc9ac78cdbc77639bfc23023c59c57827beb2b64d9663bc49')
        p=c.a.ROOT/c.a.INPUT/'systemos.dmg';self.assertEqual(p.stat().st_size,c.SYSTEM_SIZE)
        # 7-Zip exposes the compressed resource fork for ZBM-rsrc. Use it only for a plain
        # member, after independently matching its format and UUID. The original code slots
        # authenticate both plain members and decompressed LINKEDIT samples.
        sample=next(s for s in self.s['/usr/lib/libobjc.A.dylib'] if s['name']=='__TEXT')['ranges'][0]
        names=[c.a.CACHE+sample['member'],c.a.CACHE+le['member']]
        meta=c.a.member_info(seven,p,names)
        self.assertEqual((meta[names[0]]['Method'],meta[names[1]]['Method']),('','ZBM-rsrc'))
        proc=subprocess.Popen([seven,'x','-so','-spd','-tAPFS',p,names[0][1:]],stdout=subprocess.PIPE,
                              stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            prefix=proc.stdout.read(sample['offset'])
            self.assertEqual(prefix[:16],c.a.CACHE_MAGIC)
            uid=next(r['uuid'] for r in self.r['member_headers'] if r['suffix']==sample['member'])
            self.assertEqual(str(c.UUID(bytes=prefix[88:104])),uid)
            self.assertEqual(hashlib.sha256(proc.stdout.read(32)).hexdigest(),sample['first_sample_sha256'])
        finally:
            proc.kill();proc.stdout.close();proc.wait(timeout=10)
        p=self.r['original_code_directories']
        signatures=json.loads(c.a.take(self.out/p['file'],256<<10,p['sha256']))
        entry=next(r for r in signatures if r['member']==le['member'])
        self.assertIn(le['offset']//entry['signature_page_bytes'],entry['verified_page_numbers'])

    def test_file_bytes_and_shared_pages_are_different_counts(self):
        runs=self.r['file_range_accounting']
        self.assertEqual(runs['1']['ALL']['unique_units'],801779259)
        self.assertEqual(runs['1']['LINKEDIT']['units_with_multiple_image_owners'],598016000)
        self.assertEqual(runs['1']['DATA_AUTH']['units_with_multiple_image_owners'],0)
        self.assertEqual((runs['16384']['DATA_AUTH']['unique_units'],runs['16384']['DATA_AUTH']['units_with_multiple_image_owners']),
                         (1339,119))
        self.assertFalse(self.r['runtime_working_set_measured'] or self.r['guest_execution'])
        self.assertEqual(self.r['source_io']['cache_files_opened_once'],31)
        self.assertLess(self.r['source_io_before_independent_page_checks']['apfs_volume_pread_bytes'],12<<20)
        self.assertLess(self.r['source_io']['apfs_volume_pread_bytes'],100<<20)

    def test_refuses_bad_header_and_unknown_modern_flags(self):
        original=json.loads(c.a.take(c.ORIGINAL/'review.json',32768,c.REVIEW))
        src=c.Source(c.a.ROOT/c.a.INPUT/'systemos.dmg',self.out/'reader.dylib')
        try:
            cache=c.Cache(src,c.a.take(c.ORIGINAL/'cache-index',1<<20,c.a.CACHE_SHA),original)
            name=next(r['from'] for r in self.g['edges'] if r['alternate_encoding'] and r['from']!=c.a.LAUNCH)
            info=self.g['images'][name]
            i,_=cache.region(info['header_va'])
            raw=bytearray(src.read(i,info['header_offset'],info['header_and_commands_bytes']))
            with self.assertRaises(ValueError):c.dylib_commands(raw[:-1],name)
            o=32
            while o<len(raw):
                cmd,n=struct.unpack_from('<II',raw,o)
                if cmd in (0xc,0x80000018) and struct.unpack_from('<II',raw,o+8)==(28,0x1a741800):
                    struct.pack_into('<I',raw,o+24,16);break
                o+=n
            self.assertLess(o,len(raw))
            with self.assertRaisesRegex(ValueError,'unknown dependency flags'):c.dylib_commands(raw,name)
            with self.assertRaises(ValueError):cache.region(cache.base+cache.span)
        finally:src.raw.cache_done()


if __name__=='__main__':
    unittest.main()
