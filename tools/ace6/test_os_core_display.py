"""Check isolated D1/D2 labels, their native continuation sites and two independently built PEs."""
import json
from pathlib import Path
import sys
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'mac/local'))
sys.path.insert(0,str(HERE))
import os_core_display as b
import os_core_display_replay as r
import os_stage1_replay as ebs
TAGS=('oscmxc','oscmxd')
def built(tag):return b.B/'mac-build'/('os-core-'+tag)/'DxeCore.efi'
class FixedBounds(unittest.TestCase):
    def test_fixed_rects(self):
        a,b=map(r.rect,(1,2))
        self.assertEqual((len(set(a)),len(set(b))),(3072,3072));self.assertFalse(set(a)&set(b))
        self.assertTrue(all(r.FB<=v<v+3<r.FB+5088*2800 and v%4==0 for v in a+b))
        self.assertEqual({r.expected(n,i,j) for n in (1,2) for i in range(48) for j in range(64)},{0xffffff,0x101010})
    def test_invalid_tag_never_stages_board(self):
        with self.assertRaisesRegex(ValueError,'dedicated'):
            b.build('other-stage')
    @unittest.skipUnless((b.B/'private/runtime.dtb').is_file(),'private board capture unavailable')
    def test_real_board_hob_and_rect(self):
        p=b.inputs();self.assertEqual((p['sec_display']['name'],p['framebuffer_gop']),('Display_Reserved',[1272,2800,1272,32]))
        self.assertEqual(r.sec_hobs().count(r.resource(*r.DISPLAY)),1)
        self.assertEqual(r.hobs()[12:16],b'\x04\x00\x00\x00')
@unittest.skipUnless(all(built(t).is_file() for t in TAGS),'two explicitly named independent private builds required')
class RealCore(unittest.TestCase):
    def test_two_independent_ebs_paths(self):
        for t in TAGS:
            with self.subTest(tag=t):
                v=ebs.run(t)
                self.assertTrue(v['actual_linked_ebs'] and v['bad_map_key_then_good_retry'] and v['original_par_restored'])
                self.assertEqual((v['gic_writes'],len(v['negative_cases'])),(0,5))
    def test_two_real_entries_and_refusals(self):
        for t in TAGS:
            with self.subTest(tag=t):
                v=r.run(t)
                self.assertEqual((v['writes'],len(v['early_refusals']),len(v['dispatch_refusals'])),([3072,3072],23,5))
                self.assertTrue(v['same_par_after_each'] and v['normal_continuations_on_refusal'])
    def test_exact_two_debug_records_only(self):
        v=r.compare(*TAGS)
        self.assertTrue(v.get('identical_pe_bytes') or v.get('only_differences'))
        raw=[bytearray(b.read_bounded(built(t),512<<10)) for t in TAGS]
        pe=r.pefile.PE(data=bytes(raw[1]));code=pe.sections[0].PointerToRawData
        raw[1][code]^=1
        with self.assertRaisesRegex(ValueError,'outside CodeView'):r.same_program(*map(bytes,raw),*TAGS)
if __name__=='__main__':unittest.main()
