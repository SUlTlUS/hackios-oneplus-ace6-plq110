"""Offline tests for independent native XNU progress evidence. No device action."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent/'mac/ram'))
import board_progress as p
import board_progress_check as check

class BackupLabels(unittest.TestCase):
    def test_stage_progress_is_distinct_from_userspace(self):
        token=bytes.fromhex('ab000000000000cd')
        line='PLQ110 ab000000000000cd XNU PE VM FB VC --- --- ----'
        self.assertEqual(p.classify(line,token)['events'],['PE','VM','FB','VC'])
        final=line.replace('--- --- ----','BSD MD0 APFS')
        r=p.classify(final,token)
        self.assertEqual(r['events'][-1],'APFS')
        self.assertFalse(r['actual_pid1'])
        self.assertFalse(r['physical_origin_verified'])
        self.assertFalse(r['terminal_stage0_receipt'])
        for candidate in (final.replace('MD0','---'),final.replace('VC','--'),final.replace('ab00','bb00'),
                          'PLQ110 ab000000000000cd APFS MD0 PID1 EL0 OPEN',final+' '):
            with self.subTest(candidate=candidate),self.assertRaises(ValueError): p.classify(candidate,token)

@unittest.skipUnless(check.KERNEL.is_file() and importlib.util.find_spec('unicorn') is not None,
                     'requires the detached progress kernel and fixed host emulator')
class NativeBackup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=check.check()

    def test_phase_marks_touch_only_native_ram(self):
        self.assertEqual(self.r['note_callees'],[])
        self.assertEqual(self.r['ram']['input_and_mask'][:5],[[0,0],[3,0],[1,1],[2,3],[4,7]])
        self.assertTrue(self.r['ram']['data_access_only_single_bss_word'])
        self.assertFalse(self.r['ram']['external_access'])

    def test_qualified_mapped_cells_only(self):
        r=self.r['guest_row']
        self.assertEqual((r['guest_glyphs'],r['guest_visible_pixels'],r['guest_visible_bytes'],
                          r['hardware_granules_16k']), (52,6656,26624,6))
        self.assertEqual(self.r['fixtures']['host_display_grid_cases'],24)
        self.assertEqual(self.r['fixtures']['host_mount_predicate_cases'],11)
        self.assertFalse(r['physical_display'])

    def test_bsd_calls_and_no_device_claims(self):
        sites=self.r['milestone_call_sites']['_bsd_init']
        names=[k for k,_ in sites]
        self.assertLess(names.index('_IOFindBSDRoot'),names.index('_mdevlookup'))
        self.assertLess(names.index('_VFS_ROOT'),names.index('_plq110_progress_root'))
        self.assertTrue(self.r['stage0_evidence_unchanged'])
        self.assertFalse(self.r['physical_screen_observed'])
        self.assertFalse(self.r['actual_root'])
        self.assertFalse(self.r['actual_pid1'])

if __name__=='__main__':
    unittest.main()
