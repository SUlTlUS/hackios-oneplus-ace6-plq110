"""Only test the host text parser, without executing any guest code."""
from pathlib import Path
import sys
import unittest
here=Path(__file__).resolve().parent
for d in (here,here/'mac/local',here/'mac/ram'):
    sys.path.insert(0,str(d))
from os_view_observation import classify


class Readout(unittest.TestCase):
    def test_only_four_digits_can_identify_an_interrupt(self):
        run=bytes(8)
        self.assertEqual(classify('E 01',run)['kind'],'before_read')
        self.assertEqual(classify('xa 00',run)['domain'],'ESPI')
        self.assertEqual(classify('A 0032',run)['intid'],32)
        self.assertEqual(classify('E 5119',run)['domain'],'ESPI')
        for text in ('R00','R21','E 00','XE 0042','A 32','A 011','A 1020','done'):
            r=classify(text,run);self.assertEqual(r['kind'],'unclassified');self.assertFalse(r['physical_stage0_proof'])

    def test_normal_diagnostics_never_prove_userspace(self):
        for text in ('R01','R20','A 12','E 4096'):
            r=classify(text,bytes(8));self.assertIsNone(r['matched_screen_id']);self.assertFalse(r['physical_stage0_proof'])
        sample=bytes(range(1,9))
        matched=classify('PLQ110 '+sample.hex()+'\nAPFS MD0 PID1 EL0 OPEN',sample)
        self.assertTrue(matched['matched_screen_id'])
        self.assertFalse(matched['physical_stage0_proof'])
        with self.assertRaises(ValueError):classify('APFS MD0 PID1 EL0 OPEN',bytes(8))
        with self.assertRaises(ValueError):classify('PLQ110 '+bytes(8).hex()+' E 10',bytes([1])*8)
