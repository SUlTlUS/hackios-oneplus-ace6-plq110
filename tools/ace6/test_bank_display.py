"""Read the new linked native CPU image. No firmware, guest instruction or device is run."""
import os
from pathlib import Path
import struct
import sys
import unittest

HERE = Path(__file__).resolve().parent
for p in (HERE, HERE/'mac/local', HERE/'mac/ram'):
    sys.path.insert(0, str(p))

import bank_display as fmt
import bsd_panel
import os_round as gate
import os_view_package as package
import userspace_evidence as evidence
from verify import MachO


class Font(unittest.TestCase):
    def test_each_new_column_encodes_five_distinct_rows(self):
        tiles = [fmt.tile(code) for code in range(32)]
        self.assertEqual(len(set(tiles)), 32)
        for code, tile in enumerate(tiles):
            for row in range(5):
                self.assertEqual((tile >> (3*(4-row))) & 7, 7 if (code >> (4-row)) & 1 else 0)


@unittest.skipUnless(os.environ.get('ACE6_HELD_BANK_VIEW'), 'requires the named real compiled artifact')
class ActualBankDisplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = (gate.BASE/package.REPORT).parent/(bsd_panel.NAME+'.bin')
        cls.path, cls.actual, cls.control = path, MachO(path), MachO(fmt.CONTROL)

    def test_original_font_and_entire_extension_in_link(self):
        a = evidence.sym(self.actual, '_plq110_letters')
        b = evidence.sym(self.control, '_plq110_letters')
        self.assertEqual(evidence.data_at(self.actual,a,142),evidence.data_at(self.control,b,142))
        glyphs=struct.unpack('<32H',evidence.data_at(self.actual,a+(fmt.TILE0-32)*2,64))
        self.assertEqual(glyphs,tuple(fmt.tile(code) for code in range(32)))
        self.assertEqual(self.actual.edges('_plq110_bank_text'),set())

    def test_compiled_static_readback_matches_report(self):
        import bank_display_static as review
        published=gate.checked_json(gate.BASE/package.REPORT,32768,package.REPORT_SHA)
        r=review.audit(self.actual,self.control,self.path)
        self.assertEqual(r,published['bank_display'])
        self.assertEqual((r['success_reads_per_scan'],r['normal_halt_hold_seconds'],r['gic_failure_hold_seconds']),
                         (126,75,120))
        self.assertFalse(published['physical_claims'])

    def test_wrong_predecessor_cannot_be_qualified(self):
        import bank_display_static as review
        with self.assertRaises(ValueError):
            review.audit(self.actual,self.actual,self.path)
