"""Static checks on data encoding and the real linked kernel. No guest execution."""
import os
from pathlib import Path
import sys
import unittest
here=Path(__file__).resolve().parent
for d in (here,here/'mac/local',here/'mac/ram'):
    sys.path.insert(0,str(d))
import proof_display as fmt
import os_round as gate
import os_proof_package as pkg


class OpticalCode(unittest.TestCase):
    def test_crc_and_each_cell(self):
        self.assertEqual(fmt.crc8_atm(b'123456789'),0xf4)
        sample=b'12345678';payload=sample+bytes([fmt.crc8_atm(sample)])
        cells=[0,1,2,3]+[(b>>s)&3 for b in payload for s in (6,4,2,0)]
        self.assertEqual(fmt.decode_cells(cells),sample)
        for j in range(40):
            for other in range(4):
                if other==cells[j]:continue
                bad=cells.copy();bad[j]=other
                with self.assertRaises(ValueError):fmt.decode_cells(bad)

    def test_does_not_guess_missing_observations(self):
        for s in [[],[0,1,2,3]+[None]*36,[0]*40]:
            with self.assertRaises(ValueError):fmt.decode_cells(s)


@unittest.skipUnless(os.environ.get('ACE6_HELD_COLOR_PROOF'),'requires the real linked candidate')
class Linked(unittest.TestCase):
    def test_reaudit_actual_terminal_and_predecessor(self):
        import bsd_panel
        import proof_display_static
        from verify import MachO
        f=gate.BASE/pkg.REPORT;path=f.parent/(bsd_panel.NAME+'.bin')
        m=MachO(path);old=MachO(fmt.CONTROL)
        expected=gate.checked_json(f,32768,pkg.REPORT_SHA)
        self.assertEqual(proof_display_static.audit(m,old,path),expected['proof_display'])
        self.assertFalse(expected['physical_claims'])

    def test_finished_container(self):
        image,pin=pkg.verified(gate.BASE)
        self.assertEqual(gate.sha(image),pin)
