"""Static tests only. Private fixtures are real compiled XNU, reports and packaged bytes."""
import os
from pathlib import Path
import sys
import unittest
HERE=Path(__file__).resolve().parent
for d in (HERE,HERE/'mac/local',HERE/'mac/ram'):
    sys.path.insert(0,str(d))
import bsd_panel
import cpu_start_static as review
import cpu_start_steps as cpu
import entry_kernel as k
import os_cpu_review
import os_cpu_round as gate
from os_bsd_observation import validate_pid1


class Locations(unittest.TestCase):
    def test_distinct_finite_locations(self):
        labels=cpu.LABELS
        self.assertEqual(len(labels),len(set(labels)))
        self.assertTrue(all(0<len(x)<=24 and x.isupper() for x in labels))
        self.assertLess(17+len(labels),64)
        self.assertNotIn(bsd_panel.TERMINAL,labels)

    def test_diagnostic_cannot_prove_a_process(self):
        # Exercise only the host text classifier, without synthesizing a boot or a device.
        for label in ('IRQ RETURN',*cpu.LABELS):
            with self.subTest(label=label),self.assertRaises(ValueError):
                validate_pid1(label,b'\x01'*8)


@unittest.skipUnless(os.environ.get('ACE6_CPU_STATIC_INPUTS'),'requires the real held local build')
class CompiledNormalOS(unittest.TestCase):
    def test_real_image_and_hardware_records(self):
        image=gate.static(gate.gate.BASE)
        self.assertEqual(gate.gate.sha(image),gate.IMAGE_PIN)
        self.assertTrue(gate.old_readout(gate.gate.BASE/'observations').is_dir())

    def test_actual_linked_calls_match_published_receipt(self):
        build=Path(os.environ['ACE6_CPU_STATIC_INPUTS']).resolve(strict=True)
        early=Path(os.environ['ACE6_CPU_STATIC_EARLY']).resolve(strict=True)
        self.assertTrue(all(p.is_relative_to(k.e.BUILD) for p in [build,early]))
        p=build/(bsd_panel.NAME+'.bin');old=k.MachO(early/(k.NAME+'.bin'));new=k.MachO(p)
        self.assertEqual(k.e.sha(new.data),os_cpu_review.KERNEL)
        receipt=gate.gate.checked_json(build/'review.json',32768,os_cpu_review.REPORT_SHA)
        self.assertEqual(review.audit(new,old,p),receipt['cpu_startup'])
