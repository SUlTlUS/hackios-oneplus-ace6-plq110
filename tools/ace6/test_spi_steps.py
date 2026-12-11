"""Inspect the real compiled bank observer and its published package without executing guest code."""
import os
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
for directory in (HERE, HERE/'mac/local', HERE/'mac/ram'):
    sys.path.insert(0, str(directory))

import bsd_panel
import os_bank_package as package
import os_bsd_observation as observation
import os_progress
import os_round as gate
import spi_static
import spi_steps
from verify import MachO


class BankLabels(unittest.TestCase):
    def test_all_diagnostics_are_distinct_and_fit(self):
        self.assertEqual(len(set(spi_steps.LABELS)), 8)
        for i, label in enumerate(spi_steps.LABELS):
            self.assertLessEqual(len(label) + 1 + (2 if i < 4 else 4), 24)

    def test_diagnostic_text_cannot_prove_pid1(self):
        for i, label in enumerate(spi_steps.LABELS):
            with self.subTest(label=label), self.assertRaises(ValueError):
                observation.validate_pid1(label + (' 01' if i < 4 else ' 0042'), bytes(8))


@unittest.skipUnless(os.environ.get('ACE6_LOCAL_SPI_BUILD'), 'needs the privately held compiled PLQ110 image')
class ActualBankKernel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = gate.BASE/package.REPORT
        cls.binary = cls.report.parent/(bsd_panel.NAME + '.bin')
        cls.new = MachO(cls.binary)
        cls.old = MachO(spi_steps.CONTROL)

    def test_linked_read_and_original_refusal(self):
        receipt = gate.checked_json(self.report, 32768, package.REPORT_SHA)
        actual = spi_static.audit(self.new, self.old, self.binary)
        self.assertEqual(actual, receipt['spi_banks'])
        self.assertEqual(actual['checked_intid_ranges'], [[32, 1019], [4096, 5119]])
        self.assertEqual(actual['success_reads_per_scan'], 126)
        self.assertFalse(actual['guest_executed'])

    def test_unwitnessed_predecessor_refused(self):
        with self.assertRaisesRegex(ValueError, 'physical SPI BANKS control'):
            spi_static.audit(self.new, self.new, self.binary)

    def test_named_package_keeps_true_root_and_process_contract(self):
        image, sha = package.verified(gate.BASE)
        self.assertEqual(gate.sha(image), sha)
        previous = os_progress.checked_pair(os_progress.OWNER_PIN)[0]
        profile = os_progress.checked_pair(os_progress.BANK_PIN)[0]
        self.assertFalse(package.check_kernel(os_progress.BANK_PIN, profile, previous)['target_executed'])
