"""Read archived evidence only. No emulation, target execution or USB."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE/'mac/local'), str(HERE/'mac/ram'), str(HERE)]
import os_bank_round as b


class Admission(unittest.TestCase):
    def test_each_partial_or_later_claim_spends_the_first_slot(self):
        pin = '1'*64
        with TemporaryDirectory() as tmp:
            obs = Path(tmp).resolve()
            b.available(obs, pin)
            for p in (obs/('.normal-os-'+pin+'.claimed'), obs/'.normal-os-batch08-closed.json',
                      *(b.gate.batch_slot(obs, i, batch=8) for i in (1, 2, 3))):
                p.symlink_to(obs/'absent')
                with self.assertRaises(FileExistsError):
                    b.available(obs, pin)
                p.unlink()

    def test_unpinned_or_reused_build_refused_before_reading_a_package(self):
        with TemporaryDirectory() as tmp:
            for pin in ('', None, b.CLOSED[:12], b.owner_package.KERNEL, *(m.IMAGE_PIN for m in b.PRIOR)):
                with patch.object(b, 'IMAGE_PIN', pin), self.assertRaises(ValueError):
                    b.static(Path(tmp).resolve())

    def test_rejects_existing_output_and_other_observation_names_before_package_access(self):
        with TemporaryDirectory() as tmp, patch.object(b, 'static', side_effect=AssertionError('read package too soon')):
            base = Path(tmp).resolve()
            obs = base/'observations'
            obs.mkdir(mode=0o700)
            existed = obs/'mac-os-stage0-claimed'
            existed.symlink_to(obs/'missing')
            for p in (existed, obs/'unknown', base/'mac-os-stage0-outside'):
                with self.assertRaises(ValueError):
                    b.prepared(base, p)


class PhysicalEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = b.gate.BASE
        cls.obs = cls.base/'observations'
        p = cls.obs/'.normal-os-batch07-closed.json'
        if not p.is_file():
            raise unittest.SkipTest('private closed batch-seven observations required')
        cls.closed = b.gate.checked_json(p, 32768, b.CLOSED)
        cls.rows = cls.closed['slots']
        cls.rounds = [b.gate.claimed_round(cls.obs, row['image_sha256']) for row in cls.rows]
        last = cls.rounds[-1]
        cls.screen = b.gate.checked_json(last/'owner-screen-spi-banks.json')
        cls.expect = b.os_progress.checked_pair(b.os_progress.OWNER_PIN)[0]['public_run_id']
        cls.recovery = b.gate.checked_json(last/'independent-recovery.json')
        cls.operator = b.gate.checked_json(last/'recovery.json')

    def test_actual_three_screens_recoveries_and_raw_receipts_without_disclosure(self):
        output = io.StringIO()
        with patch.object(b.gate.device, 'cmd', side_effect=AssertionError('device access')), \
             patch.object(b.gate.device, 'until', side_effect=AssertionError('device access')), redirect_stdout(output):
            self.assertTrue(b.gate.digest(b.previous_recovery(self.base)))
        self.assertEqual(output.getvalue(), '')

    def test_closed_batch_must_preserve_the_limits_of_all_three_physical_screens(self):
        b.closed_batch(self.closed)
        for changes in ({'closed': False}, {'submissions': 4}, {'extra_reboots': 1}, {'slot_change_commands': 1},
                        {'flash_commands': 1}, {'original_android_a_after_each': False},
                        {'continuous_changed_boot_ids': False}, {'bsd_root_or_userland_proven': True}):
            with self.assertRaises(ValueError):
                b.closed_batch(dict(self.closed, **changes))
        for i, changes in ((0, {'complete_nonce_confirmation': True}), (1, {'owner_label_as_read': 'GIC OWNERS'}),
                           (1, {'gic_ownership_checks_completed': True}), (2, {'owner_label_as_read': 'SPI BANKS'}),
                           (2, {'spi_scan_completed': True}), (2, {'spi_first_bank_read': True}),
                           (2, {'espi_scan_seen': True}), (2, {'physical_root_or_el0': True})):
            data = deepcopy(self.closed)
            data['slots'][i].update(changes)
            with self.assertRaises(ValueError):
                b.closed_batch(data)
        for rows in (self.rows[:2], list(reversed(self.rows)), [self.rows[0]]*3):
            with self.assertRaises(ValueError):
                b.closed_batch(dict(self.closed, slots=rows))

    def test_only_the_verbatim_complete_challenge_and_declared_evidence_pass(self):
        b.screen(self.screen, self.expect)
        for delta in ({'owner_verbatim': self.screen['owner_verbatim'][1:]},
                      {'owner_verbatim': self.expect+' SPI BANKS'}, {'spi_scan_about_to_start': False},
                      {'spi_scan_completed': True}, {'spi_banks_completed': 1}, {'espi_scan_observed': True},
                      {'label_as_reported': 'SPI BANKS'}, {'root_or_el0_proven': True}, {'nonce_complete_match': False}):
            with self.assertRaises(ValueError):
                b.screen(dict(self.screen, **delta), self.expect)
        with self.assertRaises(ValueError):
            b.screen(self.screen, self.expect[:15] + ('1' if self.expect[-1] == '0' else '0'))

    def test_individual_receipt_hashes_paths_and_raw_reply_are_bound(self):
        for i, row in enumerate(self.rows):
            self.assertEqual(b.closed_receipts(self.obs, row), self.rounds[i])
        row = self.rows[2]
        actual = row['receipt_sha256']
        last_raw = str((self.rounds[2]/'stock-fastboot-response.bin').relative_to(self.obs))
        for seals in ({k: v for k, v in actual.items() if k != last_raw}, dict(actual, **{last_raw: '0'*64}),
                      dict(actual, **{'../unexpected': '0'*64})):
            with self.assertRaises(ValueError):
                b.closed_receipts(self.obs, dict(row, receipt_sha256=seals))
        for delta in ({'stock_raw_bytes': 0}, {'stock_crc32': '00000000'}):
            with self.assertRaises(ValueError):
                b.closed_receipts(self.obs, dict(row, **delta))

    def test_recovery_must_form_one_ordered_same_device_chain(self):
        self.assertTrue(b.gate.digest(b.recovery_chain(self.rounds)))
        for sequence in (self.rounds[:2], list(reversed(self.rounds)), self.rounds[:2]+[self.rounds[1]]):
            with self.assertRaises(ValueError):
                b.recovery_chain(sequence)
        for change in ({'original_bound_device': False}, {'original_android_slot': 'b'}, {'prior_round_boot_chain': False},
                       {'submissions': 2}, {'extra_factory_reboot_commands': 1}, {'android_boot_completed': False},
                       {'supervisor_exit': 1}, {'stock_raw_crc32': '00000000'}, {'no_partition_commands': False}):
            with self.assertRaises(ValueError):
                b.original_a(dict(self.recovery, **change), self.operator, self.rows[2])
        for change in ({'no_partition_command': False}, {'returned_to_original_android_a': False}, {'physical_stage0_proof': True}):
            with self.assertRaises(ValueError):
                b.original_a(self.recovery, dict(self.operator, **change), self.rows[2])

    def test_final_image_read_only_and_no_new_screen_id_in_cli_stdout(self):
        if not b.gate.digest(b.IMAGE_PIN) or not (self.base/b.IMAGE).is_file():
            self.skipTest('final identified bank image not released')
        buf = io.StringIO()
        with patch.object(b.gate.device, 'cmd', side_effect=AssertionError('USB')), \
             patch.object(b.gate.device, 'until', side_effect=AssertionError('USB')), \
             patch.object(sys, 'argv', ['os_bank_round.py', 'static']), redirect_stdout(buf):
            self.assertEqual(b.static(self.base), (self.base/b.IMAGE, b.IMAGE_PIN))
            b.main()
        out = self.obs/'mac-os-stage0-bank-static-check'
        with patch.object(b.gate.device, 'cmd', side_effect=AssertionError('USB')), \
             patch.object(b.gate.device, 'until', side_effect=AssertionError('USB')), \
             patch.object(sys, 'argv', ['os_bank_round.py', 'check', '--out', str(out)]), redirect_stdout(buf):
            try:
                b.available(self.obs, b.IMAGE_PIN)
            except FileExistsError:
                with self.assertRaises(FileExistsError):
                    b.main()
            else:
                b.main()
            self.assertFalse(out.exists())
        self.assertNotRegex(buf.getvalue(), r'(?i)[0-9a-f]{16}')


if __name__ == '__main__':
    unittest.main()
