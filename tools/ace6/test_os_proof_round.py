"""Offline tests of the third and last slot. The original challenge is never decoded."""
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE/'mac/local'), str(HERE/'mac/ram'), str(HERE)]
import os_proof_round as p


class Slot(unittest.TestCase):
    def test_final_slot_cannot_repeat_or_outlive_its_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            obs = Path(tmp).resolve()
            pin = '1'*64
            p.available(obs, pin)
            for claim in (obs/('.normal-os-'+pin+'.claimed'), obs/'.normal-os-batch08-closed.json', p.gate.batch_slot(obs, 3, batch=8)):
                claim.symlink_to(obs/'missing')
                with self.assertRaises(FileExistsError):
                    p.available(obs, pin)
                claim.unlink()
            with patch.object(p, 'SLOT', 4), self.assertRaises(ValueError):
                p.available(obs, pin)

    def test_reuses_neither_an_old_package_nor_an_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            for pin in (None, '', *(m.IMAGE_PIN for m in (*p.view.bank.PRIOR, p.view.bank, p.view))):
                with patch.object(p, 'IMAGE_PIN', pin), self.assertRaises(ValueError):
                    p.static(base)
            obs = base/'observations'
            obs.mkdir(mode=0o700)
            out = obs/'mac-os-stage0-used'
            out.symlink_to(obs/'missing')
            with patch.object(p, 'static', side_effect=AssertionError('package read')):
                for path in (out, obs/'wrong', base/'mac-os-stage0-outside'):
                    with self.assertRaises(ValueError):
                        p.prepared(base, path)


class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = p.gate.BASE
        cls.obs = cls.base/'observations'
        if not p.gate.batch_slot(cls.obs, 2, batch=8).is_file():
            raise unittest.SkipTest('requires private physical round eight slot two')
        d = p.gate.claimed_round(cls.obs, p.view.IMAGE_PIN)
        cls.seals = {name: p.gate.checked_json(d/name, 16384, pin) for name, pin in p.PINS.items()}
        cls.blind = p.gate.private_bytes(d/'photo-irq/blind-v1.json', 16384)
        cls.events = list(map(json.loads, p.gate.private_bytes(d/'events.jsonl', 8192).splitlines()))
        cls.raw = p.gate.private_bytes(d/'stock-fastboot-response.bin', 8192)

    def test_archived_physical_sources_and_recovery_chain(self):
        buf = io.StringIO()
        with redirect_stdout(buf), patch.object(p.gate.device, 'cmd', side_effect=AssertionError('USB')), \
             patch.object(p.gate.device, 'until', side_effect=AssertionError('USB')):
            self.assertTrue(p.gate.digest(p.previous_recovery(self.base)))
        self.assertEqual(buf.getvalue(), '')

    def test_preserves_the_separate_stdout_and_does_not_accept_a_complete_blind_code(self):
        w = self.seals['photo-witness/receipt.json']
        p.photo(w)
        for key in ('device_project_stage0_reached_and_produced_distinct_normal_stdout', 'separate_complete_nonce_matched_run_attestation',
                    'first_open_return_fd_known', 'auxiliary_mount_succeeded'):
            x = deepcopy(w)
            x['conclusions'][key] = not x['conclusions'][key]
            with self.assertRaises(ValueError):
                p.photo(x)
        x = deepcopy(w)
        x['photo_pixels']['ordinary_console_launch_and_user_output']['visible_in_order'] = ['done']
        with self.assertRaises(ValueError):
            p.photo(x)

    def test_blind_metadata_requires_fourth_unresolved_without_using_any_character_value(self):
        p.blind_metadata(self.blind)
        for field, sub in ((rb'"unresolved"\s*:\s*\[\s*4\s*\]', b'"unresolved": []'),
                           (rb'"comparison_with_expected_performed"\s*:\s*false', b'"comparison_with_expected_performed": true'),
                           (rb'"position"\s*:\s*16\b', b'"position": 17')):
            changed, n = re.subn(field, sub, self.blind)
            self.assertEqual(n, 1)
            with self.assertRaises(ValueError):
                p.blind_metadata(changed)
            with patch.object(p, 'BLIND', sha256(changed).hexdigest()), self.assertRaises(ValueError):
                p.blind_metadata(changed)

    def test_stock_ack_and_one_submission_cannot_be_substituted(self):
        stock = self.seals['independent-stock.json']
        p.stock(stock, self.events, self.raw)
        for events, s, raw in ((self.events, stock, self.raw[:-1]), (self.events[1:], stock, self.raw),
                              (self.events+[self.events[1]], stock, self.raw), (self.events, dict(stock, raw_crc32='00000000'), self.raw)):
            with self.assertRaises(ValueError):
                p.stock(s, events, raw)

    def test_both_expired_deadlines_and_later_read_only_original_a_are_required(self):
        w, late, a = [self.seals[n] for n in ('observation-windows.json', p.LATE, 'post-timeout-original-a.json')]
        p.recovered(w, late, a, self.events)
        for change in ({'operator_exit': 0}, {'first_read_only_window_seconds': 0}, {'second_read_only_window_seconds': 0},
                       {'original_android_a_recovery_at_deadline': True}, {'repeat_submission_forbidden': False}):
            with self.assertRaises(ValueError):
                p.recovered(dict(w, **change), late, a, self.events)
        for change in ({'elapsed_seconds_since_original_operator_start': 615.185}, {'new_boot_id_verified': False},
                       {'read_only': False}, {'extra_boot_or_reboot_commands': 1}):
            with self.assertRaises(ValueError):
                p.recovered(w, dict(late, **change), a, self.events)
        for change in ({'original_android_slot': 'b'}, {'submissions': 2}, {'original_bound_device': False}):
            with self.assertRaises(ValueError):
                p.recovered(w, late, dict(a, **change), self.events)

    def test_final_package_is_checked_without_claiming_a_fourth_attempt(self):
        if not p.gate.digest(p.IMAGE_PIN) or not (self.base/p.IMAGE).is_file():
            self.skipTest('final independently pinned container has not been released')
        out = self.obs/'mac-os-stage0-proof-static-check'
        buf = io.StringIO()
        with redirect_stdout(buf), patch.object(p.gate.device, 'cmd', side_effect=AssertionError('USB')), \
             patch.object(p.gate.device, 'until', side_effect=AssertionError('USB')):
            self.assertEqual(p.static(self.base), (self.base/p.IMAGE, p.IMAGE_PIN))
            try:
                p.available(self.obs, p.IMAGE_PIN)
            except FileExistsError:
                with self.assertRaises(FileExistsError):
                    p.prepared(self.base, out)
            else:
                self.assertEqual(p.prepared(self.base, out)[:3], (self.base/p.IMAGE, self.obs, p.IMAGE_PIN))
            self.assertFalse(out.exists())
        self.assertFalse(buf.getvalue())


if __name__ == '__main__':
    unittest.main()
