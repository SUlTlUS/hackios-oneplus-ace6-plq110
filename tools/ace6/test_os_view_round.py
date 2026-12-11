"""Verify the previous physical evidence without touching the phone or reading the new challenge."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE/'mac/local'), str(HERE/'mac/ram'), str(HERE)]
import os_view_round as v


class Admission(unittest.TestCase):
    def test_spent_or_reserved_later_slot_requires_no_device(self):
        with TemporaryDirectory() as tmp:
            obs = Path(tmp).resolve()
            pin = '1'*64
            v.available(obs, pin)
            for p in (obs/('.normal-os-'+pin+'.claimed'), obs/'.normal-os-batch08-closed.json',
                      *(v.gate.batch_slot(obs, i, batch=8) for i in (2, 3))):
                p.symlink_to(obs/'missing')
                with self.assertRaises(FileExistsError):
                    v.available(obs, pin)
                p.unlink()

    def test_unpinned_and_old_images_and_existing_output_are_rejected(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            for pin in (None, '', *(m.IMAGE_PIN for m in (*v.bank.PRIOR, v.bank))):
                with patch.object(v, 'IMAGE_PIN', pin), self.assertRaises(ValueError):
                    v.static(base)
            obs = base/'observations'
            obs.mkdir(mode=0o700)
            old = obs/'mac-os-stage0-existing'
            old.symlink_to(obs/'missing')
            with patch.object(v, 'static', side_effect=AssertionError('unexpected package access')):
                for path in (old, obs/'other', base/'mac-os-stage0-outside'):
                    with self.assertRaises(ValueError):
                        v.prepared(base, path)


class OriginalPhysicalRound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.gate.BASE
        cls.obs = cls.base/'observations'
        if not v.gate.batch_slot(cls.obs, 1, batch=8).is_file():
            raise unittest.SkipTest('private batch-eight first-round receipts required')
        d = v.gate.claimed_round(cls.obs, v.bank.IMAGE_PIN)
        cls.readout = v.gate.checked_json(d/'owner-screen-unresolved.json', 4096, v.SCREEN)
        cls.reason = v.gate.checked_json(d/'post-return-boot-reasons.json')
        cls.stock = v.gate.checked_json(d/'independent-stock.json')
        cls.raw = v.gate.private_bytes(d/'stock-fastboot-response.bin', 8192)
        cls.events = list(map(json.loads, v.gate.private_bytes(d/'events.jsonl', 8192).splitlines()))
        cls.ind = v.gate.checked_json(d/'independent-recovery.json')
        cls.op = v.gate.checked_json(d/'recovery.json')

    def test_real_prior_chain_is_silent_and_host_only(self):
        buf = io.StringIO()
        with redirect_stdout(buf), patch.object(v.gate.device, 'cmd', side_effect=AssertionError('USB')), \
             patch.object(v.gate.device, 'until', side_effect=AssertionError('USB')):
            self.assertTrue(v.gate.digest(v.previous_recovery(self.base)))
        self.assertFalse(buf.getvalue())

    def test_no_attribution_from_done_or_elapsed_time(self):
        for delta in ({'owner_transcriptions': list(reversed(v.WORDS))}, {'elapsed_original_android_a': 75},
                      {'last_visible_line': 'VFS DONE'}, {'diagnostic_source': 'XNU'}, {'nonce_was_read': True},
                      {'first_native_spi_bank_read_verified': True}, {'interrupt_owner_identified': True},
                      {'physical_stage0_proof': True}, {'apfs_md0_observed': True}, {'pid1_el0_observed': True}):
            with self.assertRaises(ValueError):
                v.readout(dict(self.readout, **delta))
        r = deepcopy(self.readout)
        del r['receipts']['owner-screen-text01.json']
        with self.assertRaises(ValueError):
            v.readout(r)

    def test_all_three_android_values_are_bound_to_recovered_boot(self):
        v.reasons(self.reason)
        for key in v.PROPS:
            r = deepcopy(self.reason)
            r['properties'][key]['value'] = 'watchdog'
            with self.assertRaises(ValueError):
                v.reasons(r)
        for delta in ({'same_as_recovered_boot_before': False}, {'same_as_recovered_boot_after': False}, {'reboots': 1}):
            with self.assertRaises(ValueError):
                v.reasons(dict(self.reason, **delta))

    def test_single_original_ack_and_independent_original_a(self):
        v.submitted(self.events, self.raw, self.stock)
        for raw, events, s in ((self.raw[:-1], self.events, self.stock), (self.raw, self.events[1:], self.stock),
                              (self.raw, self.events+[self.events[1]], self.stock), (self.raw, self.events, dict(self.stock, booting_okay=False))):
            with self.assertRaises(ValueError):
                v.submitted(events, raw, s)
        for changed in ({'submissions': 2}, {'original_android_slot': 'b'}, {'prior_round_boot_chain': False},
                        {'extra_factory_reboot_commands': 1}, {'elapsed_original_android_a': 75},
                        {'physical_root_or_el0_not_inferred_from_recovery': False}):
            with self.assertRaises(ValueError):
                v.recover(dict(self.ind, **changed), self.op, self.stock)
        for changed in ({'acknowledged': False}, {'physical_stage0_proof': True}):
            with self.assertRaises(ValueError):
                v.recover(self.ind, dict(self.op, **changed), self.stock)

    def test_released_package_and_unspent_admission_do_not_disclose_new_code(self):
        if not v.gate.digest(v.IMAGE_PIN) or not (self.base/v.IMAGE).is_file():
            self.skipTest('final blind-reviewed container not released')
        out = self.obs/'mac-os-stage0-view-static-check'
        buf = io.StringIO()
        with redirect_stdout(buf), patch.object(v.gate.device, 'cmd', side_effect=AssertionError('USB')), \
             patch.object(v.gate.device, 'until', side_effect=AssertionError('USB')):
            self.assertEqual(v.static(self.base), (self.base/v.IMAGE, v.IMAGE_PIN))
            try:
                v.available(self.obs, v.IMAGE_PIN)
            except FileExistsError:
                with self.assertRaises(FileExistsError):
                    v.prepared(self.base, out)
            else:
                self.assertEqual(v.prepared(self.base, out)[:3], (self.base/v.IMAGE, self.obs, v.IMAGE_PIN))
            self.assertFalse(out.exists())
        self.assertFalse(buf.getvalue())


if __name__ == '__main__':
    unittest.main()
