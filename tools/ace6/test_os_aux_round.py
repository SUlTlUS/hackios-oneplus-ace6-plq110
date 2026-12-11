"""Small, file-only regression for the auxiliary-volume operator. No USB or guest execution."""
import hashlib
import hmac
from pathlib import Path
import sys
import unittest

LOCAL = Path(__file__).resolve().parent / 'mac/local'
sys.path.insert(0, str(LOCAL))
import os_aux_round as aux


class FileGuards(unittest.TestCase):
    def test_missing_or_previously_booted_image_is_refused(self):
        for pin in (None, '', 'short', '0' * 64, *(pin for _, pin in aux.PREVIOUS)):
            with self.assertRaisesRegex(ValueError, 'no distinct'):
                aux._check_pin(pin)

    def test_receipt_paths_stay_beneath_the_specific_round(self):
        self.assertEqual(aux._relative('photo-witness/receipt.json').parts, ('photo-witness', 'receipt.json'))
        for name in ('', '.', './events.jsonl', '/absolute', 'one//two', 'one/../elsewhere'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                aux._relative(name)


BASE = aux.gate.BASE
OBS = BASE / 'observations'


@unittest.skipUnless((OBS / aux.CLOSED_FILE).is_file(), 'private physical batch receipts are absent')
class ClosedPhysicalBatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.closed = aux.gate.checked_json(OBS / aux.CLOSED_FILE, 8192, aux.CLOSED_SHA)

    def test_new_batch_uses_three_distinct_paths_and_never_reuses_prior_slots(self):
        slots = aux.batch_claims(OBS)
        self.assertEqual([p.name for p in slots], [f'.normal-os-batch09-round{i:02d}.claimed' for i in (1, 2, 3)])
        for i in (1, 2, 3):
            old = aux.gate.batch_slot(OBS, i, batch=8)
            self.assertTrue(old.is_file())
            self.assertNotIn(old, slots)
        for i in (0, 4):
            with self.assertRaises(ValueError):
                aux.gate.batch_slot(OBS, i, batch=9)

    def test_entire_actual_chain_including_separate_late_return_and_el0_evidence(self):
        after = aux.previous_recovery(BASE)
        last = aux.gate.claimed_round(OBS, aux.PREVIOUS[-1][1])
        self.assertTrue(hmac.compare_digest(after, aux.gate.boot_change(last)[1]),
                        'physical chain ended on a different Android boot')
        result = self.closed['userland']
        self.assertIs(result['physical_project_pid1_el0_verified'], True)
        self.assertIs(result['secondary_md1_mount_succeeded'], False)
        self.assertIs(result['console_open_return_value_observed'], False)
        self.assertEqual((result['prior_photo_id_readable'], result['repeat_owner_id_matches']), (15, 16))

    def test_incorrect_expected_digest_cannot_accept_the_real_stock_response(self):
        row = self.closed['rounds'][0]
        old = aux.gate.claimed_round(OBS, row['image_sha256'])
        wrong = dict(row['receipts'])
        wrong['stock-fastboot-response.bin'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'archived receipt differs'):
            aux._load_round_files(old, wrong)
        actual = aux.gate.private_bytes(old / 'stock-fastboot-response.bin', 8192)
        self.assertTrue(hmac.compare_digest(hashlib.sha256(actual).hexdigest(),
                                            row['receipts']['stock-fastboot-response.bin']))

    def test_actual_late_recovery_cannot_be_replaced_by_the_prior_boot(self):
        row = self.closed['rounds'][1]
        old = aux.gate.claimed_round(OBS, row['image_sha256'])
        before, after = aux.gate.boot_change(old)
        self.assertTrue(hmac.compare_digest(aux._round_recovery(OBS, row, 2, before), after))
        with self.assertRaisesRegex(ValueError, 'do not continue'):
            aux._round_recovery(OBS, row, 2, after)


if __name__ == '__main__':
    unittest.main()
