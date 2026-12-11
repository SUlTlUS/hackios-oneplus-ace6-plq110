"""Real archived file and admission checks. No hardware access or guest execution."""
import hashlib
import hmac
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'mac/local'))
import os_apfs_round as apfs


class Guards(unittest.TestCase):
    def test_missing_or_old_pins_cannot_start(self):
        unused = hashlib.sha256(b'local integrity check').hexdigest()
        for bad in (None, '', '0' * 64, apfs.previous.IMAGE_PIN, apfs.previous.KERNEL_PIN,
                    apfs.previous.PRIOR_IMAGE, apfs.previous.PRIOR_KERNEL):
            with self.assertRaisesRegex(ValueError, 'not both pinned'):
                apfs._check_pins(bad, unused)
            with self.assertRaisesRegex(ValueError, 'not both pinned'):
                apfs._check_pins(unused, bad)
        with self.assertRaisesRegex(ValueError, 'not both pinned'):
            apfs._check_pins(unused, unused)

    def test_last_slot_does_not_alias_an_earlier_slot(self):
        obs = Path('observations')
        self.assertEqual((apfs.PROFILE, apfs.BATCH, apfs.SLOT, apfs.gate.MAX_BATCH_SLOTS), ('osapfs', 9, 3, 3))
        p = apfs.gate.batch_slot(obs, 3, batch=9)
        self.assertEqual(p.name, '.normal-os-batch09-round03.claimed')
        for i in (1, 2):
            self.assertNotEqual(p, apfs.gate.batch_slot(obs, i, batch=9))
        with self.assertRaises(ValueError):
            apfs.gate.batch_slot(obs, 4, batch=9)


BASE = apfs.gate.BASE
OBS = BASE / 'observations'


@unittest.skipUnless((OBS / '.normal-os-batch09-round02.claimed').is_file(), 'private physical receipts absent')
class RealArchive(unittest.TestCase):
    def test_prior_stock_claim_is_spent(self):
        with self.assertRaises(FileExistsError):
            apfs.available(OBS, apfs.previous.IMAGE_PIN)

    def test_exact_ordinary_stage2_photo_and_limits(self):
        d = apfs.gate.claimed_round(OBS, apfs.previous.IMAGE_PIN)
        photo = apfs.gate.private_bytes(d / 'owner-stage2-original.jpg', 1 << 20)
        self.assertTrue(hmac.compare_digest(hashlib.sha256(photo).hexdigest(), apfs.result.PHOTO))
        result = apfs.gate.checked_json(BASE / apfs.result.fixed.DIR / 'physical-stage2-result.json',
                                        2048, apfs.RESULT_PIN)
        self.assertEqual((result['real_project_stage2_init_pid1'], result['real_md1_mounted_readonly_at'],
                          result['apple_launchd_executed']), (True, '/annibale', False))
        with self.assertRaisesRegex(ValueError, 'unverified record'):
            apfs.gate.checked_json(d / 'owner-stage2-result.json', 2048, apfs.RESULT_PIN)

    def test_entire_real_archive_leads_to_last_recovery(self):
        d = apfs.gate.claimed_round(OBS, apfs.previous.IMAGE_PIN)
        before, after = apfs.gate.boot_change(d)
        self.assertFalse(hmac.compare_digest(before, after))
        self.assertTrue(hmac.compare_digest(apfs.previous_recovery(BASE), after),
                        'different recovered Android A boot')


if __name__ == '__main__':
    unittest.main()
