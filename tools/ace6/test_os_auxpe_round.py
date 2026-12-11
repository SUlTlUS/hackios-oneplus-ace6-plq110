"""File-only checks for the batch 9 slot 2 handoff and its actual predecessor."""
import hashlib
import hmac
from pathlib import Path
import sys
import unittest

LOCAL = Path(__file__).resolve().parent / 'mac/local'
sys.path.insert(0, str(LOCAL))
import os_auxpe_round as pe


class PinGuards(unittest.TestCase):
    def test_neither_missing_nor_old_image_or_kernel_is_eligible(self):
        distinct = hashlib.sha256(b'local pin validation').hexdigest()
        for bad in (None, '', '0' * 64, 'not a digest', pe.PRIOR_IMAGE, pe.PRIOR_KERNEL,
                    *(v for _, v in pe.aux.PREVIOUS)):
            for args in ((bad, distinct), (distinct, bad)):
                with self.assertRaisesRegex(ValueError, 'distinct osauxpe'):
                    pe._check_pins(*args)
        with self.assertRaisesRegex(ValueError, 'distinct osauxpe'):
            pe._check_pins(distinct, distinct)

    def test_only_the_second_slot_is_named(self):
        self.assertEqual((pe.PROFILE, pe.BATCH, pe.SLOT, pe.gate.MAX_BATCH_SLOTS), ('osauxpe', 9, 2, 3))
        b = Path('observations')
        self.assertEqual(pe.gate.batch_slot(b, pe.SLOT, batch=pe.BATCH).name,
                         '.normal-os-batch09-round02.claimed')
        self.assertNotEqual(pe.gate.batch_slot(b, 1, batch=9), pe.gate.batch_slot(b, 2, batch=9))


BASE = pe.gate.BASE
OBS = BASE / 'observations'


@unittest.skipUnless((OBS / '.normal-os-batch09-round01.claimed').is_file(), 'private batch 9 receipts absent')
class PhysicalArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.round = pe.gate.claimed_round(OBS, pe.PRIOR_IMAGE)

    def test_prior_camera_original_is_sealed(self):
        pe._photo(self.round)
        with self.assertRaisesRegex(ValueError, 'modified physical evidence'):
            pe._sealed(self.round / 'owner-panic-original.jpg', 1 << 20, pe.PRIOR_RAW)

    def test_recorded_panic_is_for_the_actual_old_kernel(self):
        pe._prior_panic(BASE, self.round)
        r = pe.gate.checked_json(self.round / 'owner-platform-panic.json', 4096, pe.PRIOR_PANIC)
        self.assertEqual((r['physical_platform_panic_seen'], r['secondary_disk_mount_reached'],
                          r['secondary_init_exec_seen']), (True, False, False))
        with self.assertRaisesRegex(ValueError, 'unverified record'):
            pe.gate.checked_json(self.round / 'owner-platform-panic.json', 4096, pe.PRIOR_PHOTO)

    def test_stock_readback_has_one_submit_and_independent_return(self):
        receipt = pe.gate.checked_json(self.round / 'independent-recovery.json', 4096, pe.PRIOR_INDEPENDENT)
        self.assertEqual(pe._stock(self.round), receipt['elapsed_original_android_a'])
        self.assertEqual((receipt['submissions'], receipt['extra_factory_reboot_commands']), (1, 0))
        with self.assertRaisesRegex(ValueError, 'modified physical evidence'):
            pe._sealed(self.round / 'stock-fastboot-response.bin', 4096, pe.PRIOR_PHOTO)

    def test_prior_image_claim_cannot_be_used_again(self):
        with self.assertRaises(FileExistsError):
            pe.available(OBS, pe.PRIOR_IMAGE)

    def test_old_image_contains_the_kernel_tied_to_the_panic(self):
        path = (BASE / pe.aux.IMAGE).parent / 'manifest.json'
        manifest = pe.gate.checked_json(path, 8192, pe.PRIOR_MANIFEST)
        self.assertEqual((manifest['sha256']['image'], manifest['sha256']['kernel']),
                         (pe.PRIOR_IMAGE, pe.PRIOR_KERNEL))
        with self.assertRaisesRegex(ValueError, 'unverified record'):
            pe.gate.checked_json(path, 8192, pe.PRIOR_IMAGE)

    def test_real_chain_ends_with_the_new_android_a_boot(self):
        before, after = pe.gate.boot_change(self.round)
        self.assertFalse(hmac.compare_digest(before, after))
        self.assertTrue(hmac.compare_digest(pe.previous_recovery(BASE), after),
                        'wrong final boot in the closed physical chain')


if __name__ == '__main__':
    unittest.main()
