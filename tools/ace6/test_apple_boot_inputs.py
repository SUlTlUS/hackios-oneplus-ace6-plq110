"""Host-only regressions against the genuine local 23G90 images. No guest or device access."""
from pathlib import Path
import secrets
import shutil
import struct
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE/'mac/local'))
import apple_boot_inputs as b


@unittest.skipUnless((b.ROOT/b.INPUT/'verified-volumes.json').is_file(), 'private authenticated firmware unavailable')
class AppleInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = b.ROOT/b.BUILD/('apple-inputs-test-'+secrets.token_hex(8))
        cls.addClassCleanup(shutil.rmtree, cls.out, ignore_errors=True)
        cls.r = b.audit(b.ROOT, cls.out)

    def test_original_interpreter_and_both_embedded_signatures(self):
        app, linker = (self.r['originals'][k] for k in (b.LAUNCH, b.DYLD))
        self.assertEqual((app['load_dylinker'], linker['id_dylinker'], linker['filetype']), (b.DYLD, b.DYLD, 7))
        self.assertEqual(app['libraries'], b.LIBS)
        self.assertEqual(linker['libraries'], {})
        self.assertTrue(app['signature']['parent_launch_constraint'])
        for actual in (app, linker):
            self.assertTrue(actual['host_codesign_strict'] and actual['signature']['original_ad_hoc'])
            self.assertEqual(actual['signature']['cms_payload_bytes'], 0)
        self.assertFalse(self.r['guest_execution'] or self.r['target_trust_or_parent_constraint_evaluated'])

    def test_canonical_namespaces_and_genuine_cached_objects(self):
        self.assertEqual(self.r['independent_files_at_exact_dependency_paths'], {'os':[], 'systemos':[], 'appos':[]})
        rows = self.r['cache']['direct_dependency_images']
        self.assertEqual({k:r['binding'] for k,r in rows.items()}, b.LIBS)
        self.assertEqual({v['member'] for v in rows.values()}, {'.01','.05','.21','.48','.77'})
        self.assertEqual(rows['/usr/lib/libSystem.B.dylib']['mach_uuid'], '4c9b1223-3877-3108-bfde-a7754043fa67')
        self.assertEqual(len({r['mach_uuid'] for r in rows.values()}), 9)
        self.assertFalse(self.r['current_root_usr_exists'] or self.r['current_aux_usr_exists'])

    def test_distinguishes_capacity_from_a_usable_cache(self):
        caps = self.r['capacity']
        self.assertEqual((caps['two_originals_bytes'], caps['two_originals_data_blocks']), (1954016, 478))
        self.assertEqual(caps['free_blocks']-caps['two_originals_data_blocks'], 441)
        cache = self.r['cache']
        self.assertEqual((len(cache['runtime_members_in_addition_to_main']),cache['main_and_members_bytes']),
                         (83,5225676800))
        self.assertGreater(cache['main_and_members_bytes'], caps['aux_bytes'])
        self.assertFalse(self.r['apple_launchd_main_observed'])

    def test_rejects_truncated_commands_or_changed_original(self):
        raw = b.take(self.out/'sbin/launchd', 1<<20)
        with self.assertRaises(ValueError):
            b.mach(raw[:45])
        altered = bytearray(raw)
        struct.pack_into('<I', altered, 36, 0)
        with self.assertRaises(ValueError):
            b.mach(altered)
        with self.assertRaises(ValueError):
            b.original(b.LAUNCH, altered)

    def test_rejects_mixed_cache_and_invalid_signature_bounds(self):
        raw = bytearray(b.take(self.out/'cache-index', 1<<20))
        raw[88] ^= 1
        with self.assertRaises(ValueError):
            b.cache_table(raw)
        app = b.take(self.out/'sbin/launchd', 1<<20)
        with self.assertRaises(ValueError):
            b.signature(app, (len(app)-10, 11))

    def test_keeps_sealed_artifacts_and_refuses_overwrite(self):
        with self.assertRaises(ValueError):
            b.audit(b.ROOT, self.out)
        with self.assertRaises(ValueError):
            b.audit(b.ROOT, b.ROOT/b.INPUT)
        self.assertEqual(b.digest(b.take(b.ROOT/b.AUX, 4<<20)), b.AUX_SHA)
        for path, expected in b.FILES.items():
            self.assertEqual(b.digest(b.take(self.out/path[1:], 2<<20)), expected[1])


if __name__ == '__main__':
    unittest.main()
