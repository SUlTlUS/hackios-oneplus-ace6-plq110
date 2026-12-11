"""Verify the fixed CP20 package, the returned-parent boundary and negative input cases."""
import json
import os
from pathlib import Path
import struct
import sys
import unittest

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS / "mac/local"))
import rooted_package as rp


def ffs(content, state):
    header = bytearray(24)
    header[:16] = rp.CONTAINER.bytes_le
    header[18] = 0x0b
    header[20:23] = (24 + len(content)).to_bytes(3, "little")
    header[23] = state
    return bytes(header) + content


class EnvelopeTest(unittest.TestCase):
    def fixture(self):
        limit = rp.package.MAILBOX
        p = bytearray(b"\xff" * rp.package.FD_SIZE)
        struct.pack_into("<Q", p, 32, limit)
        struct.pack_into("<H", p, 48, 72)
        p[limit:limit+8] = b"AC6TAIL1"
        old = ffs(b"parent content", 0xf8)
        p[72:72+len(old)] = old
        return bytes(p)

    def test_preserves_reference_prefix_and_mailbox(self):
        ref = self.fixture()
        input_file = ffs(b"new data of a different size", 7)
        new = rp.replace_container(ref, input_file)
        self.assertEqual(rp.outer_container(new), 72)
        self.assertEqual(new[:72], ref[:72])
        self.assertEqual(new[rp.package.MAILBOX:], ref[rp.package.MAILBOX:])
        self.assertEqual(new[72+23], 0xf8)
        self.assertEqual(new[72+24:72+len(input_file)], input_file[24:])

    def test_rejects_damaged_original_or_replacement(self):
        ref = self.fixture()
        bad = bytearray(ref); bad[rp.package.MAILBOX] ^= 1
        with self.assertRaisesRegex(ValueError, "mailbox"):
            rp.replace_container(bad, ffs(b"x", 7))
        extra = bytearray(ref); extra[1024] = 0
        with self.assertRaisesRegex(ValueError, "after outer"):
            rp.replace_container(extra, ffs(b"x", 7))
        adjusted = bytearray(ffs(b"x", 7)); adjusted[20] += 1
        with self.assertRaisesRegex(ValueError, "replacement"):
            rp.replace_container(ref, adjusted)
        with self.assertRaisesRegex(ValueError, "replacement"):
            rp.replace_container(ref, ffs(b"x", 0xf8))

    def test_ambiguous_source_and_stale_carrier_refused(self):
        with self.assertRaises(ValueError):
            rp.substitute(b"match match", b"match", b"replacement")
        with self.assertRaisesRegex(ValueError, "XNUP header"):
            rp.inspect_payload(b"XNUP" + bytes(32))


@unittest.skipUnless(os.environ.get("ACE6_ROOTED_TAG"), "private CP20 stage not configured")
class PackedArtifactTest(unittest.TestCase):
    def setUp(self):
        self.tag = os.environ["ACE6_ROOTED_TAG"]
        _, _, self.out = rp.paths(self.tag)

    def test_candidate_matches_independent_inspection(self):
        report = rp.inspect(self.tag)
        saved = json.loads(rp.read_bounded(self.out / "manifest.json", 65536))
        self.assertEqual(saved, report)
        self.assertTrue(report["sec_and_mailbox_byte_identical"])
        self.assertTrue(report["audit"]["saved_par_restored_and_compared"])
        self.assertEqual(report["allocation_geometry"]["payload_bytes"], 64 << 20)
        self.assertEqual(report["allocation_geometry"]["high_bytes"], 6 << 30)
        self.assertEqual(report["audit"]["active_diagnostic_register_writes"], ["PAR_EL1"])

    def test_apfs_bit_and_wrong_child_refused(self):
        efi, _, carrier = rp.pair_inputs()
        changed = bytearray(carrier)
        ramdisk = 8 + 24 + ((20697976 + 15) & ~15) + 24
        changed[ramdisk+512] ^= 1
        with self.assertRaisesRegex(ValueError, "ramdisk digest"):
            rp.inspect_payload(changed)
        parent = rp.read_bounded(rp.PARENT_FV / "SILICIUM_UEFI.fd", rp.package.FD_SIZE)
        current = rp.read_bounded(self.out / rp.FD, rp.package.FD_SIZE)
        altered = bytearray(efi); altered[-1] ^= 1
        token = json.loads(rp.read_bounded(self.out / "manifest.json", 65536))["usb_log"]["id"]
        with self.assertRaisesRegex(ValueError, "different EFI child"):
            rp.verify_fd(current, parent, altered, token)
        with self.assertRaisesRegex(ValueError, "wrong reference FD"):
            rp.verify_fd(current, current, efi, token)
        with self.assertRaisesRegex(ValueError, "USB"):
            rp.verify_fd(current, parent, efi, "0000000000000000")


if __name__ == "__main__":
    unittest.main()
