"""Host-only positive and negative controls for the fixed PLQ110 first program."""

import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "mac/ram"))
import userspace_evidence as e
import userspace_evidence_witness as w


class Geometry(unittest.TestCase):
    def test_short_vfs_data_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "geometry"):
            e.vfs_table(bytes(767), 1, 2, 3, 4)

    def test_checksum_rejects_an_incomplete_block_before_execution(self):
        if importlib.util.find_spec("unicorn") is None:
            self.skipTest("requires project host emulator")
        with self.assertRaisesRegex(ValueError, "unsupported block"):
            e.checksum_leaf(None, bytes(4095))

    def test_witness_refuses_unreviewed_source(self):
        with self.assertRaisesRegex(ValueError, "unreviewed syscall translation unit"):
            w.transform(b"int x;")

    @unittest.skipUnless(sys.platform == "darwin" and w.DB.is_file(), "requires private source compile cache")
    def test_witness_branch_and_disabled_object(self):
        with tempfile.TemporaryDirectory(dir=e.BUILD) as d:
            out = w.build(d)
            receipt = json.loads(e.read(out / "compile.json", 8192))
            self.assertTrue(receipt["disabled_matches_original_text"])
            self.assertEqual(receipt["callsite_in"], "_unix_syscall")
            self.assertIn("_csblob_get_cdhash", receipt["observer_direct_calls"])
            self.assertFalse(set(receipt["observer_direct_calls"]) & {"_copyout", "_printf", "_execve"})
            for key in ("runtime_observation", "external_transport", "device_used", "signature_callback_modified"):
                self.assertFalse(receipt[key])


@unittest.skipUnless(all(p.is_file() for p in (e.KERNEL, e.DISK, e.PAYLOAD, e.stage0.SEVEN)),
                     "requires the private fixed kernel and root")
class FixedInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = e.MachO(e.KERNEL)
        cls.raw = e.stage0.executable(e.DISK)

    def test_signed_partial_and_full_pages(self):
        result = e.signature(self.raw)
        self.assertEqual(result["signed_pages"], 3)
        self.assertEqual(result["saved_pc_after_svc_unslid"], "0x1000016ec")
        for off in (0, 0x4000, 0x86ef):
            b = bytearray(self.raw)
            b[off] ^= 1
            with self.subTest(off=off), self.assertRaisesRegex(ValueError, "signed code page"):
                e.signature(b)
        b = bytearray(self.raw)
        b[0x86f0 + 36 + 161] ^= 1
        with self.assertRaisesRegex(ValueError, "CodeDirectory"):
            e.signature(b)

    def test_wrong_root_callback_and_lower_priority_are_rejected(self):
        m = self.m
        data = e.data_at(m, e.sym(m, "_vfstbllist"), 768)
        pointers = tuple(e.sym(m, k) for k in ("_apfs_vfsops", "_apfs_mountroot", "_mockfs_vfsops", "_mockfs_mountroot"))
        self.assertEqual(e.vfs_table(data, *pointers)[3:5], ["apfs", "mockfs"])
        copied = bytearray(data)
        struct.pack_into("<Q", copied, 3 * 96 + 40, pointers[-1])
        swapped = data[:288] + data[384:480] + data[288:384] + data[480:]
        for data in (copied, swapped):
            with self.assertRaisesRegex(ValueError, "registration"):
                e.vfs_table(data, *pointers)

    @unittest.skipUnless(importlib.util.find_spec("unicorn") is not None, "requires project host emulator")
    def test_kernel_checksum_reads_every_byte_and_detects_damage(self):
        first = e.read(e.DISK, 4 << 20)[:4096]
        good = e.checksum_leaf(self.m, first)
        self.assertTrue(good["accepted"])
        self.assertEqual((good["different_disk_bytes_read"], good["guest_writes"]), (4096, 0))
        bad = bytearray(first)
        bad[-1] ^= 0x80
        self.assertFalse(e.checksum_leaf(self.m, bad)["accepted"])

    @unittest.skipUnless(sys.platform == "darwin" and e.BUILD_SOURCE.is_dir()
                         and importlib.util.find_spec("unicorn") is not None, "requires the Mac source and tools")
    def test_readonly_extraction_and_signature_remain_host_evidence(self):
        r = e.inspect()
        self.assertEqual(r["apfs_reader"]["launchd_inode"], 19)
        self.assertEqual(r["stage0"]["sha256"], e.stage0.EXEC_SHA)
        self.assertTrue(r["apfs_reader"]["seven_zip_bytes_matched"])
        self.assertTrue(r["stage0"]["macos_codesign_strict"])
        self.assertEqual(r["stage0"]["signing"], "ad hoc")
        self.assertEqual(r["linked_kernel"]["signature_policy"], "port MiniAMFI stand-in")
        self.assertIs(r["linked_kernel"]["trusted_issuer_authorization_demonstrated"], False)
        for field in ("device_access", "xnu_vfs_mounted", "xnu_exec_authorized", "actual_pid1_observed",
                      "actual_el0_observed", "console_output_observed", "has_aux_ramdisk"):
            self.assertIs(r[field], False)


if __name__ == "__main__":
    unittest.main()
