"""Regression tests for the Mac candidate's bounded early boot path."""

import json
import os
import struct
import unittest

from board import ROOT
from checkpoint import bundle_target
from kernel_review import MAC_KERNEL, RELEASE_KERNEL, expected_review, region_digest, validate_mmu


class KernelReviewTests(unittest.TestCase):
    def test_relocated_operand_keeps_both_registers_and_target(self):
        def sample(immediate, dst=1):
            return struct.pack("<III", 0x90000001, 0x91000020 | (immediate << 10) | dst, 0xd65f03c0)
        refs = ((0, "address", "data"),)
        first = sample(8)
        a = region_digest(first, 0x4000, refs, {"data":0x4008})
        self.assertEqual(a, region_digest(sample(12), 0x9000, refs, {"data":0x900c}))
        with self.assertRaises(ValueError):
            region_digest(first, 0x4000, refs, {"data":0x4010})
        with self.assertRaises(ValueError):
            region_digest(sample(8, 3), 0x4000, refs, {"data":0x4008})
        self.assertNotEqual(a, region_digest(first[:-1]+b"\0", 0x4000, refs, {"data":0x4008}))

    def test_candidate_bundle_requires_its_own_receipt(self):
        kernel = {"kernel_sha256": MAC_KERNEL}
        m = {"launch_checkpoint":2,"checkpoints":[999,2],"kernel":kernel}
        with self.assertRaises(ValueError):
            bundle_target(m)
        kernel["early_review"] = expected_review(RELEASE_KERNEL)
        with self.assertRaises(ValueError):
            bundle_target(m)
        kernel["early_review"] = expected_review(MAC_KERNEL)
        self.assertEqual(bundle_target(m), 2)
        with self.assertRaises(ValueError):
            expected_review("a"*64)
        with self.assertRaises(ValueError):
            validate_mmu(MAC_KERNEL, {"kernel_sha256":MAC_KERNEL})

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE"), "uses the Mac return and original device capture")
    def test_actual_mac_bootstrap_profile(self):
        from loader import inspect_kernel
        root = ROOT/"out/ace6"
        kernel = root/"returns/33693502a66c/ace6-xnu26-candidate.bin"
        if not kernel.is_file():
            self.skipTest("Mac candidate not imported")
        layout = json.loads((root/"xnu26/manifest.json").read_text())["inputs"]["layout"]
        proof = inspect_kernel(kernel, layout, 5)
        self.assertEqual(proof["early_review"], expected_review(MAC_KERNEL))
        self.assertEqual(bundle_target(dict(kernel=proof, launch_checkpoint=5, checkpoints=[999,5])), 5)
        replay = proof["bootstrap_mmu"]
        for digest, changed in ((RELEASE_KERNEL, replay), (MAC_KERNEL, dict(replay, boot_args="0x9059fc000")),
                                (MAC_KERNEL, dict(replay, table_pool=["0x9031e6000", "0x903206000"]))):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                validate_mmu(digest, changed)
