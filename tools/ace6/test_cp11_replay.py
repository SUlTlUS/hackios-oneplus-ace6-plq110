"""Check that CP11 proves early platform setup, without qualifying a RAM disk or hardware."""

import hashlib
import os
from pathlib import Path
import struct
import sys
import unittest

RAM=Path(__file__).resolve().parent/"mac/ram"
sys.path.insert(0,str(RAM))
try:
    import cp11_replay as proof
finally:
    sys.path.remove(str(RAM))


class PublicTests(unittest.TestCase):
    def header_fixture(self,rtc):
        # A layout-only dummy tree for the normalizer. It cannot be published
        # or replayed because it cannot match the independent normalized hash.
        buf=bytearray([45]*proof.TREE_PINS[rtc][0])
        for at,name,n in [(968,"random-seed",64)]+([(1356,"boot-epoch",8)] if rtc else []):
            buf[at-36:at]=struct.pack("<32sI",name.encode(),n)
        return buf

    def test_only_exact_leaf_values_normalized(self):
        for rtc in (False,True):
            data=self.header_fixture(rtc)
            result=proof.normalized_tree(data,rtc)
            wanted=set(range(968,1032)) | (set(range(1356,1364)) if rtc else set())
            self.assertEqual({i for i,(a,b) in enumerate(zip(data,result)) if a!=b},wanted)
            self.assertNotEqual(hashlib.sha256(result).hexdigest(),proof.NORMALIZED[rtc])
            data[968-36]^=1
            with self.assertRaises(ValueError): proof.normalized_tree(data,rtc)

    def test_wrong_size_and_non_efi_fail(self):
        with self.assertRaises(ValueError): proof.normalized_tree(bytes(4096),False)
        with self.assertRaises(ValueError): proof.efi_pairs(bytes(4096))


ENV=["ACE6_TEST_IRQ_KERNEL","ACE6_TEST_CP11_MANIFEST","ACE6_TEST_IRQ_FDT",
     "ACE6_TEST_CP11_PLAIN","ACE6_TEST_CP11_RTC"]


@unittest.skipUnless(all(os.environ.get(k) for k in ENV), "requires pinned Mach-O, no-root manifest, board FDT and full Apple trees")
class LinkedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k,cls.manifest,cls.fdt,cls.plain,cls.rtc=[Path(os.environ[k]) for k in ENV]
        cls.m=proof.MachO(cls.k)
        cls.rec=proof.reviewed_profile(cls.manifest,cls.m)

    def test_four_real_returns(self):
        result=proof.audit(self.k,self.manifest,self.fdt,self.plain,self.rtc)
        self.assertFalse(result["ramdisk_present"])
        self.assertEqual(result["later_native_ramdisk_consumer"]["RAMDisk"],"0xfffffff007bf6ef4")
        self.assertEqual(len(result["runs"]),4)
        for r in result["runs"]:
            self.assertEqual(r["checkpoint"],11)
            self.assertEqual(r["reason"],2)
            self.assertEqual(r["counts"]["instructions"],254587 if r["rtc_present"] else 254315)
            self.assertEqual(r["adt_variable_payload_reads"],dict(random_seed=0,boot_epoch=0))
            self.assertEqual(r["reviewed_pre_cp10_text_fixups"],10)
            self.assertTrue(r["no_guest_helper_calls_mocked"] and r["irq_masked_every_instruction"])
            self.assertEqual(r["cp10_to_cp11_sysregs_written"],[])
            self.assertEqual(r["midr_live_code_sha256"],proof.MIDR_CODE)
            self.assertFalse(r["device_mmio"] or r["framebuffer_accessed"] or r["hardware_tested"]
                             or r["efi_stub_executed"] or r["native_ramdisk_property_read"])

    def test_changed_midr_and_variable_values_still_return(self):
        t=bytearray(proof.read_bounded(self.rtc,65536))
        t[968:1032]=bytes([0xff])*64
        t[1356:1364]=bytes([0xab])*8
        report=proof.run(self.m,self.rec,t,proof.STUBS[1],midr=0x510f0010)
        self.assertEqual(report["sampled_system_reads"]["MIDR_EL1"],[0x510f0010])
        self.assertEqual(report["counts"]["instructions"],254587)
        self.assertEqual(report["adt_variable_payload_reads"],dict(random_seed=0,boot_epoch=0))
        t[500]^=1
        with self.assertRaises(ValueError): proof.run(self.m,self.rec,t,proof.STUBS[1])

    def test_no_root_efi_restore_uses_same_slot(self):
        raw=bytearray(proof.read_bounded(self.manifest.with_name("ace6-xnu26.efi"),2<<20))
        slots=proof.efi_pairs(raw)
        self.assertEqual(slots["TPIDR_EL1"],280)
        self.assertEqual(slots["TPIDRRO_EL0"],296)
        # Remove one exact LDR/MSR pair without relying on raw PE offsets.
        words=struct.pack("<II",0xf9400149|(296//8<<10),0xd51bd069)
        self.assertEqual(raw.count(words),1)
        at=raw.index(words); raw[at]^=4
        with self.assertRaises(ValueError): proof.efi_pairs(raw)


if __name__=="__main__":
    unittest.main()
