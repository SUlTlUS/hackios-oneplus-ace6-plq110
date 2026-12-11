"""Host-only clock diagnostic build identity and live Mach-O regression checks."""
from copy import deepcopy
import json
import os
from pathlib import Path
import struct
import sys
import unittest

RAM=Path(__file__).resolve().parent/"mac/ram"
sys.path.insert(0,str(RAM))
try:
    import clock_kernel as build
    import clock_kernel_replay as replay
finally:
    sys.path.remove(str(RAM))


def fake_mach(uuid=b"u"*16):
    hdr=struct.pack("<8I",0xfeedfacf,0x100000c,0,2,1,24,0,0)
    return hdr+struct.pack("<2I",0x1b,24)+uuid+b"body"


class PrivateProfile(unittest.TestCase):
    def test_only_uuid_may_differ(self):
        ref=fake_mach()
        copy=fake_mach(b"z"*16)
        self.assertTrue(build.compare_relink(ref,copy)["other_bytes_equal"])
        for bad in (copy[:-1],copy[:-1]+b"x",copy[:39]+b"w"+copy[40:],copy+b"x",bytes(56)):
            with self.assertRaises(ValueError):build.compare_relink(ref,bad)

    def test_cannot_hide_another_load_command(self):
        ref=bytearray(fake_mach())
        struct.pack_into("<II",ref,16,2,48)
        ref=ref[:-4]+struct.pack("<II",0x1b,24)+b"v"*16+b"body"
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            build.uuid_span(ref)

    def test_profile_is_offline_and_pins_three_compilation_units(self):
        d=build.load_profile()
        self.assertFalse(d["device_boot_authorized"])
        self.assertEqual(set(d["files"]),set(build.FILES))
        self.assertEqual(build.ram.sha(build.ram.small(build.BOARD/"clock-return.patch")),d["patch_sha256"])
        self.assertTrue(all(len(h)==64 for pair in d["files"].values() for h in pair))
        self.assertEqual(len(build.sources()),9)


@unittest.skipUnless(os.environ.get("ACE6_CLOCK_KERNEL") and os.environ.get("ACE6_CLOCK_REFERENCE"),
                     "requires both private linked XNU images")
class LinkedClock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m=replay.MachO(os.environ["ACE6_CLOCK_KERNEL"])
        cls.old=replay.MachO(os.environ["ACE6_CLOCK_REFERENCE"])
        cls.proof=replay.review(cls.m,cls.old)

    def test_compiled_event_path(self):
        self.assertEqual(self.proof["event_case_reference"]["final"],0x4c)
        self.assertEqual(self.proof["event_case_reference"]["tools_supplied_register_accesses"],
                         [(replay.CNTK,"read",0),(replay.CNTK,"write",0x4c)])
        for case in self.proof["event_cases_diagnostic"]:
            self.assertEqual(case["final"],case["initial"])
            self.assertEqual(case["instructions"],1)
            self.assertEqual(case["tools_supplied_register_accesses"],[])

    def test_cache_formats_and_old_kernel_counterexample(self):
        self.assertEqual(self.proof["observed_cache_fields"]["2"],[64,12,16384,12<<20])
        self.assertEqual(self.proof["ccidx0_synthetic"],[64,4,256,65536])
        self.assertTrue(self.proof["reserved_ccidx_no_selector_write"])
        self.assertTrue(self.proof["oversize_cache_rejected_after_restore"])
        old=self.proof["reference_cache_counterexample"]
        self.assertEqual((old["c_dsize"],old["c_l2size"]),(256,768))

    def test_published_globals_on_both_page_granules(self):
        vals={r["page_shift_fixture"]:r for r in self.proof["do_cacheid_cases"]}
        self.assertEqual((vals[12]["cache_colors"],vals[14]["cache_colors"]),(256,64))
        for row in vals.values():
            self.assertEqual((row["c_isize"],row["c_dsize"],row["c_l2size"]),(131072,65536,12<<20))
            self.assertEqual(row["selector_writes"],[0,2,1,2,2,2])
            self.assertFalse(row["after_kprintf_executed"])

    def test_interrupted_hardware_selection_recovers_through_real_checkpoint(self):
        e=self.proof["emergency"]
        self.assertEqual((e["real_interrupted_selection"],e["restored_selection"]),(1,2))
        self.assertTrue(e["live_cleared"] and e["second_cleanup_has_no_write"] and e["ttbr0_identity_verified"])
        self.assertEqual(e["branch_trace"],["_loader_checkpoint","_loader_jump","_loader_jump.cold.1",
                                             replay.RESTORE,"_gic_v3_irq_quiesce"])
        self.assertFalse(e["firmware_stub_executed"] or e["physical_mmio_mapped"] or self.proof["device_boot_authorized"])

    def test_reference_cannot_pass_as_diagnostic(self):
        with self.assertRaises(ValueError):
            replay.review(self.old,self.old)

    def test_copy_bytes_mutated_outside_uuid_are_rejected(self):
        raw=bytearray(self.m.data)
        raw[-4]^=1
        with self.assertRaisesRegex(ValueError,"differs outside"):
            build.compare_relink(self.m.data,raw)


if __name__=="__main__":
    unittest.main()
