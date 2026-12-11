"""Validate the post-EBS OS artifact without a device or a manufactured PID 1."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "mac/ram"))
import userspace_evidence_os as os_image
import userspace_evidence_os_check as controls


class PublicId(unittest.TestCase):
    def test_fixed_public_line_and_byte_order(self):
        r = bytes.fromhex("00011234569acdef")
        self.assertEqual(os_image.screen_line(r), "PLQ110 00011234569acdef APFS MD0 PID1 EL0 OPEN")
        for wrong in (bytes(8), bytes(7), bytes(9), "00011234569acdef"):
            with self.assertRaisesRegex(ValueError, "public run ID"):
                os_image.screen_line(wrong)

    def test_only_matching_single_terminal_line_is_classified(self):
        r = bytes.fromhex("00011234569acdef")
        line = os_image.screen_line(r)
        self.assertFalse(os_image.classify_line(line,r)["physical_origin_verified"])
        for n in (1,20):
            fault = f"PLQ110 {r.hex()} GIC STOP R{n:02}"
            self.assertEqual(os_image.classify_line(fault.ljust(len(line)),r)["gic_reason"],n)
        for bad in (line + "\n", line + " ", "PASS", line.replace("0001","0100"),
                    f"PLQ110 {r.hex()} GIC STOP R00",f"PLQ110 {r.hex()} GIC STOP R21"):
            with self.assertRaises(ValueError):
                os_image.classify_line(bad,r)

    @unittest.skipUnless(sys.platform == "darwin" and os_image.e.BUILD.is_dir(), "requires private Mac tools")
    def test_native_grid_has_no_physical_evidence_or_device(self):
        r = controls.check_renderer()
        self.assertEqual((r["cases"], r["positive_text_cells"], r["positive_page_queries"]), (19, 46, 871))
        self.assertEqual(r["physical_pixels_written"], 0)
        self.assertIs(r["process_created"], False)


KERNEL = os_image.e.BUILD / "userspace-os-rftt6wj7/mach.plq110.userspace-os.bin"


@unittest.skipUnless(KERNEL.is_file(), "requires the combined OS candidate")
class Linked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = os_image.MachO(KERNEL)

    def test_real_symbol_full_header_and_collision_in_rodata(self):
        r = os_image.review(self.m)
        self.assertEqual(r["root_pa"], "0x905940000")
        self.assertEqual(r["dt_pa"], "0x905d40000")
        self.assertEqual(r["loader_slot_file_offset"], "0x5417f0")
        slot = int(r["loader_slot_file_offset"], 16)
        first = self.m.data.index(b"XNULDRST")
        self.assertLess(first, slot)
        self.assertNotEqual(self.m.data[first:first+32], self.m.data[slot:slot+32])
        self.assertEqual(self.m.data[slot:slot+32], b"XNULDRST"+bytes(24))
        self.assertEqual(r["checked_direct_callees"]["_halt_all_cpus"],
                         ["_plq110_os_reset_after_display", "_plq110_stage0_keep_screen"])

    def test_rejects_prior_uncombined_image(self):
        if not (os_image.IRQ / "mach.plq110.os.bin").is_file():
            self.skipTest("requires the IRQ kernel")
        with self.assertRaisesRegex(ValueError, "different combined OS"):
            os_image.review(os_image.MachO(os_image.IRQ / "mach.plq110.os.bin"))

    @unittest.skipUnless(importlib.util.find_spec("unicorn") is not None, "requires project host emulator")
    def test_fresh_halt_and_restart_do_not_request_early_screen_or_efi(self):
        for restart in (False, True):
            r = controls.check_halt(self.m, restart)
            self.assertTrue(r["stopped_before_reset_service"])
            self.assertEqual(r["efi_calls"], 0)
            self.assertFalse(r["hardware_access"])


if __name__ == "__main__":
    unittest.main()
