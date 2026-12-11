"""No-device tests for the existing post-EBS XNU console and BSD markers."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent/"mac/ram"))
import os_console_coverage as c


@unittest.skipUnless(c.KERNEL.is_file() and importlib.util.find_spec("unicorn") is not None,
                     "requires unchanged osxa and the private host emulator")
class OsxaConsole(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=c.audit()

    def test_boot_args_choose_text_but_do_not_enable_or_paint(self):
        r=self.r
        self.assertEqual(r["selection_after_paniclog"]["0"]["mode"],"text")
        self.assertEqual(r["selection_after_paniclog"]["1"]["mode"],"graphics")
        self.assertEqual(r["late_printf"],"enters vcattach")
        gates=[(v["initialized"],v["enabled"],v["boundary"]) for v in r["video_gate"]]
        self.assertEqual(gates,[(False,False,"returned"),(False,True,"returned"),
                                (True,False,"returned"),(True,True,"_lck_ticket_lock")])
        self.assertFalse(r["pixel_accessed"])

    def test_unchecked_devfs_message_does_not_promote_a_hardware_claim(self):
        self.assertFalse(self.r["devfs_legacy_message"]["return_value_checked"])
        for name in ("establishes_devfs_success","establishes_apfs_md0"):
            self.assertFalse(self.r["devfs_legacy_message"][name])
        for name in ("actual_screen_acquired","actual_bsd_reached","actual_md0_mounted","actual_pid1","device_access"):
            self.assertIs(self.r[name],False)

    def test_attach_precedes_bsd_in_the_fixed_image(self):
        self.assertEqual([s["callee"] for s in self.r["linked_calls"]["_kernel_bootstrap_thread"]],
                         ["_PE_init_iokit","_initialize_screen","_bsd_init"])


if __name__=="__main__":
    unittest.main()
