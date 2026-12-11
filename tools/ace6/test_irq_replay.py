"""Regression tests for interrupt-controller state at the same-CPU return boundary."""

from copy import deepcopy
import importlib.util
import os
from pathlib import Path
import struct
import sys
import unittest

RAM = Path(__file__).resolve().parent / "mac/ram"
sys.path.insert(0, str(RAM))
try:
    from irq_replay import D, MASK, PIN, R, R_SIZE, STRIDE, Model, audit, validate_nodes
finally:
    sys.path.remove(str(RAM))


class RegisterTests(unittest.TestCase):
    def test_w1s_preserves_unrelated_bits_and_group_change_is_not_restore(self):
        g=Model()
        before=g.snapshot()
        g.write("R",0x10100,4,MASK)
        g.write("R",0x1041b,1,0xa0)
        self.assertEqual(g.rd["ISENABLER0"], before["redistributor"]["ISENABLER0"] | MASK)
        self.assertEqual(g.rd["IPRIORITYR27"],0xa0)
        self.assertEqual(g.rd["IGROUPR0"],before["redistributor"]["IGROUPR0"])

    def test_disable_preserves_pending_active_and_other_spis(self):
        g=Model()
        g.pending=g.active={48,49,82}
        g.write("D",0x184,4,1<<16)
        self.assertEqual(g.spi_enabled, {49,82})
        self.assertEqual(g.pending, {48,49,82})
        self.assertEqual(g.active, {48,49,82})

    def test_combined_and_split_priority_drop(self):
        for split in (True,False):
            with self.subTest(split=split):
                g=Model(split)
                g.active={48}
                g.running={48}
                g.system("EOIR1",False,48)
                self.assertFalse(g.running)
                self.assertEqual(g.active,{48} if split else set())
                if split:
                    g.system("DIR",False,48)
                    self.assertFalse(g.active)

    def test_reject_unmodeled_and_acknowledging_accesses(self):
        g=Model()
        for call in (lambda:g.read("D",0x104,4), lambda:g.read("R",0x1234,4),
                     lambda:g.write("R",0x10380,4,0xffffffff),
                     lambda:g.write("D",0x400,4,0), lambda:g.system("IAR1",True)):
            with self.assertRaises(ValueError):
                call()

    def test_mismatched_irq_parent_layout_and_timer_rejected(self):
        def be(*data): return struct.pack(">" + "I"*len(data), *data)
        ph=be(1)
        ns={"":{"#address-cells":be(2)},
            "/soc":{"#address-cells":be(1),"#size-cells":be(1),"ranges":be(0,0,0,0xffffffff),
                    "interrupt-parent":ph},
            "/soc/g":{"compatible":b"arm,gic-v3\0","interrupt-controller":b"",
                      "#interrupt-cells":be(3), "reg":be(D,65536,R,R_SIZE), "phandle":ph,
                      "redistributor-stride":struct.pack(">Q",STRIDE)},
            "/soc/t":{"compatible":b"arm,armv8-timer\0","interrupts":
                      be(1,13,0xff08,1,14,0xff08,1,11,0xff08,1,10,0xff08)}}
        self.assertEqual(validate_nodes(ns)["timer_ppi"],27)
        for node, prop, val in (("/soc","ranges",be(0,0,0x8000,0xffffffff)),
                                ("/soc/t","interrupt-parent",be(9)), ("/soc/t","interrupts",bytes(48)),
                                ("/soc/g","redistributor-stride",be(0,0x20000)),
                                ("/soc/g","status",b"disabled\0")):
            with self.subTest(prop=prop):
                altered=deepcopy(ns)
                altered[node][prop]=val
                with self.assertRaises(ValueError): validate_nodes(altered)


class LinkedTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("ACE6_TEST_IRQ_KERNEL") and importlib.util.find_spec("unicorn"),
                         "requires the pinned private Mach-O and Unicorn 2.1.4")
    def test_linked_image(self):
        result=audit(os.environ["ACE6_TEST_IRQ_KERNEL"],os.environ.get("ACE6_TEST_IRQ_FDT"))
        self.assertEqual(result["kernel_sha256"],PIN)
        if os.environ.get("ACE6_TEST_IRQ_FDT"):
            self.assertEqual(result["captured_fdt"]["timer_ppi"],27)
        early,late,unready,combined,split=result["scenarios"]
        self.assertEqual(early["cpu_init_events"],[])
        self.assertFalse(any(e[1] in ("D","R") for e in early["return_events"]))
        self.assertIn("_gic_v3_irq_cpu_init",late["executed"])
        self.assertNotEqual(late["before"]["redistributor"]["ISENABLER0"],
                            late["at_efi_entry"]["redistributor"]["ISENABLER0"])
        self.assertFalse(any(e[:3]==["write","D","CTLR"] for e in late["cpu_init_events"]))
        self.assertTrue(any(e[:3]==["write","D","CTLR"] for e in unready["cpu_init_events"]))
        self.assertTrue(any(e[:3]==["write","R","WAKER"] for e in unready["cpu_init_events"]))
        self.assertNotEqual(unready["before"]["cpu_interface"]["AP1R0"],
                            unready["at_efi_entry"]["cpu_interface"]["AP1R0"])
        for case in (combined,split):
            self.assertEqual(case["at_efi_entry"]["pending"],[49,82])
            self.assertEqual(case["at_efi_entry"]["enabled_spi"],[49])
            self.assertNotIn("_gic_v3_irq_cpu_shutdown",case["executed"])
        self.assertEqual(combined["at_efi_entry"]["active"],[])
        self.assertEqual(split["at_efi_entry"]["active"],[48])
        self.assertFalse(result["hardware_tested"])


if __name__ == "__main__":
    unittest.main()
