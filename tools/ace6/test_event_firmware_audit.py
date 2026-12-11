"""Offline event instruction inventory checks; no device access."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent/"mac/ram"))
import event_firmware_audit as e


class EventInventory(unittest.TestCase):
    def test_opcodes_and_branches(self):
        self.assertEqual([e.opcode(v) for v in (0xd503205f,0xd503207f,0xd503209f,0xd50320bf,
            0xd5031000,0xd503101f,0xd5031020,0xd503103f,0xd503203f)],
            ["WFE","WFI","SEV","SEVL","WFET","WFET","WFIT","WFIT",None])
        v=e.analyze_sections([(".text",0x1000,struct.pack("<3I",0x94000002,0xd503201f,0xd503205f))])
        self.assertEqual(v["events"][0]["direct_branches"],[{"rva":"0x1000","source":None}])

    @unittest.skipUnless((e.ROOT/"out/ace6/usb-log-clockcpu/manifest.json").is_file(),"private builds absent")
    def test_actual_packages_do_not_claim_event_ownership(self):
        for tag in e.TAGS:
            r=e.packed(tag);self.assertFalse(r["qualified_for_event_normalization"])
            self.assertEqual(set(r["images"]),set(e.PE_PATHS)|{"loader"})
            self.assertTrue(r["images"]["Diagnostic"]["psci_reset_immediate_triples"])
            self.assertTrue(r["images"]["loader"]["loader_restore_cntkctl_at"])
            self.assertTrue(r["images"]["loader"]["loader_save_cntkctl_at"])
            all_events=[site for im in r["images"].values() for site in im["events"]]
            self.assertFalse(any(x["op"] in ("WFET","SEVL","WFIT") for x in all_events))
            cpu=r["images"]["CPU"]["events"]
            self.assertTrue(any(x["op"]=="WFI" and any(q["source"].startswith("IdleLoopEventCallback") for q in x["direct_branches"]) for x in cpu))


if __name__=="__main__":
    unittest.main()
