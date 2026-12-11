"""Check the measured CPU register and cache inputs for pre-GIC replay."""

import os
from pathlib import Path
import sys
import unittest
from copy import deepcopy

RAM=Path(__file__).resolve().parent/"mac/ram"
sys.path.insert(0,str(RAM))
try:
    import boot_progress as model
finally:
    sys.path.remove(str(RAM))
from clock_checkpoint import REAL_CPU


class InputTests(unittest.TestCase):
    def test_ccidx_and_selector_mapping(self):
        dims=model.compare_geometry(REAL_CPU)
        self.assertEqual([dims[str(i)]["architectural"]["bytes"] for i in range(3)],[65536,131072,12<<20])
        self.assertEqual([dims[str(i)]["compiled_legacy"]["bytes"] for i in range(3)],[256,256,768])
        for field,value in (("CSSELR_EL1",13),("MPIDR_EL1",1),("CNTKCTL_EL1",-1),("MIDR_EL1",True)):
            modified=deepcopy(REAL_CPU);modified[field]=value
            with self.assertRaises(ValueError):model.inventory(modified)
        incomplete=deepcopy(REAL_CPU);del incomplete["CCSIDR_EL1"][2]
        with self.assertRaises(ValueError):model.inventory(incomplete)

    def test_readback_detects_both_changed_architectural_registers(self):
        self.assertTrue(model.compare_readback(REAL_CPU,REAL_CPU)["matching"])
        changed={**REAL_CPU,"CSSELR_EL1":1,"CNTKCTL_EL1":0x4c}
        res=model.compare_readback(REAL_CPU,changed)
        self.assertTrue({"CNTKCTL_EL1","CSSELR_EL1"}==set(res["changed"]))
        self.assertFalse(res["matching"] or res["wfe_event_latch_observed"])


@unittest.skipUnless(os.environ.get("ACE6_PROGRESS_PRIVATE"),"requires the private PLQ110 reconstruction")
class MeasuredRuns(unittest.TestCase):
    def test_actual_inputs_and_returns(self):
        import json
        env=json.loads(model.read_bounded(os.environ["ACE6_PROGRESS_PRIVATE"],65536))
        captured=model.read_inventory(env["inventory"])
        self.assertEqual(captured,REAL_CPU)
        m=model.MachO(env["kernel"])
        for root,manifest,tree in ((False,env["plain_manifest"],env["plain_tree"]),
                                    (True,env["root_manifest"],env["root_tree"])):
            record=model.reference_profile(m,manifest,root)
            raw=model.read_bounded(tree,65536)
            for cp in (14,16):
                r=model.run(m,record,raw,model.STUBS[1],cp,cpu_inventory=captured)
                self.assertTrue(r["reached"] and r["return_tables_verified"] and r["irq_masked_every_instruction"])
                self.assertFalse(r["gic_initialized"] or r["framebuffer_accessed"] or r["hardware_boot_authorized"])
                self.assertEqual(r["final_cntkctl"],"0x4c")
                self.assertEqual(r["arm64_eventi_at_checkpoint"],4)
                self.assertFalse(r["counts"]["random_seed"] or r["counts"]["boot_epoch"])
                if cp==16:
                    self.assertEqual(r["cache_selector_writes"],[0,2,1])
                    self.assertFalse(r["csselr_unchanged"])
                    self.assertEqual(r["system_reads"]["15/MIDR_EL1"],["0x514f0014"])
                    self.assertEqual(set(r["modeled_architectural_reads"]),
                                     {"MIDR_EL1","MPIDR_EL1","ID_AA64DFR0_EL1","CLIDR_EL1","CCSIDR_EL1"})


if __name__=="__main__":
    unittest.main()
