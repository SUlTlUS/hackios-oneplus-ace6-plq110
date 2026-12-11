"""Clock-candidate VM replay scope and evidence checks. No device calls."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

RAM=Path(__file__).resolve().parent/"mac/ram"
sys.path.insert(0,str(RAM))
try:
    import clock_vm_replay as v
finally:
    sys.path.remove(str(RAM))


class InputChecks(unittest.TestCase):
    def test_proven_pram_and_unbacked_display_are_disjoint(self):
        self.assertLess(0xc0000000+24892464,v.pr.BASE)
        self.assertEqual(v.pr.BASE+v.pr.SIZE,0xc3f80000)
        self.assertLess(v.pr.BASE+v.pr.SIZE,0xfc800000)
        self.assertEqual(v.pr.ATTRS&3,3)
        self.assertEqual(v.pr.ATTRS>>2&7,1)
        self.assertTrue(v.pr.ATTRS&(1<<54) and v.pr.ATTRS&(1<<53))

    def test_bad_apple_tree_and_xnup_do_not_open_pram(self):
        with self.assertRaises(v.bp.Guard):
            v.pr.properties(bytes(4))
        with self.assertRaises(v.bp.Guard):
            v.pr.loader_scratch(bytes(64),None,None,24892464)


@unittest.skipUnless(os.environ.get("ACE6_CLOCK_VM_RESULTS"),"requires private verified replay receipts")
class PrivateEvidence(unittest.TestCase):
    def test_merged_replay_and_tamper_controls(self):
        p=Path(os.environ["ACE6_CLOCK_VM_RESULTS"])
        original=json.loads(v.bp.read_bounded(p,32768))
        self.assertTrue(v.verify_framebuffer_stop(original))
        for path,value in (
            (("paired_firmware_tested",),True),(("checkpoints",),original["checkpoints"]+[20]),
            (("pages_zeroed",),191),(("prior_pram","compiled_byte_writes"),0),
            (("pram","guest_zero_verified"),False),(("pram","leaf_count"),127),
            (("active_tables",0,"observed_after_isb"),False),(("blocked","end"),"0xfd596200"),
            (("blocked","start"),"0x0"),(("blocked","options"),3)):
            r=copy.deepcopy(original);parent=r
            for component in path[:-1]:parent=parent[component]
            parent[path[-1]]=value
            with self.subTest(path=path):
                with self.assertRaises(v.bp.Guard):v.verify_framebuffer_stop(r)

    def test_actual_cpu_and_root_pair_are_pinned(self):
        p=Path(os.environ["ACE6_CLOCK_VM_RESULTS"])
        r=json.loads(v.bp.read_bounded(p,32768))
        self.assertEqual(r["new_paired_xnup_sha256"],v.CARRIER)
        self.assertEqual(r["prior_pram"]["zero_sha256"],hashlib.sha256(bytes(524288)).hexdigest())
        self.assertEqual(r["observations"]["pmap_init_pte_page"],132)
        self.assertTrue(r["no_guest_helper_calls_mocked"])

    def test_descriptor_only_cp20_and_negative_controls(self):
        p=Path(os.environ["ACE6_CLOCK_VM_RESULTS"]).with_name("display-ptes.json")
        r=json.loads(v.bp.read_bounded(p,32768))
        self.assertTrue(v.verify_descriptor_cp20(r))
        for path,value in ((("display","pixels_provided"),True),(("display","first_pixel_access"),{}),
                           (("display","ptes"),3479),(("display","verified"),False),
                           (("stop_before_firmware_handoff","ttbr0"),"0x0"),
                           (("stop_before_firmware_handoff","irq_masked"),False),
                           (("checkpoints",),r["checkpoints"][:-1]),(("paired_firmware_tested",),True)):
            f=copy.deepcopy(r);parent=f
            for key in path[:-1]:parent=parent[key]
            parent[path[-1]]=value
            with self.subTest(path=path):
                with self.assertRaises(v.bp.Guard):v.verify_descriptor_cp20(f)
