"""Host checks for the bounded early VM table diagnostic."""
import copy
import os
from pathlib import Path
import struct
import sys
import unittest

RAM = Path(__file__).resolve().parent/"mac/ram"
sys.path.insert(0,str(RAM))
try:
    import vm_frontier as vm
finally:
    sys.path.remove(str(RAM))


class BoundaryTests(unittest.TestCase):
    def test_only_two_4k_pages_in_each_loader_profile(self):
        for top, window in ((vm.bp.TOP,1<<30),(vm.bp.TOP+vm.bp.ROOT_SIZE,6<<30)):
            self.assertEqual(vm.allocation(top,window,0),top)
            self.assertEqual(vm.allocation(top,window,1),top+4096)
            for index in (-1,2,True):
                with self.assertRaises(vm.bp.Guard):
                    vm.allocation(top,window,index)
        with self.assertRaises(vm.bp.Guard):
            vm.allocation(vm.bp.TOP,6<<30,0)

    def test_cache_line_coverage_has_no_implicit_zeroes(self):
        base=0x10000
        self.assertEqual(vm.block_for_zva(base+4095,4,base),(base+4032,64))
        for ptr,size in ((base+4096,4),(base-1,4),(base,2),(base,5),(base,20)):
            with self.assertRaises(vm.bp.Guard):
                vm.block_for_zva(ptr,size,base)

    def test_walk_rejects_bad_or_missing_descriptors(self):
        pool=(0x9031ce000,0x9031ee000)
        address=vm.va(0x905d50000)
        page=bytearray(pool[1]-pool[0])
        l1=vm.PAGE + 8*((address>>30)&255)
        l2=2*vm.PAGE + 8*((address>>21)&511)
        struct.pack_into("<Q",page,l1,pool[0]+2*vm.PAGE|3)
        struct.pack_into("<Q",page,l2,0x40000905c00601)
        self.assertEqual(vm.walk(address,pool,page)["physical"],"0x905d50000")
        for where,bad in ((l1,0),(l1,pool[1]|3),(l2,0),(l2,0x40000905a00601),
                          (l2,0x40000905c00641)):
            x=bytearray(page);struct.pack_into("<Q",x,where,bad)
            with self.assertRaises(vm.bp.Guard):
                vm.walk(address,pool,x)


@unittest.skipUnless(os.environ.get("ACE6_VM_FRONTIER_EVIDENCE"),"requires a private completed replay matrix")
class ReplayEvidenceTests(unittest.TestCase):
    def test_eight_frozen_profile_runs_and_negative_controls(self):
        import json
        folder=Path(os.environ["ACE6_VM_FRONTIER_EVIDENCE"])
        for name,has_root in (("root",True),("plain",False)):
            for g,mode in ((0,"native"),(1,"native"),(2,"native"),(0,"--original-stage1")):
                candidate=folder/f"{name}-checked-{g}-{mode}.json"
                with self.subTest(p=name,grants=g,regime=mode):
                    r=json.loads(vm.bp.read_bounded(candidate,32<<10))
                    self.assertEqual(r["root_profile"],has_root)
                    self.assertEqual(r["page_budget"],g)
                    self.assertEqual(r["actual_bootstrap_tables"],mode=="native")
                    self.assertTrue(vm.verify_result(r))
                    f=copy.deepcopy(r);f["first_fault"]["lr"]="0x0"
                    with self.assertRaises(vm.bp.Guard):vm.verify_result(f)
                    f=copy.deepcopy(r);f["at_s1e1r"][0]["par"]="0x80d"
                    with self.assertRaises(vm.bp.Guard):vm.verify_result(f)
                    if g==2:
                        for key in ("no_residual_poison","all_bytes_witnessed"):
                            f=copy.deepcopy(r);f["completed"][0][key]=False
                            with self.assertRaises(vm.bp.Guard):vm.verify_result(f)
                        f=copy.deepcopy(r);f["first_l1_entry"]["descriptor"]="0x3"
                        with self.assertRaises(vm.bp.Guard):vm.verify_result(f)


if __name__=="__main__":
    unittest.main()
