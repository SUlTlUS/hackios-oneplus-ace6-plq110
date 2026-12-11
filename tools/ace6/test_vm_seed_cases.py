"""Full CP20 runs with distinct offline entropy fixtures and unchanged disk layout."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

RAM=Path(__file__).resolve().parent/'mac/ram'
sys.path.insert(0,str(RAM))
try:
    import vm_return
    import clock_vm_replay as vm
finally:
    sys.path.remove(str(RAM))


@unittest.skipUnless(os.environ.get('ACE6_CP20_SEED_EVIDENCE'),'offline seed runs are private')
class SeededReturns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder=Path(os.environ['ACE6_CP20_SEED_EVIDENCE'])
        cls.r={c:json.loads(vm.bp.read_bounded(cls.folder/(c+'.json'),64<<10)) for c in vm_return.SEED_FIXTURES}
        cls.tree=vm.bp.read_bounded(Path(__file__).resolve().parents[2]/'out/ace6/mac-build/host-adt-ok-qqwm63bx/dt-root-0.bin',65536)

    def test_only_seed_changes_in_reviewed_tree(self):
        for c,r in self.r.items():
            buf=vm.synthetic_seed_tree(self.tree,c)
            self.assertEqual(buf[:968],self.tree[:968]);self.assertEqual(buf[1032:],self.tree[1032:])
            self.assertNotEqual(buf[968:1032],self.tree[968:1032])
            self.assertEqual(hashlib.sha256(buf).hexdigest(),r['boot_tree_sha256'])
        with self.assertRaises(vm.bp.Guard):vm.synthetic_seed_tree(self.tree,'unrecognized')
        with self.assertRaises(vm.bp.Guard):vm.synthetic_seed_tree(self.tree[:-1]+bytes([self.tree[-1]^1]),'seed-a')

    def test_full_returns_repeat_and_differ_from_each_other(self):
        for c,r in self.r.items():
            self.assertTrue(vm_return.validate_seeded(r))
            self.assertEqual(vm.bp.read_bounded(self.folder/(c+'.json'),64<<10),
                             vm.bp.read_bounded(self.folder/('repeat-'+c+'.json'),64<<10))
        runs=list(self.r.values())
        for fields in (('boot_tree_sha256',),('display','va'),('return_audit','geometry','slide'),('pages_allocated',)):
            a,b=runs
            for f in fields:a,b=a[f],b[f]
            self.assertNotEqual(a,b)

    def test_allocation_or_firmware_evidence_cannot_be_relabelled(self):
        edits=((('synthetic_seed_case',),'seed-b'),(('hardware_tested',),True),
               (('seeded_table_pages_sha256',),'0'*64),(('pages_zeroed',),192),
               (('return_audit','geometry','slide'),0),(('display','va'),0),(('pram','bound'),False),
               (('active_tables',0,'observed_after_isb'),False),(('display','pixels_provided'),True),
               (('return_audit','actual_firmware_context_available'),True))
        for path,value in edits:
            r=copy.deepcopy(self.r['seed-a']);at=r
            for f in path[:-1]:at=at[f]
            at[path[-1]]=value
            with self.subTest(path=path),self.assertRaises(vm.bp.Guard):vm_return.validate_seeded(r)
        with self.assertRaises(vm.bp.Guard):vm_return.validate(self.r['seed-b'])
