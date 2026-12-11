"""Host regressions for the actual CPU0 platform expert and its single RAM disk."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent/'mac/ram'))
import board_expert as b
import board_expert_pair_check as pair
import board_expert_replay as replay

READY = (replay.KERNEL.is_file() and (pair.PAIR/'os-stage0.tree').is_file() and
         importlib.util.find_spec('unicorn') is not None)

class BoardSource(unittest.TestCase):
    def test_refuses_another_platform_source(self):
        with self.assertRaisesRegex(ValueError, 'different platform'):
            b.transform(b'not the reviewed GenericARMPE source')

@unittest.skipUnless(READY, 'requires the paired no-device OS artifacts and the private host emulator')
class BoardExpert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = b.MachO(replay.KERNEL)
        cls.raw = b.e.read(pair.PAIR/'os-stage0.tree', 32768)
        cls.record = pair.check()

    def test_actual_pair_and_physical_layout(self):
        self.assertEqual(b.e.sha(self.raw), pair.TREE)
        self.assertTrue(self.record['embedded_kernel_and_disk_equal'])
        self.assertEqual(self.record['carrier_sha256'], pair.CARRIER)
        l = b.layout(self.m)
        self.assertEqual((l['root_pa'],l['dt_pa'],l['slot_file_offset'],l['slot_pa']),
                         ('0x905940000','0x905d40000','0x5417f0','0x9035457f0'))
        self.assertEqual(l['root_size'], 4<<20)
        a=b.e.read(b.PREVIOUS/'os.filelist',240000).decode().splitlines()
        c=b.e.read(replay.KERNEL.parent/'os.filelist',240000).decode().splitlines()
        self.assertEqual(len(a),len(c))
        self.assertEqual([(Path(x).name,Path(y).name) for x,y in zip(a,c) if x!=y],
                         [('GenericARMPE.cpo','GenericARMPE.cpo')])

    def test_real_guest_board_selection_failures(self):
        self.assertEqual(len(replay.CASES),19)
        for case in replay.CASES:
            with self.subTest(case=case):
                r=replay.run(self.m,self.raw,case)
                self.assertIs(r['accepted'],case=='valid')
                if case in ('valid','wrong-dt-translation'):
                    self.assertEqual(r['typed_tree_translation_queries'],1)
                self.assertFalse(r['device_access'])

    def test_platform_registration_and_scheduler_edges(self):
        r=self.record
        self.assertEqual(r['supervisor_registration'],
                         ['__ZN9IOService5probeEPS_Pi','__ZN16IOPlatformExpert5startEP9IOService'])
        self.assertEqual(r['object_imports']['unported_imports'],[])
        self.assertIn('_processor_boot',r['linked_cpu_and_bsd_routes']['_ml_processor_register'])
        self.assertIn('_idle_thread_create',r['linked_cpu_and_bsd_routes']['_processor_boot'])
        self.assertIn('_mdevlookup',r['linked_cpu_and_bsd_routes']['_IOFindBSDRoot'])
        self.assertIn('_plq110_stage0_observe_first_svc',r['linked_cpu_and_bsd_routes']['_unix_syscall'])
        self.assertEqual([x['actual_iocpu_state_store'] for x in r['cpu_callback']], [[3],[3],[]])
        self.assertTrue(r['cpu_callback'][2]['stopped_at_reject'])
        self.assertFalse(r['actual_kernel_scheduler_execution'])

    def test_final_root_integrity_without_promoting_physical_claims(self):
        r=self.record
        self.assertEqual([x['accepted'] for x in r['apfs_nxsb_and_corrupt_copy']],[True,False])
        self.assertEqual(r['stage0_sha256'],b.e.stage0.EXEC_SHA)
        self.assertEqual(r['signature']['signed_pages'],3)
        self.assertTrue(r['strict_codesign'])
        self.assertEqual(r['signature']['signing'],'ad hoc')
        for k in ('actual_apfs_mount','actual_pid1','actual_display','device_access'):
            self.assertFalse(r[k])

if __name__=='__main__':
    unittest.main()
