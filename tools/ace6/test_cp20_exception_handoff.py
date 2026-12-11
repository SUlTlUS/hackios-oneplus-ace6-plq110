"""The PLQ110 post-EBS GIC profile never exercises real hardware here."""
import os
from pathlib import Path
import sys
import unittest
RAM=Path(__file__).resolve().parent/'mac/ram'
sys.path.insert(0,str(RAM))
from cp20_exception_state import limited,sha
from cp21_handoff_replay import review,scenarios
from verify import MachO

class HandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=os.getenv('ACE6_OS_IRQ_KERNEL')
        if not path:raise unittest.SkipTest('set ACE6_OS_IRQ_KERNEL to the detached post-EBS Mach-O')
        f=Path(path); cls.asserted=sha(limited(f,48<<20))
        assert cls.asserted=='e79bee2df9e09bc5a41954a3cdfb774cc72e7a8562d05b30e4a488c60f4ae357'
        m=MachO(f);cls.static=review(m);cls.cases=scenarios(m)

    def test_distinct_efi_contract(self):
        self.assertEqual(self.static['token'],hex(int.from_bytes(b'PLQ6EBS1','little')))
        for case in ('live-efi','no-token'):
            self.assertEqual(self.cases[case]['final_reason'],1)
            self.assertEqual(self.cases[case]['all_writes'],[])

    def test_ownership_first(self):
        for case,code in (('foreign-spi',7),('foreign-espi',8),('foreign-local',6),('lpis',5),('wrong-group',6)):
            self.assertEqual(self.cases[case]['final_reason'],code)
            self.assertEqual(self.cases[case]['all_writes'],[])

    def test_normal_installer_and_timer_callback(self):
        c=self.cases['normal']
        self.assertEqual(c['init']['phase'],3)
        self.assertEqual(c['final_phase'],5)
        self.assertEqual(c['actions'],['MRS HP','MRS IAR','entered real rtclock_intr','EOI 27'])
        self.assertTrue(c['conditional_callback_return'])
        self.assertFalse(c['complete_scheduler_executed'])
        self.assertEqual(c['timer_count'],1)
        self.assertEqual([w for w in c['all_writes'] if w[0]=='D'],[('D','0x0','0xd2')])
        self.assertFalse(any(w[:2]==('SYS','TV') for w in self.cases['future-cval']['all_writes']))

    def test_finite_wake_and_foreign_delivery(self):
        self.assertEqual(self.cases['stuck-waker']['init']['waker_reads'],65538)
        self.assertEqual(self.cases['stuck-waker']['final_reason'],11)
        self.assertEqual(self.cases['hppir-foreign']['actions'],['MRS HP'])
        self.assertEqual(self.cases['unexpected-iar']['actions'],['MRS HP','MRS IAR'])
        self.assertEqual(self.cases['unexpected-iar']['timer_count'],0)

class OsPairTests(unittest.TestCase):
    def test_exact_combined_kernel(self):
        pair=os.getenv('ACE6_FINAL_COMBINED_OS');tree=os.getenv('ACE6_FINAL_OS_TREE')
        if not pair or not tree:self.skipTest('set the final combined OS and its private ADT')
        from cp21_os_pair import run
        r=run(Path(pair),Path(tree),'0386362aa542604451416cc354d35d27a0c22febda524156757edd1f6aa0ee2a')
        self.assertEqual(r['native_cpu_and_tree']['cpu_count'],1)
        self.assertTrue(r['native_cpu_and_tree']['topology_from_native_xnu'])
        self.assertEqual((len(r['cases']),len(r['timed_psci_reset']['cases'])),(12,14))
        self.assertFalse(r['pid1_observed'] or r['actual_phone_kernel_boot'])

    def test_full_native_topology_and_single_reset(self):
        before=os.getenv('ACE6_OS_RESET_KERNEL');tree=os.getenv('ACE6_FINAL_OS_TREE')
        if not before or not tree:self.skipTest('set the timed-reset kernel and fixed OS tree')
        from cp21_os_pair import run
        r=run(Path(before),Path(tree),'4f80c598fd15452c1d857163bf76ee2227d2605d922ae3638f2de8a9510b5ec2')
        native=r['native_cpu_and_tree']
        self.assertTrue(native['topology_from_native_xnu'])
        self.assertEqual((native['cpu_count'],r['dt_physical']),(1,'0x905d40000'))
        self.assertEqual(native['modeled_map_arguments'],[('0x16000000','0x10000'),('0x16080000','0x200000')])
        self.assertFalse(r['usb']['usable_by_read_only_os'])
        cases=r['timed_psci_reset']['cases']
        self.assertEqual(cases['accepted']['elapsed_ticks'],75*19200000)
        self.assertEqual(cases['reset-returned']['reset_attempts'],1)
        self.assertLess(cases['unaligned-count']['elapsed_ticks'],76*19200000)
        self.assertEqual(cases['unsupported']['reset_attempts'],0)

if __name__=='__main__':unittest.main()
