"""Offline regression for the fixed CP20 exception and CP21 normal flow."""
import os
from pathlib import Path
import sys
import unittest

RAM=Path(__file__).resolve().parent/'mac/ram'
sys.path.insert(0,str(RAM))
import cp20_exception_state as state
import cp20_exception_replay as ex
import cp20_exception_board as board

class ExceptionTests(unittest.TestCase):
    def test_vector_install_uses_real_physical_pc(self):
        pair=state.installed(state.actual_kernel())
        self.assertEqual([(p['msr_execution_pa'],p['value']) for p in pair],
            [('0x9035450ac','0x903543000'),('0x9035453dc','0xfffffff00753e000')])

    def test_frozen_normal_and_failure(self):
        path=os.getenv('ACE6_CP20_EXCEPTION_CAPTURE')
        if not path:self.skipTest('set ACE6_CP20_EXCEPTION_CAPTURE to the private capture directory')
        r=ex.evaluate(Path(path));s=r['synchronous'];n=r['missing_stack']
        self.assertEqual(r['normal']['slot'],'0xc4800100')
        self.assertEqual(s['saved_values']['elr'],r['normal']['pc'])
        self.assertEqual(s['saved_values']['far'],r['normal']['kva'])
        self.assertEqual(s['trace'][-4:],['_panic_with_thread_kernel_state','_loader_fault_log',
                                        '_panic','_panic_trap_to_debugger'])
        self.assertEqual(n['blocker']['va'],'0xfffffff0093c7ff0')
        self.assertEqual(n['blocker']['pc'],'0xfffffff00753f000')
        self.assertFalse(r['device_boot_authorized'] or s['efi_return_executed'] or s['external_io'])

    def test_board_projection_and_cleanup(self):
        r=board.run(False);g=r['isolated_gic_routines']
        self.assertFalse(r['prior']['other_spi_ownership_observed'])
        self.assertEqual(r['prior']['fdt']['timer_ppi'],27)
        self.assertEqual(g['before']['redistributor']['TYPER'],1)
        self.assertEqual(g['first_changed_mmio']['pc'],'0xfffffff00755b228')
        self.assertEqual(g['quiesce_accesses'],[])
        self.assertEqual(g['after']['distributor_ctlr'],0xd2)
        self.assertIn(['0xfffffff007538aec','CP21'],r['normal_linked_sites']['_arm_init'])
        self.assertFalse(r['device_boot_authorized'] or r['prior']['survey_contains_pid1'])

    def test_selected_21_falls_through_20(self):
        if not os.getenv('ACE6_CP21_BOOT'):self.skipTest('set ACE6_CP21_BOOT to run the full VM sequence')
        h=board.normal_until_boundary(state.actual_kernel())
        self.assertEqual(h['seen'],['CP20','_PE_init_printf','_cpu_machine_idle_init'])
        self.assertEqual(h['pc'],'0xfffffff007533948')
        self.assertTrue(h['after_cp20_irq_masked'])
        self.assertFalse(h['gic_hardware_backing_supplied'] or h['cp21_reached'])

if __name__=='__main__':unittest.main()
