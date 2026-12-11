"""Regress CP20 return translations, negative controls and evidence boundaries."""
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import unittest

RAM = Path(__file__).resolve().parent / 'mac/ram'
sys.path.insert(0, str(RAM))
try:
    import vm_return as vm
    import efi_vm_fixture as fixture
    import vm_slide
finally:
    sys.path.remove(str(RAM))


class ReturnTables(unittest.TestCase):
    def test_single_identity_block_only(self):
        s = vm.bp.STUBS[1]
        root, child = 0x100000, 0x101000
        pages = {p:bytearray(vm.PAGE) for p in (root,child)}
        i,j=8*(s>>30),8*(s>>21&511)
        attr=(s&-vm.BLOCK)|0x601
        struct.pack_into('<Q',pages[root],i,child|3)
        struct.pack_into('<Q',pages[child],j,attr)
        cfg=(root,0x22a51a251a,0x3454593d,0xff)
        self.assertEqual(vm.lower_walk(s,pages,*cfg),s)
        self.assertEqual(vm.lower_walk(s+44,pages,*cfg),s+44)
        for page,off,value in ((root,i,0),(root,i,root|3),(root,i+8,child|3),
                               (child,j,attr|(1<<53)),(child,j,attr&~(1<<10)),
                               (child,j,(s&-vm.BLOCK)+vm.BLOCK|0x601)):
            variant=copy.deepcopy(pages)
            struct.pack_into('<Q',variant[page],off,value)
            with self.subTest(page=page,off=off,word=value),self.assertRaises(vm.bp.Guard):
                vm.lower_walk(s,variant,*cfg)
        for root_,tcr,sctlr,mair in ((root,cfg[1]|128,cfg[2],255),
                                     (child,cfg[1],cfg[2],255),(root,cfg[1],cfg[2]|1<<19,255),
                                     (root,cfg[1],cfg[2],68)):
            with self.assertRaises(vm.bp.Guard):
                vm.lower_walk(s,pages,root_,tcr,sctlr,mair)

    def test_fixture_keeps_code_read_only_and_context_execute_never(self):
        text,data=0xc4800000,0xc4829000
        t=fixture.descriptors({text:'rx',data:'rw'})
        self.assertEqual(len(t),4)
        self.assertFalse(any(t[fixture.EMPTY]))
        read=lambda p:struct.unpack_from('<Q',t[fixture.L3],8*(p>>12&511))[0]
        self.assertTrue(read(text)&128)
        self.assertEqual(read(text)&(1<<53),0)
        self.assertFalse(read(data)&128)
        self.assertEqual((read(data)>>53)&3,3)
        with self.assertRaises(vm.bp.Guard):fixture.descriptors({text:'rwx'})
        with self.assertRaises(vm.bp.Guard):fixture.descriptors({text:'rx',data+2**21:'rw'})


@unittest.skipUnless(os.getenv('ACE6_CP20_RETURN_EVIDENCE'),'needs the private CP20 receipts')
class VMReturnRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d=Path(os.environ['ACE6_CP20_RETURN_EVIDENCE'])
        cls.raw=vm.bp.read_bounded(cls.d/'verified.json',32768)
        cls.r=json.loads(cls.raw)

    def test_two_complete_runs_agree(self):
        self.assertEqual(self.raw,vm.bp.read_bounded(self.d/'repeat.json',32768))
        self.assertTrue(vm.validate(self.r))
        a=self.r['return_audit']
        self.assertEqual(a['checked_cache_lines'],['0x903f6d000']*4)
        self.assertEqual(self.r['steps'],2570522)
        self.assertEqual(a['firmware_fixture']['valid']['modeled_gic_writes'],3)

    def test_actual_instruction_slice_for_entire_offset_domain(self):
        m=vm.bp.MachO(Path(os.environ['ACE6_CLOCK_KERNEL']))
        self.assertEqual(hashlib.sha256(m.data).hexdigest(),self.r['kernel_sha256'])
        g=self.r['return_audit']['geometry']
        result=vm_slide.evaluate(m,g)
        self.assertEqual(result,self.r['return_audit']['slide_bounds'])
        altered={**g,'pre':g['pre']+16384}
        with self.assertRaises(vm.bp.Guard):vm_slide.evaluate(m,altered)

    def test_scope_and_transition_cannot_be_upgraded(self):
        edits=[
            (['hardware_tested'],True),(['raw_disk_mapped'],True),
            (['cp20_return_entry','ttbr0'],'0x0'),
            (['return_audit','branch_executed'],False),
            (['return_audit','actual_firmware_context_available'],True),
            (['return_audit','handoff','target'],'0xbe3a0020'),
            (['return_audit','checked_cache_lines'],['0x0']),
            (['return_audit','efi_prefix','no_block','instructions'],1),
            (['return_audit','efi_prefix','valid','instructions'],0),
            (['return_audit','firmware_fixture','no_c_return','fetched_c_landing'],True),
            (['return_audit','firmware_fixture','valid','verified_par_readback'],False),
            (['return_audit','firmware_fixture','valid','modeled_gic_writes'],0),
            (['return_audit','firmware_fixture','valid','external_mmio'],True),
            (['return_audit','firmware_fixture','valid','modeled_timer_writes'],0),
            (['return_audit','firmware_fixture','timer_without_device','rejected_by_timer_comparison'],False),
            (['return_audit','firmware_fixture','valid','device_firmware_state'],True),
            (['return_audit','slide_bounds','full_vm_runs_in_this_check'],65536),
            (['return_audit','slide_bounds','physical_allocations_proven_for_all_offsets'],True)]
        for path,value in edits:
            d=copy.deepcopy(self.r);new=d
            for key in path[:-1]:new=new[key]
            new[path[-1]]=value
            with self.subTest(path=path),self.assertRaises(vm.bp.Guard):vm.validate(d)

if __name__=='__main__':
    unittest.main()
