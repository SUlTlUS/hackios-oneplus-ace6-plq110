"""Static inspection of the supplied native ARM64 Mach-O. No emulator, device, or guest execution."""
from dataclasses import replace
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent/'mac/ram'))
import entry_kernel as k
import entry_static as s


class StripBounds(unittest.TestCase):
    def test_firmware_and_xnu_boundaries_agree(self):
        # No pixel reads/writes: compare actual source constant declarations.
        source=k.e.read(k.BOARD/'plq110-entry-native.inc',18000).decode()
        live=k.e.read(k.BOARD.parent/'os-live-probe.h',10000).decode()
        def val(src,n):
            import re
            m=re.search(r'(?m)^#define '+n+r' (0x[0-9a-f]+|\d+)U(?:LL)?$',src)
            self.assertIsNotNone(m);return int(m[1],0)
        x,y,w,h=[val(source,'PLX_'+n) for n in ('X','Y','W','H')]
        x0,y0,w0,h0=[val(live,'PLXL_'+n) for n in ('X','Y','W','H')]
        self.assertTrue(x0<=x<x+w<=x0+w0 and y0<=y<y+h<=y0+h0)
        self.assertGreaterEqual(y,3*16)
        self.assertEqual((val(source,'PLX_FB'),val(source,'PLX_STRIDE')),(val(live,'PLXL_BASE'),val(live,'PLXL_STRIDE')))
        self.assertLessEqual(w*4,4096)    # Two endpoints prove the whole row.


@unittest.skipUnless(os.environ.get('ACE6_ENTRY_KERNEL_DIR') and os.environ.get('ACE6_ENTRY_RUN_FILE'),
                     'set the exact private linked-image directory and private challenge file for Mach-O review')
class LinkedChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private=Path(os.environ['ACE6_ENTRY_KERNEL_DIR']).resolve(strict=True)
        token=Path(os.environ['ACE6_ENTRY_RUN_FILE']).resolve(strict=True)
        k.e.require(private.is_relative_to(k.e.BUILD) and token.is_relative_to(k.e.BUILD),'bad private input location')
        cls.p=private/(k.NAME+'.bin');cls.m=k.MachO(cls.p);cls.g=k.geometry(cls.m);cls.prior=k.MachO(k.BASE/'mach.plq110.board-progress.bin')
        cls.cookie=int.from_bytes(k.e.read(token,8),'little');m=cls.m;p=cls.p
        n=lambda x:k.e.sym(m,x)
        cls.q=s.block(m,p,n('_plq110_entry_phys'),n('_plq110_entry_tables'))
        cls.t=s.block(m,p,n('_plq110_entry_tables'),n('_plq110_entry_phys_end'))
        start=s.block(m,p,n('_start_first_cpu'),n('_plq110_entry_phys'))
        cls.default=next(v.va for v in start if v.op=='b' and s.target(v)==n('_plq110_entry_phys'))+4
        cls.resume=next(v.va for v in start if v.op=='b' and s.target(v)==n('_plq110_entry_tables'))+4
        cls.nat=s.block(m,p,n('_plq110_entry_native'),n('_plq110_entry_native')+len(m.body('_plq110_entry_native')[1]))

    def phys(self,q=None,t=None,grant=None):
        return s.first_phys(q or self.q,t or self.t,self.cookie if grant is None else grant,k.e.sym(self.m,'_loader_stub_slot'),
                            k.e.sym(self.m,'_plq110_entry_record'),int(self.g['args'],16),self.default,self.resume)

    def test_linked_contract(self):
        data=s.audit(self.m,self.prior,self.g,self.p,self.cookie)
        self.assertEqual(data['physical_footprint']['last_row_end_exclusive'],'0xfcc620a0')
        self.assertEqual(data['pre_native_visible'],[1,2]);self.assertFalse(data['creates_translation'])
        self.assertEqual(data['bootstrap']['attr_index'],0);self.assertTrue(data['root_and_pid1_path_retained'])

    def test_other_or_unused_grant_is_rejected_by_static_audit(self):
        for incorrect in (0,0xffffffffffffffff,self.cookie^0x400):
            with self.assertRaises(ValueError):self.phys(grant=incorrect)
            with self.assertRaises(ValueError):s.native_grant(self.nat,incorrect)

    def test_missing_complement_and_conditional_rejection(self):
        for k in ('mvn','b.ne'):
            q=list(self.q);j=next(j for j,i in enumerate(q) if i.op==k);q[j]=replace(q[j],op='mov',arg='x9, x9')
            with self.assertRaises(ValueError):self.phys(q=q)

    def test_wrong_slot_cookie_or_branch_target(self):
        q=list(self.q);j=next(j for j,i in enumerate(q) if i.op=='ldr' and '#0x10]' in i.arg)
        q[j]=replace(q[j],arg='x10, [x9, #0x18]')
        with self.assertRaises(ValueError):self.phys(q=q)
        q=list(self.q);j=next(j for j,i in enumerate(q) if i.op=='b.ne');q[j]=replace(q[j],arg=hex(self.resume))
        with self.assertRaises(ValueError):self.phys(q=q)

    def test_extra_store_or_other_system_register_rejected(self):
        t=list(self.t);j=next(j for j,i in enumerate(t) if i.op=='str' and i.arg.startswith('w11,'))
        for ins,operand in (('str','w11, [sp]'),('msr','TTBR1_EL1, x0'),('stlr','w11, [x12]'),('blr','x16')):
            t[j]=replace(t[j],op=ins,arg=operand)
            with self.assertRaises(ValueError):self.phys(t=t)

    def test_wider_or_longer_draw_rejected(self):
        for op,arg in (('cmp','w5, #0xc0'),('mov','w3, #0x14'),('mov','w10, #0x13e0')):
            t=list(self.t);j=t.index(s.find(t,op,arg));t[j]=replace(t[j],arg=arg.split(',')[0]+', #0xffff')
            with self.assertRaises(ValueError):self.phys(t=t)

if __name__=='__main__':unittest.main()
