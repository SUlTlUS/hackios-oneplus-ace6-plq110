"""Static bounded inspection only. Do not boot the candidate, invoke a guest or change an image."""
from dataclasses import replace
import os
from pathlib import Path
import re
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent/'mac/ram'))
import bsd_panel as builder
import bsd_panel_static as checks
import entry_kernel as k
import entry_static as asm


class PublishedFootprint(unittest.TestCase):
    def test_large_text_fits_inside_the_fresh_gop_area(self):
        full=k.e.read(k.BOARD.parent/'os-live-probe.h',16384).decode();late=k.e.read(k.BOARD/builder.INC,20000).decode()
        pos=re.search(r'PANEL_X=(\d+), PANEL_Y=(\d+), PANEL_W=(\d+), PANEL_H=(\d+)',late);self.assertIsNotNone(pos)
        x,y,w,h=map(int,pos.groups());g=lambda tag:int(re.search(r'#define PLXL_'+tag+r' (\d+)U',full)[1]);self.assertEqual((x,y,w,h),(152,844,240,64))
        self.assertTrue(g('X')<=x and x+w<=g('X')+g('W') and g('Y')<=y and y+h<=g('Y')+g('H'))
        self.assertLessEqual(7+16,w//10);self.assertLessEqual(len(builder.TERMINAL),w//10);self.assertEqual(h//32,2)
        seq=set('0123456789abcdef');glyphs={m[1]:m[2] for m in re.finditer(r"\['(.)'-32\]=PG\(([0-7],[0-7],[0-7],[0-7],[0-7])\)",late)}
        self.assertEqual(len({glyphs[c] for c in seq}),len(seq));self.assertTrue(set(builder.TERMINAL.replace(' ',''))<=set(glyphs))

    def test_status_labels_do_not_publish_el0(self):
        self.assertNotIn(builder.TERMINAL,checks.MESSAGES)
        self.assertNotEqual(checks.MESSAGES[2],checks.MESSAGES[3]);self.assertEqual(checks.MESSAGES[7],'FIND KR ')
        self.assertNotEqual(checks.MESSAGES[11],checks.MESSAGES[13]);self.assertNotIn('EXEC ACCEPTED',builder.TERMINAL)


private_names=('ACE6_PANEL_IMAGE_DIR','ACE6_PANEL_EARLY_DIR','ACE6_PANEL_RUN_FILE')
@unittest.skipUnless(all(os.environ.get(k) for k in private_names),'requires the specified new private pair and grant for linked-image inspection')
class LinkedNormalOS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private,base,token=(Path(os.environ[n]).resolve(strict=True) for n in private_names)
        k.e.require(all(p.is_relative_to(k.e.BUILD) for p in (private,base,token)),'outside private inputs')
        cls.path=private/(builder.NAME+'.bin');cls.m=k.MachO(cls.path);cls.old=k.MachO(base/(k.NAME+'.bin'));cls.grant=int.from_bytes(k.e.read(token,8),'little')
        cls.d={}
        for n in ('_plq110_panel_enter','_plq110_panel_restore','_plq110_panel_draw','_plq110_panel_row','_plq110_stage0_observe_first_svc'):
            va,b=cls.m.body(n);cls.d[n]=asm.block(cls.m,cls.path,va,va+len(b))
    def test_final_board_image(self):
        r=checks.audit(self.m,self.old,k.geometry(self.m),self.path,self.grant)
        self.assertFalse(r['first_open_return_verified']);self.assertFalse(r['late_draw_needs_empty_ttbr0']);self.assertFalse(r['pe_irq_return_is_gic_ready'])
        self.assertEqual(r['rectangle']['pixels_per_uninterrupted_row'],240);self.assertTrue(r['retained_code_signing_and_mount_checks'])
    def test_mixed_I_F_restore_rejects_other_clear_bits(self):
        n='_plq110_panel_restore';enter=self.d['_plq110_panel_enter'];restore=self.d[n]
        for arg in ('DAIFClr, #0x1','DAIFClr, #0x2','DAIFClr, #0x3'):
            q=list(restore);i=q.index(asm.find(q,'msr',arg));q[i]=replace(q[i],arg='DAIFClr, #0xf')
            with self.assertRaises(ValueError):checks.check_if(enter,q,k.e.sym(self.m,n))
    def test_one_mask_fallthrough_or_refusal_to_restore_is_rejected(self):
        name='_plq110_panel_restore';enter=self.d['_plq110_panel_enter'];r=self.d[name];wrong=list(r)
        wrong[4]=replace(r[4],arg='x0, '+hex(r[5].va))
        with self.assertRaises(ValueError):checks.check_if(enter,wrong,k.e.sym(self.m,name))
        with self.assertRaises(ValueError):checks.check_if(enter,r,k.e.sym(self.m,'_plq110_entry_page'))
    def test_missing_terminal_release_before_display_rejected(self):
        wt=self.d['_plq110_stage0_observe_first_svc'];positive=k.e.sym(self.m,'_plq110_panel_pid1');sid=k.e.sym(self.m,'_plq110_public_id')
        j=wt.index(checks.unique(wt,positive));q=list(wt);q[j-6]=replace(q[j-6],op='str')
        with self.assertRaises(ValueError):checks.check_publisher(q,positive,sid)
        q=list(wt);q[j-2]=replace(q[j-2],arg='w0, '+hex(wt[j-1].va))
        with self.assertRaises(ValueError):checks.check_publisher(q,positive,sid)
    def test_missing_write_or_wrong_row_end_rejected(self):
        row=self.d['_plq110_panel_row'];draw=self.d['_plq110_panel_draw'];at=k.e.sym(self.m,'_plq110_entry_page')
        q=list(row);j=q.index(asm.find(q,'add','x0, x19, #0x3bf'));q[j]=replace(q[j],arg='x0, x19, #0x3c0')
        with self.assertRaises(ValueError):checks.check_row(q,draw,at)
        q=list(draw);j=q.index(asm.find(q,'str','w14, [x15]'));q[j]=replace(q[j],op='strb')
        with self.assertRaises(ValueError):checks.check_row(row,q,at)
    def test_wrong_challenge_rejected_before_late_claim(self):
        with self.assertRaises(ValueError):checks.audit(self.m,self.old,k.geometry(self.m),self.path,self.grant^0x100)

if __name__=='__main__':unittest.main()
