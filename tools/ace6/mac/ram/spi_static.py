"""Verify the linked CPU0 SPI reads, first observed INTID, sticky rejection, and bounded renderer."""
from pathlib import Path
import re
import struct

import bsd_panel_static as panel
import entry_static as asm
import ownership_static as old
import spi_steps as spi
import userspace_evidence as e
from verify import MachO

SOURCE={
    'headers/plq110-bsd-screen.h':'1b78e40619f1226bbf8e6024cc42db248be1d6cee591f676326af6ac147b42e8',
    'headers/plq110-bsd-screen.inc':'71258072ba8c8e47ef0600a5636071952dc1ea20d6a7ada1b00d61b61d8306e5',
    'src/osfmk/arm64/irq-handoff.c':'28716aa5e0d5dea9ce4de27cab1aea6bb40545d23fa2ed3fbddf87bb83cba01a',
}
# Reviewed instructions, internal branch boundaries and named external calls.
LINKED={
    '_plq_ownership':'aacd1185df019a1fb60961ef3783c68c1ba1fb50920a6e60ca801b6ca02f078d',
    '_plq_spi_read':'0e1db11f227c77370c8bf0340579e48b57ac5aa9182346b1fbe8e5695eb96857',
    '_plq110_panel_event':'97aa811cff63068a0f7f0a33d63ed166d6c5689dc4d20484593be6a496af44bf',
    '_plq110_panel_draw':'494f93b72973732ac8ab7ef5010a050d6dc048712c1cbbb4c7906a93172a35c8',
}
EV=old.EVENT
def pair(m,p,b,base,name):
    return old.code(m,p,name),old.code(b,base,name)

def check_init(m,p,b,base):
    """Unchanged real entry except section-relative addresses of equal strings/literal vectors and handler."""
    n='_gic_v3_irq_cpu_init';q,z=pair(m,p,b,base,n); shapes=old.form(m,q),old.form(b,z)
    e.require(len(q)==len(z),'changed original GIC setup length')
    for j,(new,prior) in enumerate(zip(*shapes)):
        if new==prior:continue
        def ref(image,t):
            adr,ins=t[j-1:j+1];v=ins.arg.split(', ')
            e.require(adr.op=='adrp','non-relocation GIC change')
            if ins.op=='ldr' and v[0] in ('q2','q3'):
                mat=re.fullmatch(r'(q[23]), \[(x[0-9]+), #(0x[0-9a-f]+)\]',ins.arg)
                e.require(mat and mat[2]==adr.arg.split(',')[0],'different literal register')
                return (mat[1],e.data_at(image,old.page(adr)+int(mat[3],16),16))
            e.require(ins.op=='add' and len(v)==3 and v[0]==v[1]==adr.arg.split(',')[0],'changed GIC data reference')
            addr=old.page(adr)+asm.imm(v[2])
            if addr==e.sym(image,'_gic_irq_handler'):return ('callback',v[0])
            val=e.data_at(image,addr,32).split(b'\0')[0]
            e.require(val in (b'reg',b'/arm-io/gic',b'redistributor-stride'),'unreviewed GIC string')
            return (v[0],val)
        e.require(ref(m,q)==ref(b,z),'different native GIC input')
    calls=old.edge(m,q,'_plq_ownership');e.require(len(calls)==2,'lost a pre/post-enable scan')
    return [hex(i.va) for i in calls]

def audit(m,previous,binpath):
    """Read only this compiled candidate and the phone-witnessed ownership control."""
    p=Path(binpath);base=spi.CONTROL
    if not hasattr(previous,'body'):previous=MachO(previous)
    e.require(e.sha(previous.data)==spi.CONTROL_SHA,'not the physical SPI BANKS control')
    for f,want in SOURCE.items():
        e.require(e.sha(e.read(p.parent/f,64<<10))==want,'different generated '+f)
    q={n:old.code(m,p,n) for n in LINKED}
    for n,want in LINKED.items():e.require(old.pin(m,q[n])==want,'different linked proof in '+n)
    for n in ('_plq_owner_page','_plq_owner_maps','_plq_owner_read32','_plq_owner_read64','_plq_owner_reject',
              '_plq_stop','_plq110_irq_notice','_gic_irq_handler','_ml_io_map','_plq110_panel_geometry',
              '_plq110_panel_row','_plq110_panel_enter','_plq110_panel_restore','_plq110_panel_revoke'):
        a,b=pair(m,p,previous,base,n);e.require(old.form(m,a)==old.form(previous,b),'changed existing route '+n)
    scans=check_init(m,p,previous,base)
    o=q['_plq_ownership'];r=q['_plq_spi_read'];evt=q[EV];draw=q['_plq110_panel_draw']
    # The complete local owner checks up to the normal bank loop are retained.
    e.require(old.page(o[5])+0xae0==e.sym(m,'_gicd_base') and old.page(o[12])+0x4c8==e.sym(m,'_plq110_irq_receipt')+40,
              'wrong live distributor or receipt')
    e.require(len(old.edge(m,o,'_plq_owner_read32'))==5 and len(old.edge(m,o,'_plq_owner_read64'))==1,
              'changed redistributor reads')
    # clang peels bank 31: 1..30 at offsets 0x104,0x304 + 4*i, then
    # 0x17c/0x37c once with the 28-bit mask; ESPIs 0..31 at 0x1200/0x1a00.
    calls=old.edge(m,o,'_plq_spi_read');e.require(len(calls)==6,'different bank loop calls')
    idx=[o.index(i) for i in calls]
    e.require([o[j-3].arg for j in idx]==['w1, #0x2f','w1, #0x30','w1, #0x2f','w1, #0x30','w1, #0x31','w1, #0x32'] and
              [o[j-1].arg for j in idx]==['w3, #-0x1']*2+['w3, #0xfffffff']*2+['w3, #-0x1']*2 and
              [(o[j].op,o[j].arg) for j in (43,44,47,58,59,60,63,69,77,78,87,92,93,94)]==
              [('mov','w19, #0x1'),('mov','w20, #0x304'),('sub','x0, x8, #0x200'),('add','w19, w19, #0x1'),
               ('add','x20, x20, #0x4'),('cmp','x20, #0x37c'),('add','x0, x8, #0x17c'),
               ('add','x0, x8, #0x37c'),('mov','x19, #0x0'),('mov','w20, #0x1200'),('add','x0, x8, #0x800'),
               ('add','x19, x19, #0x1'),('add','x20, x20, #0x4'),('cmp','x19, #0x20')] and
              asm.target(o[61])==o[45].va and asm.target(o[95])==o[79].va,'different bank geometry/valid mask')
    # The saved address is used exactly once. The success path is the only
    # return and the rejection cannot return to attempt the active register.
    e.require(m.edges('_plq_spi_read')=={EV,'_plq_owner_reject'} and
              [i.arg for i in r if i.op=='ldr']==['w8, [x22]'] and [i for i in r if i.op=='ret']==[r[17]] and
              [(r[j].op,r[j].arg) for j in (7,8,9,12,18,19,20,21,22,23,24,25,26,27,29,30)]==
              [('mov','x22, x0'),('mov','x0, x1'),('mov','x1, x2'),('ands','w8, w8, w21'),('rbit','w8, w8'),
               ('clz','w8, w8'),('cmp','w20, #0x30'),('mov','w9, #0x1000'),('csel','w9, w9, wzr, hi'),
               ('orr','w9, w9, w19, lsl #5'),('mov','w10, #0x7'),('cinc','w21, w10, hi'),('add','w0, w20, #0x4'),
               ('orr','w1, w8, w9'),('mov','w1, w19'),('mov','x0, x21')] and
              asm.target(r[13])==r[18].va and old.edge(m,r,EV)==[r[10],r[28]] and
              old.edge(m,r,'_plq_owner_reject')==[r[31]],'pre-read, real value, INTID or refusal not linked')
    # Fatal latch writes the actual +44 field. Subsequent R07/R08 cannot
    # replace the observed type and ID. This function never writes terminal.
    ps=e.sym(m,'_plq110_panel')
    e.require(old.page(evt[52])+0x258==ps+8 and old.page(evt[69])+0x27c==ps+44 and
              (evt[63].op,evt[63].arg)==('cmp','w19, #0x32') and asm.target(evt[64])==evt[69].va and
              (evt[71].op,evt[71].arg)==('str','w9, [x8, #0x27c]') and asm.target(evt[59])==evt[84].va and
              m.edges(EV)=={'_plq110_panel_draw','_plq110_panel_enter','_plq110_panel_restore'},'sticky rejection or terminal separation changed')
    # Independently reapply the established row endpoint and local IRQ guards.
    row=old.code(m,p,'_plq110_panel_row');page=e.sym(m,'_plq110_entry_page')
    footprint=panel.check_row(row,draw,page)
    irq=panel.check_if(old.code(m,p,'_plq110_panel_enter'),old.code(m,p,'_plq110_panel_restore'),e.sym(m,'_plq110_panel_restore'))
    e.require(old.edge(m,draw,'_plq110_panel_geometry')[1].va<old.edge(m,draw,'_plq110_panel_row')[0].va<
              asm.find(draw,'str','w14, [x15]').va and asm.target(draw[376])==draw[368].va and
              (draw[376].op,draw[375].op)==('tbz','lsr'),'delta could write an unvalidated row/unchanged column')
    attach=old.code(m,p,'_plq110_panel_attach')
    e.require(old.edge(m,attach,'_plq110_panel_pages')[0].va<asm.find(attach,'str','xzr, [x8, #0x48]').va<
              old.edge(m,attach,'_plq110_panel_draw')[0].va,'remap failed to invalidate previous drawn text')
    pub=old.code(m,p,'_plq110_stage0_observe_first_svc')
    panel.check_publisher(pub,e.sym(m,'_plq110_panel_pid1'),e.sym(m,'_plq110_public_id'))
    e.require('_plq110_panel_pid1' not in m.edges('_plq_spi_read')|m.edges('_plq_owner_reject')|m.edges(EV) and
              {'_memcmp','_plq110_panel_enter','_plq110_panel_draw'}<=m.edges('_plq110_panel_pid1'),'IRQ can publish EL0')
    ptr=e.sym(m,'_plq110_event_text')+8*spi.EVENT0
    names=[e.data_at(m,addr,24).split(b'\0')[0].decode() for addr, in struct.iter_unpack('<Q',e.data_at(m,ptr,64))]
    e.require(names==spi.LABELS,'wrong screen labels')
    return dict(kernel_sha256=e.sha(m.data),physical_predecessor_sha256=spi.CONTROL_SHA,labels=names,
                ownership_calls=scans,bank_call_sites=[hex(i.va) for i in calls],pre_read=hex(r[10].va),
                mmio_load=hex(r[11].va),confirmed_nonzero=hex(r[18].va),first_id_report=hex(r[28].va),
                original_rejection=hex(r[31].va),ordinary_banks=[1,31],standard_last_valid_mask='0x0fffffff',
                extended_banks=[0,31],checked_intid_ranges=[[32,1019],[4096,5119]],
                success_reads_per_scan=126,nonzero_enable_skips_active=True,failure_keeps_first_type_and_intid=True,
                no_external_interrupt_writes=True,native_footprint=footprint,irq_restore=irq,
                source_sha256=dict(SOURCE),code_sha256=dict(LINKED),guest_executed=False,device_access=False)
