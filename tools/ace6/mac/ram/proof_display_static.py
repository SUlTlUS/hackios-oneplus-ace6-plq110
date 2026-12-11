"""Static proof for the signed terminal colour bands. Never read expected run bytes or execute XNU."""
from pathlib import Path
import struct

import bank_display_static as old
import bsd_panel_static as panel
import entry_static as asm
import ownership_static as a64
import proof_display as layout
import spi_static as banks
import userspace_evidence as e
from verify import MachO

PIN={'_plq110_proof_symbols':'c5dfd72d24df84d34be380395998fb29c000a01d3647dd0a7ff01f1544d70483',
     '_plq110_panel_draw':'b839860a4e3f490f35d4799dcfcc19ade4b706515ca37c1ba661b808506c7090'}
SRC={**old.SRC,**layout.PINS,layout.INC:'05452bde2f4deeb22c9b8858f4b68a201b345afd92fab8c0a910d8cf19226ae1'}
def req(x,msg):e.require(x,'proof display: '+msg)
def same_literal(m,q,b,z,j,n):
    x,y=e.data_at(m,old.adr(q,j),n),e.data_at(b,old.adr(z,j),n)
    req(x==y,'changed bound literal')

def formatter(m,q):
    ps=e.sym(m,'_plq110_panel')
    req(not m.edges('_plq110_proof_symbols') and len(q)==38 and
        e.data_at(m,old.adr(q,3),4)==bytes(range(4)) and old.adr(q,6)==ps,'formatter inputs')
    old.rows(q,{0:('mov','x9, #0x0'),1:('mov','w8, #0x0'),4:('str','s0, [x0]'),
                7:('add','x11, x10, x9'),8:('ldrb','w11, [x11, #0x3c]'),9:('lsr','w12, w11, #6'),
                10:('add','x13, x0, x9, lsl #2'),11:('strb','w12, [x13, #0x4]'),12:('ubfx','w12, w11, #4, #2'),
                13:('strb','w12, [x13, #0x5]'),14:('ubfx','w12, w11, #2, #2'),15:('strb','w12, [x13, #0x6]'),
                16:('and','w12, w11, #0x3'),17:('strb','w12, [x13, #0x7]'),18:('eor','w8, w11, w8'),
                19:('mov','w12, #0x8'),20:('lsl','w11, w8, #1'),21:('sxtb','w8, w8'),22:('ubfx','w8, w8, #7, #3'),
                23:('eor','w8, w8, w11'),24:('subs','w12, w12, #0x1'),26:('add','x9, x9, #0x1'),27:('cmp','x9, #0x8'),
                29:('ubfx','w9, w11, #6, #2'),30:('strb','w9, [x0, #0x24]'),
                31:('ubfx','w9, w11, #4, #2'),32:('strb','w9, [x0, #0x25]'),
                33:('ubfx','w9, w8, #2, #2'),34:('strb','w9, [x0, #0x26]'),
                35:('and','w8, w8, #0x3'),36:('strb','w8, [x0, #0x27]'),37:('ret','')})
    old.to(q,{25:20,28:7})
    # Arithmetic identities, independent of any chosen run bytes. The
    # saved pre-XOR shift has the same high nibble because poly is only 7.
    for i in range(256):
        signed=i if i<128 else i-256;mask=(signed>>7)&7
        req(mask==(7 if i&128 else 0) and (((i<<1)^mask)&0xf0)==((i<<1)&0xf0),'CRC high nibble or polynomial')
    req(layout.crc8_atm(b'123456789')==0xf4,'public CRC convention')

def raster(m,draw,row):
    ps=e.sym(m,'_plq110_panel');font=e.sym(m,'_plq110_letters');palette=e.sym(m,'_plq110_proof_ink')
    req(m.edges('_plq110_panel_draw')=={'_plq110_panel_enter','_plq110_panel_restore','_plq110_panel_geometry',
        '_plq110_panel_row','_plq110_bank_text','_plq110_proof_symbols','___stack_chk_fail'},'unexpected raster call')
    req(a64.edge(m,draw,'_plq110_panel_enter')==[draw[14],draw[531]] and
        a64.edge(m,draw,'_plq110_panel_geometry')==[draw[26],draw[542]] and
        a64.edge(m,draw,'_plq110_proof_symbols')==[draw[36]] and a64.edge(m,draw,'_plq110_panel_row')==[draw[546]],
        'wrong gate/formatter order')
    req(old.adr(draw,17)==old.adr(draw,534)==ps and old.adr(draw,29)==ps+40 and
        old.adr(draw,48)==ps+32 and old.adr(draw,511)==palette and old.adr(draw,572)==font and
        struct.unpack('<4I',e.data_at(m,palette,16))==layout.PALETTE and
        e.data_at(m,old.adr(draw,50),17)==b'0123456789abcdef\0' and
        e.data_at(m,old.adr(draw,122),23)==b'APFS MD0 PID1 EL0 OPEN\0','unbound terminal/colour source')
    old.rows(draw,{33:('str','w8, [sp, #0x30]'),34:('cbz',draw[34].arg),35:('add','x0, sp, #0x80'),
                   115:('ldp','w1, w2, [x9]'),116:('ldr','w9, [sp, #0x30]'),118:('mov','w9, #0xff9e'),
                   119:('movk','w9, #0x68, lsl #16'),293:('ldr','w12, [sp, #0x30]'),294:('cbz',draw[294].arg),
                   295:('str','wzr, [sp, #0x1c]'),296:('str','xzr, [sp, #0x10]'),297:('mov','w28, #0x0'),
                   299:('mov','w8, #0x8890'),300:('str','w8, [sp, #0x28]'),410:('mov','w9, #0xffffff'),
                   501:('add','x8, x20, #0x418, lsl #12'),502:('add','x8, x8, #0x8e0'),505:('mov','w20, #0xcd'),
                   507:('mov','w22, #0xab'),508:('mov','w25, #0x6'),509:('add','x19, sp, #0x80'),
                   527:('add','x21, x21, #0x1'),528:('cmp','x21, #0x40'),535:('ldr','x8, [x9, #0x10]'),
                   536:('ldr','x9, [x9]'),537:('ldp','x24, x10, [sp, #0x38]'),538:('cmp','x8, x10'),
                   539:('ccmp','x9, x24, #0x0, eq'),545:('mov','x1, x21'),548:('ldr','w8, [sp, #0x34]'),
                   550:('mov','x8, #0x0'),551:('and','w9, w21, #0x1f'),552:('sub','w9, w9, #0x3'),
                   553:('ldp','w13, w10, [sp, #0x2c]'),554:('cmp','w10, #0x0'),
                   556:('mov','w11, #0x13e0'),557:('madd','x10, x21, x11, x10'),
                   558:('ccmp','w9, #0x19, #0x0, ne'),559:('cset','w11, lo'),
                   565:('cmp','x21, #0x20'),566:('ldr','w15, [sp, #0x28]'),567:('csel','w13, w15, w13, lo'),
                   575:('ldrb','w15, [x19, w15, uxtw]'),576:('and','x15, x15, #0x3'),
                   577:('add','x15, x27, x15, lsl #2'),578:('ldr','w15, [x15]'),
                   579:('add','x16, x10, x8, lsl #2'),580:('str','w15, [x16]'),
                   581:('add','x8, x8, #0x1'),582:('cmp','x8, #0xf0'),590:('tbz',draw[590].arg),
                   592:('cmp','w9, #0x18'),596:('cmp','w0, #0x8'),600:('cmp','w0, #0x6f'),
                   612:('and','w15, w8, #0xff'),613:('mul','w15, w15, w22'),614:('lsr','w15, w15, #10'),
                   615:('msub','w16, w15, w25, w8'),616:('and','w16, w16, #0xff'),617:('cmp','w16, #0x4'),
                   619:('mov','w15, #0x0'),621:('dsb','sy'),622:('cmp','x21, #0x3f')})
    old.to(draw,{15:159,21:124,27:124,34:37,117:142,294:302,301:492,532:159,540:154,543:154,547:154,549:522,
                 583:621,589:581,590:612,593:579,597:579,601:579,611:579,618:575,620:579,623:522})
    req(draw[590].arg.startswith('w11, #0x0, ') and draw[549].arg.startswith('w8, #0x0, ') and
        [i for i in draw if i.op=='str' and i.arg=='w15, [x16]']==[draw[580]],'unbound stripe or pixel pointer')
    # Arithmetic facts for the two compiled counters. C=0 in the forced NZCV
    # of CCMP when terminal==0 selects the original glyph path at all y.
    req(all((171*x>>10)==x//6 and x-6*(171*x>>10)==x%6 for x in range(240)) and
        [y for y in range(64) if ((y%32-3)&0xffffffff)>=25]==[*range(3),*range(28,35),*range(60,64)],
        'wrong band, cell or black separator')
    for op,arg in [('mov','w8, #0x13e0'),('mov','w9, #0x88e0'),('movk','w9, #0x41, lsl #16'),
                   ('madd','w20, w1, w8, w9'),('add','x0, x19, #0x3bf')]:asm.find(row,op,arg)
    req(a64.edge(m,row,'_plq110_entry_page')==[row[12],row[21]] and
        sum(i.op=='mov' and i.arg=='w2, #0x44' for i in row)==2,'unqualified writable row endpoints')

def audit(m,previous,binpath,*,dual_board=None,apple_blocks=None,ufs_probe=False,ufs_ro=False):
    if apple_blocks is not None or ufs_probe or ufs_ro:
        req(dual_board is not None and (apple_blocks is None or isinstance(apple_blocks,dict)),'missing dual-disk profile')
    p=Path(binpath);bc=layout.CONTROL
    if not hasattr(previous,'body'):previous=MachO(previous)
    req(e.sha(previous.data)==layout.CONTROL_SHA==e.sha(e.read(bc,32<<20)),'incorrect osview predecessor')
    proposal=layout.transform(bc.parent)
    for f,h in SRC.items():
        raw=e.read(p.parent/f,64<<10)
        req(e.sha(raw)==h and (f not in proposal or proposal[f]==raw),'changed generated '+f)
    actual_pin={n:e.sha(m.body(n)[1]) for n in PIN}
    for n,h in PIN.items():
        if dual_board is not None and n=='_plq110_panel_draw':
            import os_aux_package as first
            control=Path(dual_board)
            ref=MachO(control)
            req(e.sha(ref.data)==first.KERNEL and e.sha(ref.body(n)[1])==h,'different first dual disk renderer')
            q,z=old.compare(m,lambda name:a64.code(m,p,name),ref,lambda name:a64.code(ref,control,name),n,(50,122,149))
            for j,reg,txt in ((50,'x8',b'0123456789abcdef'),(122,'x9',b'APFS MD0 PID1 EL0 OPEN'),(149,'x9',b'EXEC ACCEPTED')):
                req(q[j].op==z[j].op=='add' and q[j].arg.split(', #')[0]==z[j].arg.split(', #')[0]==reg+', '+reg and
                    e.data_at(m,old.adr(q,j),len(txt)+1)==e.data_at(ref,old.adr(z,j),len(txt)+1)==txt+b'\0',
                    'new board link changed the actual displayed literal')
            req(a64.edge(m,q,'___stack_chk_fail')==[q[669]] and a64.edge(ref,z,'___stack_chk_fail')==[z[669]],
                'incorrect relocated stack guard')
        else:req(actual_pin[n]==h,'unexpected linked implementation '+n)
    def get(image,path):
        cache={}
        def f(n):
            if n not in cache:cache[n]=a64.code(image,path,n)
            return cache[n]
        return f
    new=get(m,p);base=get(previous,bc)
    if apple_blocks is not None or ufs_probe or ufs_ro:
        import apple_block_kernel as bl
        passed,passed_path=bl.paired();passed_code=get(passed,passed_path)

    for name in ('_plq_ownership','_plq_spi_read','_plq_owner_page','_plq_owner_maps','_plq_owner_read32','_plq_owner_read64',
                 '_plq_owner_reject','_plq_stop','_plq110_irq_notice','_gic_irq_handler','_ml_io_map','_plq110_panel_event',
                 '_plq110_panel_geometry','_plq110_panel_row','_plq110_panel_pages','_plq110_panel_enter','_plq110_panel_restore',
                 '_plq110_panel_revoke','_plq110_panel_repaint','_plq110_entry_page','_halt_all_cpus','_plq110_stage0_keep_screen'):
        if (apple_blocks is not None or ufs_probe or ufs_ro) and name=='_plq110_stage0_keep_screen':
            old.compare(passed,passed_code,previous,base,name)
            bl.relocated(m,new,passed,passed_code,name)
        else:old.compare(m,new,previous,base,name)
    banks.check_init(m,p,previous,bc)
    scalar=new('_plq110_proof_symbols');draw=new('_plq110_panel_draw')
    formatter(m,scalar);raster(m,draw,new('_plq110_panel_row'))
    n='_plq110_bank_text';q,z=old.compare(m,new,previous,base,n,(90,))
    req(old.adr(q,90)==e.sym(m,'_plq110_letters') and old.adr(z,90)==e.sym(previous,'_plq110_letters'),
        'changed nonterminal formatter')
    same_literal(m,q,previous,z,90,224)
    # Compare the signed first-SVC path and its exact original account,
    # image, vnode and APFS inputs. No reference token/expected run is read
    # or reconstructed here. Two already-existing grant tests compare the
    # same candidate-local opaque instruction encodings in their two owners.
    for fn,first in (('_plq110_panel_attach',17),('_plq110_panel_pid1',7)):
        q,z=old.compare(m,new,previous,base,fn,range(first,first+4))
        req([i.op for i in q[first:first+4]]==['mov','movk','movk','movk'] and
            all(i.arg.startswith('x9, ') for i in q[first:first+4]) and
            (q[first+4].op,q[first+4].arg,q[first+5].op)==('cmp','x8, x9','b.ne'),'changed identity binding')
    attach=new('_plq110_panel_attach');publish=new('_plq110_panel_pid1');ps=e.sym(m,'_plq110_panel')
    req([i.word for i in attach[17:21]]==[i.word for i in publish[7:11]] and
        old.adr(attach,39)==ps and (attach[42].op,attach[42].arg)==('stur','x9, [x8, #0x3c]') and
        a64.edge(m,attach,'_plq110_panel_pages')==[attach[36]] and
        old.adr(publish,25)==ps+60 and a64.edge(m,publish,'_memcmp')==[publish[28]] and
        old.adr(publish,43)+24==ps+40 and (publish[45].op,publish[45].arg)==('str','w9, [x8, #0x18]'),
        'terminal band bypasses independent chosen bytes or PID1 publication')
    old.to(publish,{12:38,16:38,23:30,29:42});evt=new('_plq110_panel_event')
    req(old.adr(evt,53)==ps+8 and old.adr(evt,61)==ps+32 and
        a64.page(evt[69])+0x27c==ps+44 and (evt[71].op,evt[71].arg)==('str','w9, [x8, #0x27c]'),
        'IRQ event may publish terminal')
    old.to(evt,{59:84})
    svc='_plq110_stage0_observe_first_svc'
    for n,fields in ((svc,{108:20,133:b'/dev/console',176:b'apfs',186:b'/sbin/launchd',199:16}),
                     ('_initialize_screen',{66:None,90:None})):
        if apple_blocks is not None or ufs_probe or ufs_ro:
            old.compare(passed,passed_code,previous,base,n,fields)
            bl.relocated(m,new,passed,passed_code,n)
            q,z=new(n),base(n)
        else:q,z=old.compare(m,new,previous,base,n,fields)
        for j,t in fields.items():
            req(q[j].op==z[j].op and q[j].arg.split(', #')[0]==z[j].arg.split(', #')[0],'unexpected relocation')
            if isinstance(t,int):same_literal(m,q,previous,z,j,t);continue
            x=e.data_at(m,old.adr(q,j),96).split(b'\0')[0];y=e.data_at(previous,old.adr(z,j),96).split(b'\0')[0]
            req(x==y and (t is None or x==t),'signed or screen input changed')
    pub=panel.check_publisher(new(svc),e.sym(m,'_plq110_panel_pid1'),e.sym(m,'_plq110_public_id'))
    req({'_copyin','_csblob_get_cdhash','_csproc_get_blob','_vn_getpath','_vnode_getattr','_proc_pid','_mdevlookup','_vfs_flags'}
        <=m.edges(svc),'signed PID1 restraints changed')
    # Actual reset contains only the three already approved PSCI SMCs.
    # Its two literal references relocate in this new otherwise-identical code.
    name='_plq110_os_reset_after_display';q,z=new(name),base(name)
    x,y=a64.form(m,q),a64.form(previous,z)
    req(len(x)==len(y) and all(i==j for k,(i,j) in enumerate(zip(x,y)) if k not in (11,13)) and
        [a64.page(i) for i in q if i.op=='adrp']==[a64.page(i) for i in z if i.op=='adrp'],'different reset')
    for j in (11,13):same_literal(m,q,previous,z,j,16)
    timer=old.check_reset(m,q,new('_plq_stop'),new('_plq110_panel_repaint'))
    irq=panel.check_if(new('_plq110_panel_enter'),new('_plq110_panel_restore'),e.sym(m,'_plq110_panel_restore'))
    return dict(kernel_sha256=e.sha(m.data),previous_kernel_sha256=layout.CONTROL_SHA,source_sha256=dict(SRC),code_sha256=actual_pin,
         palette=[f'{n:06x}' for n in layout.PALETTE],terminal_title_rgb='008890',band_rows=[[0,2],[28,34],[60,63]],
         cells=40,pitch_px=6,coloured_px=5,calibration=[0,1,2,3],data_cell_indices=[4,35],crc_cell_indices=[36,39],
         order='run[0]..run[7], bits 7:6,5:4,3:2,1:0',crc8=dict(poly=7,init=0,refin=False,refout=False,xorout=0,standard_check=244),
         native_footprint=dict(x=152,y=844,width=240,height=64,first_pa=hex(0xfc800000+0x4188e0),stride_bytes=5088),
         local_if_restore=irq,colour_formatter=hex(scalar[0].va),only_armed_colour_call=hex(draw[36].va),
         pixel_store=hex(draw[580].va),published_el0=hex(pub.va),terminal_only=True,all_original_gic_reads=True,
         success_reads_per_scan=126,**timer,physical_claims=[],device_access=False,guest_execution=False)
