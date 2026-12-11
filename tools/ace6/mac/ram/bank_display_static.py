"""Read the two linked XNU images. No device, emulation, or guest execution."""
from pathlib import Path
import re
import struct

import bank_display as layout
import bsd_panel_static as panel
import entry_static as asm
import ownership_static as a64
import spi_static as banks
import spi_steps as spi
import userspace_evidence as e
from verify import MachO

# Reviewed linked bytes, including ADRP pages, low offsets and branch targets.
# Refuse any other emitted implementation until it has a separate static review.
PIN={
    '_plq110_bank_text':'0d7dd311254723ae58abf8d575c6f95b72582ce0b30630777eddf45aba40ddc4',
    '_plq110_panel_draw':'c56008e5e3c038e4e8309398db3f12d4309943dc93c7904ced7c5060a7422eec',
    '_plq110_os_reset_after_display':'909dc662b415217acf7eaabd75c5d781e0790231706c3f3cad9d0683e0cf7f94',
}
SRC={**layout.PREVIOUS,layout.INC:'48d6c6bb8d69410c4ba49b57ed320cfcb898bd5c9b7c356edfcad2c2291e2619',
     layout.RESET:'7a932ac15c8a6a813e9da7bd5d18bc1b060c428996c9e17329f110f4cc2ed4f0'}

def req(test,idea):
    e.require(test,'bank display: '+idea)

def rows(q,d):
    for j,(op,arg) in d.items():
        req((q[j].op,q[j].arg)==(op,arg),'unexpected instruction '+str(j))

def to(q,way):
    for i,j in way.items():req(asm.target(q[i])==q[j].va,'different branch '+str(i))

def adr(q,j):
    a,b=q[j-1:j+1]
    req(a.op=='adrp' and b.op in ('add','ldr','str'),'missing bounded reference')
    v=re.search(r'#(0x[0-9a-f]+)',b.arg)
    req(v and a.arg.split(',')[0] in b.arg.split(', ',1)[1],'changed reference register')
    return a64.page(a)+int(v[1],16)

def const64(q,j):
    v=None
    for i in q[j:j+4]:
        op=i.word&0xff800000
        req(i.word&31==9,'fresh identity register')
        n=(i.word>>5)&0xffff;shift=((i.word>>21)&3)*16
        if v is None:
            req(op in (0xd2800000,0x92800000),'fresh identity instruction')
            v=n<<shift if op==0xd2800000 else (~(n<<shift)&((1<<64)-1))
        else:
            req(op==0xf2800000,'fresh identity continuation')
            v=(v&~(0xffff<<shift))|(n<<shift)
    return v

def compare(m,new,past,old,name,skip=()):
    q,z=new(name),old(name)
    req(len(q)==len(z) and m.edges(name)==past.edges(name),'changed existing calls in '+name)
    # The prior image has the captured hash. Also compare every ADRP page,
    # which normalized branch signatures omit.
    req([a64.page(t) for t in q if t.op=='adrp']==[a64.page(t) for t in z if t.op=='adrp'],'changed pages in '+name)
    left,right=a64.form(m,q),a64.form(past,z)
    req(all(x==y for i,(x,y) in enumerate(zip(left,right)) if i not in skip),'changed instruction in '+name)
    return q,z

def check_large(m,past,q,draw):
    req(not m.edges('_plq110_bank_text') and all(i.op not in ('mrs','msr','smc','wfi','wfe','bl','blr','br') for i in q),
        'formatter can leave local text memory')
    rows(q,{3:('cmp','w1, #0x10'),5:('sub','w8, w2, #0x1'),6:('cmp','w8, #0x13'),8:('mov','w8, #0x52'),
            19:('mov','w8, #0x3'),21:('sub','w11, w1, #0x2f'),22:('cmp','w11, #0x7'),
            24:('and','w8, w11, #0x6'),25:('cmp','w8, #0x2'),27:('mov','w8, #0x58'),
            32:('tst','w11, #0x1'),33:('mov','w8, #0x41'),34:('mov','w10, #0x45'),35:('csel','w10, w10, w8, eq'),
            41:('mov','w14, #0x20'),43:('cmp','w11, #0x4'),84:('add','w8, w10, #0x2'),
            86:('stp','xzr, xzr, [x0]'),87:('add','x9, x0, #0x2'),91:('str','xzr, [x0, #0x10]'),
            93:('add','x9, x9, #0x4'),94:('subs','x8, x8, #0x1'),96:('ldrb','w12, [x10], #0x1'),
            97:('cmp','x12, #0x20'),101:('ldrh','w12, [x11, x12]'),115:('add','w13, w13, #0x70'),
            116:('sturb','w13, [x9, #-0x2]'),129:('add','w13, w13, #0x70'),130:('sturb','w13, [x9, #-0x1]'),
            139:('add','w12, w12, #0x70'),140:('strb','w12, [x9]')})
    to(q,{4:21,7:21,20:86,23:142,26:31,30:32,44:69,92:96,95:142,98:93,141:93})
    # For each reciprocal used by the linked decimal formatter,
    # n*(d*m-2**s)<2**s implies floor(n*m/2**s)==floor(n/d).
    for d,k,s,maximum in ((10,205,11,20),(1000,0x10624dd3,38,5119),
                            (100,0x51eb851f,37,5119),(10,0xcccccccd,35,5119),(10,0x1999999a,32,511)):
        req(0<=maximum*(d*k-(1<<s))<(1<<s),'decimal-field arithmetic')
    font=e.sym(m,'_plq110_letters')
    req(adr(q,90)==font==adr(draw,494),'formatter and actual raster disagree on font')
    chars=struct.unpack('<112H',e.data_at(m,font,224))
    req(struct.pack('<71H',*chars[:71])==e.data_at(past,e.sym(past,'_plq110_letters'),142),'old challenge or PID1 font changed')
    # Independent expansion of every five-bit column. Each row is 000 or 111.
    for col in range(32):
        packed=0
        for flag in (16,8,4,2,1):packed=packed*8+(7 if col&flag else 0)
        req(chars[112-32+col]==packed,'different expanded column in linked font')
    req(len({chars[ord(c)-32] for c in '0123456789AREX'})==14,'ambiguous diagnostic alphabet')
    rows(draw,{106:('ldp','w1, w2, [x9]'),167:('add','x11, sp, #0x48'),168:('add','x0, x11, #0x18'),
               291:('mov','w21, #0x765e'),292:('movk','w21, #0xff, lsl #16'),
               399:('cmp','w20, #0x3'),406:('cmp','x8, x19'),411:('sub','x9, x9, #0x1'),412:('cmp','x8, x9'),
               464:('mov','w8, #0x20'),465:('str','x8, [sp, #0x10]'),
               518:('ldr','x8, [x9, #0x10]'),519:('ldr','x9, [x9]'),521:('cmp','x8, x10'),522:('ccmp','x9, x19, #0x0, eq'),
               529:('bl',draw[529].arg),534:('mov','w10, #0x13e0'),535:('madd','x9, x21, x10, x9'),
               548:('add','x15, sp, #0x48'),549:('umaddl','x13, w13, w14, x15'),551:('add','x15, x9, x8, lsl #2'),
               552:('str','w14, [x15]'),553:('add','x8, x8, #0x1'),554:('cmp','x8, #0xf0'),
               560:('lsr','w14, w25, w15'),569:('ldrb','w15, [x13, w15, uxtw]'),571:('cmp','w17, #0x6f'),
               574:('ldrh','w14, [x20, w14, uxtw #1]'),583:('dsb','sy'),584:('cmp','x21, #0x3f')})
    req(a64.edge(m,draw,'_plq110_bank_text')==[draw[393]] and
        a64.edge(m,draw,'_plq110_panel_geometry')==[draw[26],draw[525]] and
        a64.edge(m,draw,'_plq110_panel_row')==[draw[529]] and
        [i.va for i in draw if i.op=='str' and i.arg=='w14, [x15]']==[draw[552].va],
        'wrong formatter/geometry/row/store call sites')
    to(draw,{108:133,283:290,289:480,398:471,400:471,407:477,409:477,413:477,470:480,
             515:150,523:145,526:145,530:145,531:505,555:583,561:553,568:551,572:551,582:551})
    ps=e.sym(m,'_plq110_panel')
    req(adr(draw,17)==ps and adr(draw,39)==ps+32 and adr(draw,397)==ps+44 and adr(draw,517)==ps and
        e.data_at(m,adr(draw,42),17)==b'0123456789abcdef\0' and
        e.data_at(m,adr(draw,113),23)==b'APFS MD0 PID1 EL0 OPEN\0','wrong challenge source/terminal string')
    return dict(ordinary_bank=['E nn','A nn'],extended_bank=['XE nn','XA nn'],
                confirmed_intid=['E nnnn','A nnnn'],other_gic_reason='Rnn',map_failure='OWN MAP FAILED',
                widest_message_characters=6,stack_row_bytes=24,last_output_tile=22,glyph_advance_px=40,
                glyph_ink_columns_max=27,glyph_bounding_width_px=29,glyph_ink_height_px=25,
                terminal_precedes_formatting=True,partial_repaint_requires_complete_prior_frame=True)

def check_reset(m,q,stop,repaint):
    h=e.sym(m,'_plq110_irq_receipt');s=e.sym(m,'_plq110_reset_receipt')
    req(adr(q,8)==e.sym(m,'_loader_stub_slot') and
        struct.unpack('<2Q',e.data_at(m,adr(q,11),16))==(0x545352444c554e58,0) and
        struct.unpack('<2Q',e.data_at(m,adr(q,13),16))==(0x3153424536514c50,0x18fc000000),
        'missing physical CPU handoff')
    req(adr(q,27)==adr(q,30)==s+8 and adr(q,50)==s+16 and adr(q,70)==s+24 and adr(q,118)==s+48 and
        adr(q,80)==adr(stop,5)==h+8 and adr(q,84)==h+16 and
        a64.edge(m,stop,'_plq110_irq_notice')==[stop[14]] and a64.edge(m,stop,'_plq110_os_reset_after_display')==[stop[15]],
        'consumer not bound to the actual stop receipt')
    # The generic RAM-return symbol inspector rejects *every* SMC, by design.
    # This post-EBS reset is different. Require the complete reviewed machine
    # body, the three enumerated original PSCI calls and no other departure.
    for i in q:
        req(i.op not in ('br','blr','ret','hvc','svc','eret'),'unqualified reset branch')
        if i.op in ('b','bl','cbz','cbnz','tbz','tbnz') or i.op.startswith('b.'):
            dst=asm.target(i)
            req(q[0].va<=dst<=q[-1].va or (i.op=='bl' and dst==e.sym(m,'_plq110_panel_repaint')),'reset escaped to another service')
    req(a64.edge(m,q,'_plq110_panel_repaint')==[q[88]] and
        [(j,t.arg) for j,t in enumerate(q) if t.op=='smc']==[(47,'#0'),(67,'#0'),(136,'#0')] and
        [(j,t.arg) for j,t in enumerate(q) if t.op=='mrs']==[(21,'x8, MPIDR_EL1'),(35,'x8, CNTFRQ_EL0'),
                                                              (95,'x11, CNTVCT_EL0'),(107,'x12, CNTVCT_EL0')],
        'extra SMC/device register access in stop')
    rows(q,{31:('mov','w21, #0xf800'),32:('movk','w21, #0x124, lsl #16'),46:('mov','w0, #-0x7c000000'),
            63:('mov','w0, #0xa'),64:('movk','w0, #0x8400, lsl #16'),65:('mov','w1, #0x9'),66:('movk','w1, #0x8400, lsl #16'),
            77:('mov','w8, #0xa800'),78:('movk','w8, #0x55d4, lsl #16'),81:('cmp','x9, #0xff'),
            85:('sub','x9, x9, #0x1'),86:('cmp','x9, #0x13'),89:('mov','w8, #0x4000'),90:('movk','w8, #0x8954, lsl #16'),
            103:('cmp','x14, x8'),109:('cmp','x14, x21'),114:('cmp','w10, #0x20, lsl #12'),
            131:('mov','w8, #0x1'),132:('str','x8, [x20, #0x30]'),134:('mov','w0, #0x9'),135:('movk','w0, #0x8400, lsl #16')})
    to(q,{20:74,25:74,28:74,38:55,52:57,54:73,56:73,71:77,76:75,82:91,87:91,99:105,104:117,
          110:73,112:100,115:101,116:73,121:74,139:73})
    req(0x0124f800==19200000 and 0x55d4a800==75*19200000 and 0x89544000==120*19200000 and
        adr(repaint,9)==e.sym(m,'_plq110_panel')+40 and
        a64.edge(m,repaint,'_plq110_panel_draw')==[repaint[19]],'missing gated one-time framebuffer repaint')
    return dict(gic_failure_hold_seconds=120,normal_halt_hold_seconds=75,wait_clock_hz=19200000,
                counter_starts_after_repaint=True,one_system_reset_call_site=hex(q[136].va),
                gic_repaint_call_site=hex(q[88].va),startup_wait_added=False)

def audit(m,previous,binpath):
    p=Path(binpath);bc=layout.CONTROL
    if not hasattr(previous,'body'):previous=MachO(previous)
    req(e.sha(previous.data)==layout.CONTROL_SHA==e.sha(e.read(bc,32<<20)),'unexpected physical predecessor')
    declared=layout.expected(bc.parent)
    for f,h in SRC.items():
        data=e.read(p.parent/f,64<<10)
        req(e.sha(data)==h and (f not in declared or data==declared[f]),'source of '+f)
    # Rerun the predecessor's static SPI/ESPI proof before comparing real code.
    prior=banks.audit(previous,MachO(spi.CONTROL),bc)
    cache={};base={}
    def new(n):
        if n not in cache:cache[n]=a64.code(m,p,n)
        return cache[n]
    def old(n):
        if n not in base:base[n]=a64.code(previous,bc,n)
        return base[n]
    for name,h in PIN.items():req(e.sha(m.body(name)[1])==h,'different reviewed native code '+name)
    for name in ('_plq_ownership','_plq_spi_read','_plq_owner_page','_plq_owner_maps','_plq_owner_read32','_plq_owner_read64',
                 '_plq_owner_reject','_plq_stop','_plq110_irq_notice','_gic_irq_handler','_ml_io_map','_plq110_panel_event',
                 '_plq110_panel_geometry','_plq110_panel_row','_plq110_panel_pages','_plq110_panel_enter','_plq110_panel_restore',
                 '_plq110_panel_revoke','_plq110_panel_repaint','_plq110_entry_page','_halt_all_cpus'):
        compare(m,new,previous,old,name)
    scans=banks.check_init(m,p,previous,bc)
    for n in ('_gicd_base','_plq110_panel','_plq110_irq_receipt','_plq110_reset_receipt'):
        req(e.sym(m,n)==e.sym(previous,n),'changed live data '+n)
    o=new('_plq_ownership');r=new('_plq_spi_read');evt=new('_plq110_panel_event');draw=new('_plq110_panel_draw')
    req(prior['success_reads_per_scan']==126 and a64.pin(m,o)==banks.LINKED['_plq_ownership'] and
        a64.pin(m,r)==banks.LINKED['_plq_spi_read'] and a64.pin(m,evt)==banks.LINKED['_plq110_panel_event'] and
        a64.page(o[5])+0xae0==e.sym(m,'_gicd_base') and
        a64.page(o[12])+0x4c8==e.sym(m,'_plq110_irq_receipt')+40 and
        [i.arg for i in r if i.op=='ldr']==['w8, [x22]'] and a64.edge(m,r,'_plq110_panel_event')==[r[10],r[28]] and
        a64.edge(m,r,'_plq_owner_reject')==[r[31]],'changed real-value producer')
    to(r,{13:18});req([r[j].op for j in (11,12,13,17,18,19,23,26,27)]==
                       ['ldr','ands','b.ne','ret','rbit','clz','orr','add','orr'],'INTID not from first real bit')
    col=check_large(m,previous,new('_plq110_bank_text'),draw)
    foot=panel.check_row(new('_plq110_panel_row'),draw,e.sym(m,'_plq110_entry_page'),bank_display=True)
    masks=panel.check_if(new('_plq110_panel_enter'),new('_plq110_panel_restore'),e.sym(m,'_plq110_panel_restore'))
    timer=check_reset(m,new('_plq110_os_reset_after_display'),new('_plq_stop'),new('_plq110_panel_repaint'))
    # Data and old signed first-SVC conditions match, including relocated strings.
    # grant values are only compared in-process and are never included in output.
    identity=asm.material(new('_plq110_entry_phys'),'x9')
    req(len(identity)==2 and 0<identity[0]<2**64-1,'fresh physical grant')
    for name,first in (('_plq110_panel_attach',17),('_plq110_panel_pid1',7)):
        q,z=compare(m,new,previous,old,name,range(first,first+4))
        req(const64(q,first)==identity[0] and (q[first+4].op,q[first+4].arg)==('cmp','x8, x9') and
            q[first+5].op=='b.ne','native grant mismatch')
    svc='_plq110_stage0_observe_first_svc'
    for n,kind in ((svc,{108:20,133:b'/dev/console',176:b'apfs',186:b'/sbin/launchd',199:16}),
                   ('_initialize_screen',{66:'string',90:'string'})):
        q,z=compare(m,new,previous,old,n,kind)
        for j,qual in kind.items():
            req(q[j].op==z[j].op and q[j].arg.split(', #')[0]==z[j].arg.split(', #')[0],'relocation shape')
            size=qual if isinstance(qual,int) else 96
            x,y=e.data_at(m,adr(q,j),size),e.data_at(previous,adr(z,j),size)
            if not isinstance(qual,int):
                x,y=x.split(b'\0')[0],y.split(b'\0')[0]
                if qual!='string':req(x==qual,'different signed process identity input')
            req(x==y,'different signed witness or native mapping input')
    pub=panel.check_publisher(new(svc),e.sym(m,'_plq110_panel_pid1'),e.sym(m,'_plq110_public_id'))
    req({'_copyin','_csblob_get_cdhash','_csproc_get_blob','_vn_getpath','_vnode_getattr','_proc_pid','_mdevlookup','_vfs_flags'}
        <=m.edges(svc) and all('_plq110_panel_pid1' not in m.edges(n) for n in
        ('_plq_spi_read','_plq_owner_reject','_plq_stop','_plq110_panel_event','_plq110_panel_repaint','_plq110_bank_text','_plq110_panel_draw')),
        'IRQ can manufacture first-SVC result')
    return dict(kernel_sha256=e.sha(m.data),previous_kernel_sha256=layout.CONTROL_SHA,source_sha256=dict(SRC),
                code_sha256=dict(PIN),native_footprint=foot,local_if_restore=masks,large_text=col,**timer,
                ownership_scans=scans,success_reads_per_scan=126,nonzero_enable_skips_active=True,
                standard_intid=[32,1019],extended_intid=[4096,5119],last_standard_mask=prior['standard_last_valid_mask'],
                pre_read_site=hex(r[10].va),mmio_load=hex(r[11].va),true_nonzero_id_site=hex(r[28].va),
                reject_site=hex(r[31].va),published_el0=hex(pub.va),real_board_spi_observation=False,
                physical_claims=[],device_access=False,guest_execution=False)
