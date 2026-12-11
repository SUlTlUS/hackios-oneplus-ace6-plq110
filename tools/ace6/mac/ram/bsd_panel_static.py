"""Read only named ranges in the linked board XNU. Never execute firmware, CPU or guest code."""
import struct
import entry_kernel as k
import entry_static as s
import userspace_evidence as e

LIVE='964fd9c74c0dc693664aa0c89f289e096814cec30eb84a87e8785cb299bb22a4'
MESSAGES=['','IRQ INIT','IRQ RETURN','GIC READY','BOOT THREAD','BSD INIT','FIND ROOT','FIND KR ','MD0 SELECTED',
          'MOUNT ROOT','MOUNT ERR ','VFS RETURNED OK','VNODE ERR ','APFS MD0 READ ONLY','LAUNCH SBIN LAUNCHD','EXEC ERR ','GIC STOP R']


def edges_to(q,va):return [i for i in q if i.op in ('b','bl') and s.target(i)==va]

def unique(q,va):
    hits=edges_to(q,va);e.require(len(hits)==1,'missing/ambiguous direct call');return hits[0]

def check_if(enter,restore,dispatch):
    e.require([(i.op,i.arg) for i in enter if i.op=='msr']==[('msr','DAIFSet, #0x3')] and
              s.find(enter,'and','x8, x8, #0xc0').va<s.find(enter,'msr','DAIFSet, #0x3').va and
              any(i.op=='swpa' for i in enter) and edges_to(enter,dispatch),'non-local or unbalanced IRQ guard')
    ops=[i.op for i in restore];e.require(ops==['cmp','b.eq','cmp','b.eq','cbnz','msr','isb','ret','msr','isb','ret','msr','isb','ret'] and
              restore[0].arg=='x0, #0x80' and restore[2].arg=='x0, #0x40' and s.target(restore[1])==restore[11].va and
              s.target(restore[3])==restore[8].va and s.target(restore[4])==restore[13].va and
              [restore[j].arg for j in (5,8,11)]==['DAIFClr, #0x3','DAIFClr, #0x2','DAIFClr, #0x1'],'incorrect I/F restore dispatch')
    return {'both_on':'clear I and F','F_masked':'clear I only','I_masked':'clear F only','both_masked':'no write','A_D_unchanged':True}

def check_row(row,draw,page,*,bank_display=False,proof_display=False):
    # 0x4188e0 is exactly the byte offset of (152,844); no intermediate
    # physical page is possible in a row only 960 bytes wide.
    for op,arg in [('mov','w8, #0x13e0'),('mov','w9, #0x88e0'),('movk','w9, #0x41, lsl #16'),('madd','w20, w1, w8, w9'),
                   ('add','x0, x19, #0x3bf'),('movk','w8, #0xfc80, lsl #16')]:s.find(row,op,arg)
    e.require(844*5088+152*4==0x4188e0 and 240*4-1==0x3bf and len(edges_to(row,page))==2 and
              sum(i.op=='mov' and i.arg=='w2, #0x44' for i in row)==2,'wrong attribute or row transform')
    # The large-glyph formatter moves the 64-row induction variable to x21.
    row_register='x21' if bank_display else 'x20'
    store=s.find(draw,'str','w15, [x16]' if proof_display else 'w14, [x15]');barrier=s.find(draw,'dsb','sy');e.require(store.va<s.find(draw,'cmp','x8, #0xf0').va<barrier.va and
        s.find(draw,'cmp',row_register+', #0x40') and s.find(draw,'cmp',row_register+', #0x3f').va>barrier.va,'pixel bounds/store completion')
    return dict(x=152,y=844,width=240,height=64,columns=24,lines=2,glyph=[9,25],
                first_pa=hex(0xfc800000+844*5088+152*4),last_row_end=hex(0xfc800000+907*5088+392*4),
                validated_gop_rectangle=[144,832,256,80],pixels_per_uninterrupted_row=240)

def check_publisher(witness,notify,public):
    pub=unique(witness,notify);j=witness.index(pub);z=witness[j-7:j+1]
    e.require([i.op for i in z]==['mov','stlr','str','add','bl','cbz','add','bl'] and z[0].arg=='w8, #0x2' and
              z[1].arg=='w8, [x27]' and s.target(z[4])==public and s.target(z[5])==pub.va+4 and z[3].arg==z[6].arg,
              'terminal report can precede live first-SVC publication or authentic chosen-ID acquisition')
    return pub

def audit(m,old,g,p,grant,*,cpu_steps=False,owner_steps=False,spi_steps=False,bank_display=False,proof_display=False,aux_board=False,apple_blocks=None,ufs_probe=False,ufs_ro=False):
    if apple_blocks is not None or ufs_probe or ufs_ro:
        e.require((apple_blocks is None or isinstance(apple_blocks,dict)) and sum((apple_blocks is not None, bool(ufs_probe), bool(ufs_ro))) <= 1 and aux_board and proof_display and bank_display and spi_steps and owner_steps and cpu_steps,
                  'original APFS source or UFS driver requires the complete two-disk board profile')
    from cpu_start_steps import LABELS
    messages=MESSAGES+(LABELS if cpu_steps else [])
    if owner_steps:
        from ownership_steps import LABELS as OWNER_LABELS
        messages=messages+list(OWNER_LABELS)
    if spi_steps:
        from spi_steps import LABELS as BANK_LABELS
        messages=messages+list(BANK_LABELS)
    a=lambda n:e.sym(m,n)
    def code(n):
        v,b=m.body(n);return s.block(m,p,v,v+len(b))
    def to(q,n):return edges_to(q,a(n))
    def one(q,n):return unique(q,a(n))
    def similar(n,ignore=()):
        extra=m.edges(n)-old.edges(n);lost=old.edges(n)-m.edges(n)
        e.require(extra==set(ignore) and not lost,'different ordinary OS route '+n)
    e.require(e.sha(e.read(k.BOARD.parent/'os-live-probe.h',16384))==LIVE,'different qualified firmware rectangle')
    q=s.block(m,p,a('_plq110_entry_phys'),a('_plq110_entry_tables'));t=s.block(m,p,a('_plq110_entry_tables'),a('_plq110_entry_phys_end'))
    cold=s.block(m,p,a('_start_first_cpu'),a('_plq110_entry_phys'));c=one(cold,'_plq110_entry_phys');ct=one(cold,'_plq110_entry_tables')
    s.first_phys(q,t,grant,a('_loader_stub_slot'),a('_plq110_entry_record'),int(g['args'],16),c.va+4,ct.va+4)
    s.native_grant(code('_plq110_entry_native'),grant)
    for n in ('_mdevadd','_apfs_mountroot','_unix_syscall','_exec_mach_imgact','_plq110_stage0_glyphs','_plq110_stage0_screen','_plq110_board_profile',
        '_arm_init','_arm_vm_init','_plq110_entry_native','_plq110_entry_arm','_plq110_entry_vm','_pe_arm_init_interrupts'):
        if aux_board and n=='_plq110_board_profile':
            oldmap='__ZL17board_single_diskPK13OpaqueDTEntryPy';newmap='__ZL15board_dual_diskPK13OpaqueDTEntryPy'
            e.require(m.edges(n)-old.edges(n)=={newmap} and old.edges(n)-m.edges(n)=={oldmap},
                      'unexpected board matching change')
        else:
            similar(n,('_plq110_panel_event',) if cpu_steps and n=='_arm_init' else ())
    e.require(m.body('_plq110_entry_page')[1]==old.body('_plq110_entry_page')[1],'different hardware PAR R/W test')
    for n in ('_PE_init_platform','_kernel_bootstrap_thread','_bsd_init','_plq110_progress_root','_plq110_irq_notice'):
        expected=('_plq110_panel_event','_annibale_sparse_init') if apple_blocks is not None and n=='_bsd_init' else ('_plq110_panel_event','_annibale_ufs_init') if (ufs_probe or ufs_ro) and n=='_bsd_init' else ('_plq110_panel_event',)
        similar(n,expected)
    similar('_initialize_screen',('_plq110_panel_attach','_plq110_panel_revoke'));similar('_plq110_stage0_keep_screen',('_plq110_panel_repaint',))
    similar('_plq110_stage0_observe_first_svc',('_plq110_public_id','_plq110_panel_pid1'))
    e.require(m.edges('_load_init_program')==(old.edges('_load_init_program')-{'_load_init_program_at_path'})|{'_plq110_panel_load'},'exec caller changed')
    n='_load_init_program_at_path';e.require(m.edges(n)=={i for i in old.edges(n) if not i.startswith(n+'.cold.')} and
        '___mac_execve' in m.edges(n),'normal self-exec or policy call changed')
    pe=code('_PE_init_platform');irq=code('_plq110_irq_notice');st=code('_kernel_bootstrap_thread');bsd=code('_bsd_init');root=code('_plq110_progress_root');run=code('_plq110_panel_load');wf=code('_plq110_stage0_observe_first_svc')
    ev='_plq110_panel_event';pep=to(pe,ev);e.require(len(pep)==2 and pep[0].va<one(pe,'_pe_arm_init_interrupts').va<pep[1].va and
        one(st,'_idle_thread_create').va<one(st,ev).va<one(st,'_sched_startup').va,'invalid interrupts/thread site')
    e.require(s.find(irq,'cmp','w0, #0x3').va<to(irq,ev)[0].va<s.find(irq,'cmp','w0, #0xff').va<to(irq,ev)[1].va and
        s.find(irq,'cmp','w8, #0x13').va<to(irq,ev)[1].va and irq[irq.index(to(irq,ev)[0])-2].op=='cbnz','GIC phase or reason not independently checked')
    be=to(bsd,ev); ids=[int(bsd[bsd.index(i)-2].arg.split('#')[-1],0) for i in be]
    e.require(ids==[5,6,7,8,9,10,11] and be[1].va<one(bsd,'_IOFindBSDRoot').va<be[2].va<be[3].va and
        be[4].va<one(bsd,'_vfs_mountroot').va<be[5].va<be[6].va and be[3].va>to(bsd,'_mdevlookup')[0].va,'fictional MD/VFS event')
    # Preserve the return register through the error display and through all
    # original conditions. Both the setconf and VFS calls are inlined in bsd_init.
    for i in (be[2],be[5]):e.require(bsd[bsd.index(i)-1].arg=='x1, x27','root errno is substituted')
    mount=one(bsd,'_vfs_mountroot');jm=bsd.index(mount);e.require(bsd[jm+1].op=='cbz' and s.target(bsd[jm+1])==be[6].va-8,'swapped mount result')
    vf=one(bsd,'_VFS_ROOT');fail=code('_bsd_init.cold.3');e.require(to(fail,ev) and one(fail,ev).va<one(fail,'_panic').va and
       s.find(fail,'mov','x1, x0').va<one(fail,ev).va,'lost actual root vnode error or panic')
    e.require(s.find(root,'mov','w9, #0x4001').va<one(root,ev).va and
       {'_mdevlookup','_vnode_specrdev','_vfs_flags','_vfs_statfs','_vfs_devvp','_vfs_rootvnode'}<=m.edges('_plq110_progress_root'),'APFS/root device test incomplete')
    xp=to(run,ev);normal=to(run,'_load_init_program_at_path');e.require(len(xp)==2 and len(normal)==2 and
       xp[0].va<normal[-1].va<xp[1].va and run[run.index(xp[1])-1].arg=='x1, x19' and {'_current_proc','_proc_pid','_strcmp'}<=m.edges('_plq110_panel_load'),'incorrect PID1 path or return')
    strong=check_publisher(wf,a('_plq110_panel_pid1'),a('_plq110_public_id'))
    e.require({'_copyin','_csblob_get_cdhash','_csproc_get_blob','_vn_getpath','_vnode_getattr','_current_thread','_proc_pid','_vfs_devvp','_vfs_flags','_mdevlookup'}<=m.edges('_plq110_stage0_observe_first_svc'),'lost prior EL0/codesign/vnode binding')
    f=code('_initialize_screen');e.require(one(f,'_plq110_panel_revoke').va<one(f,'_pmap_remove').va and
        one(f,'_ml_io_map_unmappable').va<one(f,'_plq110_entry_native').va<one(f,'_plq110_panel_attach').va,'stale/native alias ownership')
    pages=code('_plq110_panel_pages');row=code('_plq110_panel_row');draw=code('_plq110_panel_draw');pa=code('_plq110_panel_geometry')
    e.require([i.arg for i in pa if i.op=='mrs']==['x8, TTBR1_EL1'] and one(pages,'_plq110_panel_geometry').va<one(pages,'_plq110_panel_row').va and
        s.find(pages,'cmp','w20, #0x3f').va>one(pages,'_plq110_panel_row').va,'geometry/page iteration denies a live user TTBR0 or skips a row')
    footprint=check_row(row,draw,a('_plq110_entry_page'),bank_display=bank_display,proof_display=proof_display);irq_masks=check_if(code('_plq110_panel_enter'),code('_plq110_panel_restore'),a('_plq110_panel_restore'))
    whitelist={
      '_plq110_panel_draw':{'___stack_chk_fail','_plq110_panel_enter','_plq110_panel_restore','_plq110_panel_geometry','_plq110_panel_row'},
      '_plq110_panel_event':{'_plq110_panel_draw','_plq110_panel_enter','_plq110_panel_restore'},
      '_plq110_panel_pid1':{'_plq110_panel_draw','_plq110_panel_enter','_plq110_panel_restore','_memcmp'},
      '_plq110_panel_repaint':{'_plq110_panel_draw','_plq110_panel_enter','_plq110_panel_restore'},
      '_plq110_panel_row':{'_plq110_entry_page'},'_plq110_panel_pages':{'_plq110_panel_geometry','_plq110_panel_row'},
      '_plq110_panel_enter':{'_plq110_panel_restore'},'_plq110_panel_restore':set(),'_plq110_panel_geometry':set(),'_plq110_panel_revoke':set(),
      '_plq110_panel_attach':{'___stack_chk_fail','_plq110_panel_draw','_plq110_panel_enter','_plq110_panel_pages','_plq110_panel_restore','_plq110_progress_id'}}
    if bank_display:
        whitelist['_plq110_panel_draw'].add('_plq110_bank_text')
        whitelist['_plq110_bank_text']=set()
    if proof_display:
        whitelist['_plq110_panel_draw'].add('_plq110_proof_symbols')
        whitelist['_plq110_proof_symbols']=set()
    for n,allowed in whitelist.items():e.require(m.edges(n)==allowed,'unqualified native panel access '+n)
    table=e.data_at(m,a('_plq110_event_text'),8*len(messages));actual=[]
    for addr, in struct.iter_unpack('<Q',table):actual.append(e.data_at(m,addr,24).split(b'\0')[0].decode())
    e.require(actual==messages,'wrong diagnostic label table')
    glyphs=struct.unpack('<71H',e.data_at(m,a('_plq110_letters'),142));used='0123456789abcdef';e.require(len({glyphs[ord(c)-32] for c in used})==16 and
       all(glyphs[ord(c)-32] for c in set(''.join(actual)+'PLQ110 APFS MD0 PID1 EL0 OPEN EXEC ACCEPTED') if c!=' '),'ambiguous hex digit or missing status glyph')
    return dict(rectangle=footprint,local_interrupt_restore=irq_masks,run_dependent_terminal_requires=['first PID1 EL0 SVC witness released','fresh SecureDT run ID','owned native XNU framebuffer'],
        screen_events=actual[1:],visible_completion_text=['PLQ110 <16 hex>','APFS MD0 PID1 EL0 OPEN'],
        pe_irq_return_is_gic_ready=False,first_open_return_verified=False,late_draw_needs_empty_ttbr0=False,
        addresses={k:hex(v) for k,v in {'irq_enter':pep[0].va,'irq_return':pep[1].va,'scheduler_thread':one(st,ev).va,'find_root':one(bsd,'_IOFindBSDRoot').va,
            'vfs_mountroot':mount.va,'root_vnode':vf.va,'apfs_identity':one(root,ev).va,'project_exec':normal[-1].va,'published_el0':strong.va,
            'last_row_record':a('_plq110_panel')}.items()},retained_code_signing_and_mount_checks=True)
