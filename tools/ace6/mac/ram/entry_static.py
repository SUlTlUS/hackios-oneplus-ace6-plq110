"""Inspect bounded symbol ranges in the finished ARM64 Mach-O, without executing it."""
import re
import subprocess
from dataclasses import dataclass
import userspace_evidence as e

@dataclass(frozen=True)
class Instruction:
    va:int
    word:int
    op:str
    arg:str

def block(m,p,lo,hi):
    e.require(lo<hi and hi-lo<=8192 and (hi-lo)%4==0,'bad static disassembly bounds')
    code=e.data_at(m,lo,hi-lo); rows=[]
    cmd=['/usr/bin/xcrun','llvm-objdump','-d',f'--start-address={lo}',f'--stop-address={hi}',str(p)]
    for s in subprocess.check_output(cmd,text=True).splitlines():
        z=re.fullmatch(r'([0-9a-f]{16}): ([0-9a-f]{8})\s+(\S+)\s*(.*)',s)
        if z:
            va=int(z[1],16); word=int(z[2],16);off=va-lo
            e.require(off==4*len(rows) and word==int.from_bytes(code[off:off+4],'little'),'unexpected decoder bytes')
            rows.append(Instruction(va,word,z[3],z[4].split(';')[0].split(' <')[0].strip()))
    e.require(4*len(rows)==len(code),'decoder omitted an instruction');return rows

def target(i):return int(i.arg.split(', ')[-1],16)

def find(t,op,arg):
    q=[i for i in t if i.op==op and i.arg==arg];e.require(len(q)==1,'exact linked instruction absent or duplicated');return q[0]

def imm(s):return int(s.lstrip('#'),0)

def material(t,reg):
    got=[]
    for j in range(len(t)-3):
        q=t[j:j+4]
        if all(i.op=='movk' and i.arg.startswith(reg+', ') for i in q):
            cells=[i.arg.split(', ') for i in q]; shifts=[int(x[2][5:]) if len(x)>2 else 0 for x in cells]
            if shifts==[48,32,16,0]:got.append(sum(imm(x[1])<<s for x,s in zip(cells,shifts)))
    return got

def address(t,reg):
    out=[]
    for a,b in zip(t,t[1:]):
        if a.op=='adrp' and a.arg.startswith(reg+', ') and b.op=='add' and b.arg.startswith(reg+', '+reg+', #'):
            out.append(int(a.arg.split(', ')[1],16)+imm(b.arg.split(', ')[2]))
    return out

def first_phys(q,t,grant,slot,record,args,normal,restore):
    e.require(0<grant<2**64-1 and material(q,'x9')==[grant,args] and material(q,'x11')==[0x545352444c554e58,0x3153424536514c50,0x18fc000000],
              'different private grant, handoff or boot-args geometry')
    e.require(all(q[j+1].op=='b.ne' and target(q[j+1])==normal for j,i in enumerate(q) if i.op=='cmp') and
              all(q[at].op==op for at,op in ((0,'cbz'),(5,'cmp'),(7,'mvn'),(8,'cmp'))),'physical gate can fall through a mismatch')
    e.require(all((i.arg, q[j+1].op) in (('x10, [x9, #0x8]','cbnz'),('x9, [x20, #0x30]','cbnz'),('x10, [x9]','cbnz'))
                  for j,i in enumerate(q[:-1]) if q[j+1].op=='cbnz') and sum(i.op=='cbnz' for i in q)==3,'early return/one-shot gate missing')
    e.require(address(q,'x9')==[slot,record] and address(t,'x9')==[record], 'physical accesses are not linked handoff symbols')
    find(q,'cmp','x6, x9');find(q,'mvn','x9, x9');find(q,'cmp','x7, x9');find(q,'cmp','x20, x9')
    e.require({i.op for i in q+t}<=set('mov movk mrs sub subs add and cmp b b.ne b.lo b.eq b.hs cbz cbnz tbnz adrp ldr str mvn csel dsb'.split()) and
              not any(re.search(r'\b(sp|wsp|x18|w18|x19|w19|x30|w30)\b',i.arg) for i in q+t),'physical path uses non-approved instructions or stack/LR')
    for a,d in ((q,normal),(t,restore)):
        for i in a:
            if i.op in ('cbz','cbnz','tbnz','b.ne','b.eq','b.lo','b.hs','b'):
                v=target(i);e.require(v in (normal,restore) or q[0].va<=v<=t[-1].va,'unapproved physical branch')
        if a is q:
            e.require(all(target(i)==d for i in a if i.op in ('cbz','cbnz','tbnz','b.ne')),'permission check bypasses default continuation')
        else:
            firststore=next(i.va for i in a if i.op=='str')
            e.require(all(target(i)==d for i in a if i.va<firststore and i.op.startswith(('cb','tb','b.'))),'table check bypasses default continuation')
    for a in (q,t):
        e.require([i.arg.split(', ')[1] for i in a if i.op=='tbnz']==['#0x0','#0x2','#0xc'],'missing SCTLR checks')
    e.require([i.arg for i in q+t if i.op=='str']==['x8, [x9]','x10, [x9, #0x8]','x11, [x9, #0x10]','x8, [x9]','w11, [x12, w5, uxtw #2]'],
              'unqualified store in physical path')
    e.require([i.arg for i in q if i.op=='ldr']==['x10, [x9]','x10, [x9, #0x8]','x10, [x9, #0x10]','x10, [x9, #0x18]',
              'w9, [x20]']+['x9, [x20, #0x%x]'%off for off in range(8,81,8)]+['x10, [x9]'] and
              [i.arg for i in t if i.op=='ldr']==['x10, [x9]'],'unapproved read in physical path')
    for op,arg in [('mrs','x10, TTBR0_EL1'),('mrs','x11, TTBR1_EL1'),('cmp','x10, x25'),('cmp','x11, x12'),
                   ('add','x12, x25, #0x1, lsl #12'),('mov','w3, #0x14'),('mov','w10, #0x13e0'),('cmp','w5, #0xc0'),
                   ('add','w5, w5, #0x1'),('subs','w3, w3, #0x1'),('dsb','sy')]:find(t,op,arg)
    find(q,'mov','w7, #0x18');find(t,'mov','w7, #0x38');find(q,'mrs','x9, CurrentEL');find(q,'mrs','x9, MPIDR_EL1');find(q,'mrs','x9, DAIF')
    start=0xfc800000+884*5088+160*4;e.require(material(t,'x12')==[start],'different drawable origin')
    e.require(target(t[-1])==restore and target(t[-2])==normal,'bad rejoin sequence')
    return dict(top_left=[160,884],width=192,height=20,first_pa=hex(start),last_row_end_exclusive=hex(start+19*5088+192*4),
                stride_bytes=5088,stores_per_drawing=192*20,system_register_writes=0,stack_accesses=0)

def native_grant(native,grant):
    # LLVM materializes the eight chosen bytes into a register. Inspect only
    # this bounded literal group. Do not echo its value or private encoding.
    load=find(native,'ldr','x8, [sp]');j=native.index(load)+1;value=None
    while j<len(native):
        i=native[j];kind=i.word&0xff800000
        if kind not in (0xd2800000,0x92800000,0xf2800000) or (i.word&31)!=9: break
        field=(i.word>>5)&0xffff;shift=((i.word>>21)&3)*16
        if value is None and kind in (0xd2800000,0x92800000):
            value=(field<<shift) if kind==0xd2800000 else (~(field<<shift))&0xffffffffffffffff
        else:
            e.require(value is not None and kind==0xf2800000,'unsupported native grant materialization')
            value=(value&~(0xffff<<shift))|(field<<shift)
        j+=1
    e.require(value==grant and j+1<len(native) and (native[j].op,native[j].arg)==('cmp','x8, x9') and
              native[j+1].op=='b.ne' and target(native[j+1])>find(native,'dsb','sy').va,'native DT and EFI grants differ')
    for key,arg in [('cmp','x12, #0xc0'),('cmp','x8, #0x14'),('add','x15, x13, x12, lsl #2')]:find(native,key,arg)

def audit(m,previous,g,p,grant):
    sym=lambda n:e.sym(m,n)
    def f(n):
        a,raw=m.body(n);return block(m,p,a,a+len(raw))
    def calls(q,name,kind='bl'):return [i for i in q if i.op==kind and target(i)==sym(name)]
    def call(q,name,kind='bl'):
        z=calls(q,name,kind);e.require(len(z)==1,'missing/ambiguous linked call to '+name);return z[0]
    cold=sym('_start_first_cpu');phys=sym('_plq110_entry_phys');tab=sym('_plq110_entry_tables')
    q=block(m,p,phys,tab);t=block(m,p,tab,sym('_plq110_entry_phys_end'));start=block(m,p,cold,phys)
    tramp=block(m,p,sym('__start'),sym('__start')+4);e.require(tramp[0].op=='b' and target(tramp[0])==cold,'entry bypasses boot CPU')
    ce=call(start,'_plq110_entry_phys','b');ct=call(start,'_plq110_entry_tables','b');e.require(ce.va==cold+12 and
       [(i.op,i.arg) for i in start[:3]]==[('msr','DAIFSet, #0xf'),('mov','x20, x0'),('mov','x21, #0x0')],'early physical hook moved')
    footprint=first_phys(q,t,grant,sym('_loader_stub_slot'),sym('_plq110_entry_record'),int(g['args'],16),ce.va+4,ct.va+4)
    writes=[i.va for i in start if i.op=='msr' and i.arg=='TTBR1_EL1, x0']; enable=find(start,'msr','SCTLR_EL1, x0')
    e.require(writes and min(writes)<find(start,'msr','MAIR_EL1, x0').va<ct.va<enable.va and start[(enable.va-cold)//4+1].op=='isb','bootstrap MMU order')
    # Actual second (kernel VA) L2 loop creates normal, privileged writable 2 MiB blocks.
    desc=['mov x11, #0x601','orr x11, x11, #0x40000000000000','and x12, x15, #0xffffffe00000','orr x12, x11, x12','mov x11, x9','mov x13, #0x200000','str x12, [x10], #0x8','add x12, x12, x13']
    lines=[i.op+' '+i.arg for i in start];e.require(any(lines[j:j+len(desc)]==desc for j in range(len(lines))),'linked bootstrap PTE template differs')
    find(start,'mov','x1, #0xff');find(start,'mov','x1, #0x4400');e.require(0x601&0x1c==0 and not (0x601&0xc0),'bootstrap AttrIndx/AP')
    av=int(g['bss_va'],16);pa=int(g['bss_pa'],16);header=sym('__mh_execute_header');startpa=header-0xfffffff004000000+0x900000000
    base=startpa&~0x1fffff; count=(0xa80000000-startpa)>>21
    e.require(base<=pa<base+(count<<21) and (av&0x1fffff)==(pa&0x1fffff) and not base<=0xfc800000<base+(count<<21),'L2 coverage of BSS/aperture')
    b=f('_plq110_entry_bss');at=f('_plq110_entry_page');lse=f('_plq110_progress_note')
    e.require(address(b,'x0')==address(lse,'x8')==[av] and find(b,'mov','w2, #0xff').va<call(b,'_plq110_entry_page','b').va and
              len([i for i in lse if i.op=='ldset' and i.arg=='w0, w8, [x8]'])==1,'early BSS or its LSE differs')
    par=[(i.op,i.arg) for i in at if i.op in ('at','mrs','msr')]
    e.require(par==[('mrs','x8, CurrentEL'),('mrs','x8, MPIDR_EL1'),('mrs','x8, SCTLR_EL1'),('mrs','x8, DAIF'),('mrs','x10, PAR_EL1'),
            ('at','s1e1r, x0'),('mrs','x9, PAR_EL1'),('at','s1e1w, x0'),('mrs','x8, PAR_EL1'),('msr','PAR_EL1, x10'),('mrs','x11, PAR_EL1')],'unexpected translation sequence')
    arm=f('_arm_init');early=call(arm,'_plq110_entry_arm');check=call(arm,'_plq110_entry_bss');note=calls(arm,'_plq110_progress_note')[0];i=arm.index(check)
    e.require(early.va<check.va<note.va<call(arm,'_arm_vm_init').va<call(arm,'_PE_create_console').va and arm[i+1].op=='cbz' and target(arm[i+1])==note.va+4,'LSE check can be skipped')
    vm=f('_arm_vm_init');alt=call(vm,'_set_mmu_ttb_alternate');low=call(vm,'_set_mmu_ttb');setv=call(vm,'_plq110_entry_vm')
    trans=vm[vm.index(low)+1:vm.index(setv)];e.require([(i.op,i.arg) for i in trans[:3]]==[('tlbi','vmalle1is'),('dsb','ish'),('isb','')] and alt.va<low.va<setv.va,'TTBR switch/invalidations missing')
    e.require(address(vm,'x28').count(sym('_cpu_ttep'))==1 and address(vm,'x19').count(sym('_invalid_ttep'))==1 and
        [(i.op,i.arg) for i in trans[-2:]]==[('ldr','x0, [x19]'),('ldr','x1, [x28]')],'wrong permanent root operands')
    for name,no in (('_set_mmu_ttb',0),('_set_mmu_ttb_alternate',1)):
        ins=f(name);e.require([j.op for j in ins]==['dsb','msr','isb','ret'] and ins[1].arg=='TTBR%d_EL1, x0'%no,'unexpected TTBR writer')
    vm_read=f('_plq110_entry_vm');newroot=[n for n in vm_read if n.op=='mrs'];e.require([n.arg for n in newroot]==['x8, TTBR0_EL1','x8, TTBR1_EL1'] and
        [n.arg for n in vm_read if n.op=='str']==['x21, [x19, #0x18]','x20, [x19, #0x20]','x8, [x19]'] and
        newroot[-1].va<next(n.va for n in vm_read if n.op=='str'),'VM readback after write')
    vc=f('_initialize_screen');native=f('_plq110_entry_native');np=calls(native,'_plq110_entry_page');nid=call(native,'_plq110_progress_id')
    e.require(call(vc,'_ml_io_map_unmappable').va<call(vc,'_plq110_entry_native').va and len(np)==2 and nid.va<np[0].va<np[1].va and
        np[1].va<find(native,'str','w14, [x15]').va<find(native,'dsb','sy').va and
        all(native[native.index(x)-1].op=='mov' and native[native.index(x)-1].arg=='w2, #0x44' for x in np),'native ownership, bounds or write sequence')
    native_grant(native,grant)
    for name in ('_mdevadd','_apfs_mountroot','_unix_syscall','_plq110_stage0_observe_first_svc','_plq110_stage0_glyphs','_plq110_board_profile',
                 '_plq110_stage0_keep_screen','_PE_create_console','_PE_init_iokit','_bsd_init','_exec_mach_imgact'):
        e.require(m.edges(name)==previous.edges(name),'changed existing root/EL0/console path '+name)
    return dict(physical_footprint=footprint,bootstrap=dict(l2_block_pa=hex(pa&~0x1fffff),l2_descriptor=hex((pa&~0x1fffff)|0x40000000000601),
        attr_index=0,mair=255,bss_hw_attribute_required='Normal-WB',low_framebuffer_mapped=False),
        locations={k:hex(v) for k,v in {'initial_branch':ce.va,'bootstrap_readback_branch':ct.va,'enable_boot_mmu':enable.va,'early_arm':early.va,
          'lse_gate':check.va,'write_ttbr1':alt.va,'write_empty_ttbr0':low.va,'permanent_tables_record':setv.va,'native_strip':call(vc,'_plq110_entry_native').va}.items()},
        pre_native_visible=[1,2],native_visible_after_readback=[1,2,3,4,5],creates_translation=False,root_and_pid1_path_retained=True)
