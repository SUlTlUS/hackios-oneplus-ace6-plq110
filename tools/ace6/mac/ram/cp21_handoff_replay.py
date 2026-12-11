"""Structural and fixed offline checks for the post-EBS PLQ110 PPI27-only profile."""
import struct
from cp20_exception_state import need,symbol,sha

def review(m):
    required=('_gic_v3_irq_cpu_init','_gic_irq_handler','_plq110_irq_receipt','_plq110_irq_notice',
           '_gic_v3_spi_mask','_gic_v3_spi_unmask','_gic_v3_spi_attach','_gic_v3_spi_detach',
           '_gic_v3_irq_signal','_gic_v3_irq_signal_stop','_gic_v3_irq_cpu_shutdown','_plq_stop')
    names={k:hex(symbol(m,k)) for k in required}
    old=('_gic_v3_spi_mask','_gic_v3_spi_unmask','_gic_v3_spi_detach','_gic_v3_irq_signal',
         '_gic_v3_irq_signal_stop','_gic_v3_irq_cpu_shutdown')
    for n in old:
        need(m.edges(n)=={'_plq_stop'},'unexpected exposed interrupt mutator '+n)
    need(not m.edges('_gic_v3_spi_attach') and len(m.body('_gic_v3_spi_attach')[1])==8,
         'SPI registration has an unexpected path')
    return dict(symbols=names,nonowned_calls=list(old),spi_attach_rejects_without_calls=True,
                token=hex(0x3153424536514c50),efi_return_pointer=0)

def ramdisk_end(tree):
    # Parse only the node bounds/names and the 16-byte memory-map geometry.
    # Do not retain or emit any entropy or challenge value.
    geometry=[]
    def at(pos,path,depth):
        need(pos+8<=len(tree) and depth<24,'invalid Apple tree header')
        n,k=struct.unpack_from('<2I',tree,pos);pos+=8;name=None;rd=None
        need(n<=512 and k<=512,'invalid Apple tree fanout')
        for _ in range(n):
            need(pos+36<=len(tree),'truncated Apple tree property')
            tag=tree[pos:pos+32].split(b'\0',1)[0];size=struct.unpack_from('<I',tree,pos+32)[0]&0x7fffffff
            pos+=36;need(pos+size<=len(tree),'invalid property span')
            if tag==b'name':name=tree[pos:pos+size].split(b'\0',1)[0]
            if tag==b'RAMDisk':
                need(rd is None and size==16,'invalid RAMDisk property');rd=struct.unpack_from('<QQ',tree,pos)
            pos=(pos+size+3)&~3
        need(name is not None,'unnamed Apple node');path=path+(name,)
        if path==(b'device-tree',b'chosen',b'memory-map') and rd:geometry.append(rd)
        for _ in range(k):pos=at(pos,path,depth+1)
        return pos
    need(at(0,(),0)==len(tree) and len(geometry)==1 and geometry[0][1]==4<<20 and
         geometry[0][0] in (0x90593c000,0x905940000),'unexpected APFS/dynamic tree location')
    return sum(geometry[0])


def scenarios(m,tree=None,*,admitted_os_tree=None):
    """Run the linked CPU init/handler; synthetic, strict register bank. No device endpoint."""
    import unicorn as u
    from unicorn import arm64_const as a
    from irq_replay import D,R,STRIDE,R_SIZE,MASK,segments
    from collections import Counter
    need(u.__version__=='2.1.4','unreviewed ARM engine')
    allowed=('_gic_v3_irq_cpu_init','_plq_ownership','_plq_stop','_plq110_irq_notice',
             '_gic_irq_handler','_current_act','_current_thread','_cpu_number','_ml_get_cpu_count',
             '_ml_install_interrupt_handler','_ml_set_interrupts_enabled','_ml_set_interrupts_enabled_with_debug','_get_preemption_level','_rtclock_intr')
    if len(m.body('_plq110_irq_notice')[1])!=4:
        need(m.edges('_plq110_irq_notice')=={'___stack_chk_fail','_plq110_stage0_glyphs','_plq110_public_id'},
             'unreviewed strong screen callback')
        allowed+=('_plq110_stage0_glyphs','_plq110_public_id','_SecureDTLookupEntry','_SecureDTGetProperty',
                  '_SecureDTGetPropertyInternal','_skipTree','_skipProperties','_strcmp','_memcpy','_memmove')
    if tree is not None:
        if admitted_os_tree is not None:
            from cp20_exception_state import limited
            # All listed children carry the same board topology and RAM root.
            # Each has its own boot entropy and panel observation identifier.
            reviewed={'8a3a2e43c16796282baa52c198836dbe2262c8e55563e9e4ca39735502071c5a',
                      '86526052785c26adf9ddc53b11082ae19582091faf4c455aae49c5410086223b',
                      'ee362f07a85d160599584cad48c0afec528c63343b7c148b37ca7ad885926f0d'}
            need(len(tree)==10604 and sha(tree) in reviewed and tree==limited(admitted_os_tree,32768),
                 'unexpected admitted OS tree')
        else:need((len(tree),sha(tree)) in ((16424,'9da3d4702fa95dc0d234144bb52127ced131a8d5258a4b5cd75a1b69b1990bec'),
              (16468,'6be2d3a5a66d6171056f32a80f011a63fd662054325c0fae69368920241c9737')),'unexpected Apple tree')
        allowed+=('_SecureDTInit','_SecureDTLookupEntry','_SecureDTGetProperty','_SecureDTFindEntry','_find_entry',
                  '_skipProperties','_skipTree','_SecureDTGetPropertyInternal','_pe_arm_get_soc_base_phys',
                  '_arm_usimple_lock_init','_hw_lock_init','_strlcpy','_strcmp','_strlen','_memcpy','_memmove','_ml_io_map')
        if admitted_os_tree is not None:
            allowed+=('_PE_init_platform','_ml_page_protection_type','_pe_identify_machine','_pe_init_debug','_PE_i_can_has_debugger',
                      '_SecureDTInitEntryIterator','_SecureDTIterateEntries','_strncmp','_ml_parse_cpu_topology',
                      '_ml_readprop','_PE_parse_boot_argn','_PE_parse_boot_argn_internal','_PE_boot_args','_argnumcpy')
    intervals={n:m.body(n) for n in allowed}
    keys={'SRE':(3,0,12,12,5),'CTL':(3,0,12,12,4),'AP1':(3,0,12,9,0),'EN':(3,0,12,12,7),
          'PMR':(3,0,4,6,0),'FREQ':(3,3,14,0,0),'TCTL':(3,3,14,3,1),'CV':(3,3,14,3,2),
          'NOW':(3,3,14,0,2),'TV':(3,3,14,3,0),'MPIDR':(3,0,0,0,5),'HP':(3,0,12,12,2),
          'IAR':(3,0,12,12,0),'EOI':(3,0,12,12,1)}
    code={};stop_at=0;rt=symbol(m,'_rtclock_intr')
    for start,b in intervals.values():
        for i,(word,) in enumerate(struct.iter_unpack('<I',b)):
            if word==0xd503207f:stop_at=start+4*i  # WFI in the deliberate terminal only
            if word&0xffd00000==0xd5100000:
                k=(word>>19&3,word>>16&7,word>>12&15,word>>8&15,word>>5&7)
                nm=next((n for n,v in keys.items() if v==k),None)
                if nm:code[start+4*i]=(nm,bool(word&1<<21),word&31)
    if '_plq110_os_reset_after_display' in m.syms:
        need('_plq110_os_reset_after_display' in m.edges('_plq_stop'),'missing post-display reset')
        stop_at=symbol(m,'_plq110_os_reset_after_display')
    else:need(stop_at and symbol(m,'_plq_stop')<=stop_at<symbol(m,'_plq_stop')+len(m.body('_plq_stop')[1]),
              'no fixed terminal')
    def once(case):
        c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
        c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
        areas=list(segments(m));lo=min(t[0] for t in areas);end=max(t[0]+t[1] for t in areas)
        c.mem_map(lo,end-lo)
        for start,_,off,n in areas:
            if n:c.mem_write(start,m.data[off:off+n])
        thread=0x43000000;cpu=thread+4096;done=thread+8192
        c.mem_map(thread,12288);c.reg_write(a.UC_ARM64_REG_PSTATE,0x3c4)
        c.reg_write(a.UC_ARM64_REG_SP,symbol(m,'_intstack_top'));c.reg_write(a.UC_ARM64_REG_TPIDR_EL1,thread)
        def put(addr,v,fmt='Q'):c.mem_write(addr,struct.pack('<'+fmt,v))
        def get(addr,fmt='Q'):return struct.unpack('<'+fmt,bytes(c.mem_read(addr,struct.calcsize(fmt))))[0]
        put(thread+0x1c8,cpu)
        # Derive the actual topology load address from linked ADRP/LDR W0,[X8,#imm12].
        f,b=intervals['_ml_get_cpu_count'];adr,ldr,_=struct.unpack('<3I',b)
        need(adr&0x9f00001f==0x90000008 and ldr&0xffc003ff==0xb9400100,'unknown CPU topology read')
        imm=((adr>>29&3)|((adr>>5&0x7ffff)<<2));imm-=1<<21 if imm&1<<20 else 0
        count_addr=(f&~4095)+(imm<<12)+4*(ldr>>10&4095)
        if admitted_os_tree is None:put(count_addr,1,'I')
        else:need(get(count_addr,'I')==0,'post-EBS CPU count is unexpectedly preseeded')
        for nm,v in (('_gicd_base',D),('_gicr_base',R),('_gicr_size',R_SIZE),('_gicr_stride',STRIDE)):
            if tree is None:put(symbol(m,nm),v)
        slot=symbol(m,'_loader_stub_slot');put(slot+8,0 if case!='live-efi' else 0xc4800100)
        put(slot+16,0x3153424536514c50 if case!='no-token' else 0);put(slot+24,0x18fc000000)
        sy=dict(SRE=7,CTL=0x88400,AP1=0,EN=0,PMR=0xf8,FREQ=19200000,TCTL=5,CV=1,NOW=100,MPIDR=0x80000000,
                HP=27,IAR=27);mm={('D',0):0xd0,('D',4):0xf96b011f,('R',0):0,('R',8):1,('R',12):0,
                ('R',0x14):6,('R',0x10080):MASK,('R',0x10d00):0,('R',0x10100):0,('R',0x10200):MASK,
                ('R',0x10300):0,('R',0x1041b):0}
        for offsets,first,num in (((0x100,0x300),1,32),((0x1200,0x1a00),0,32)):
            for k in offsets:
                for j in range(first,num):mm['D',k+4*j]=0
        if case=='foreign-spi':mm['D',0x104]=1
        if case=='foreign-espi':mm['D',0x123c]=2
        if case=='foreign-local':mm['R',0x10100]=1
        if case=='lpis':mm['R',0]=1
        if case=='wrong-group':mm['R',0x10080]=0
        if case=='future-cval':sy['CV']=100000
        if case=='hppir-foreign':sy['HP']=42
        if case=='unexpected-iar':sy['IAR']=42
        writes=[];reads=Counter();actions=[];counts=Counter()
        def read(c,off,n,bank):
            k=(bank,off);need(k in mm,'unmodeled read '+str(k))
            width=1 if k==('R',0x1041b) else 4
            need(n==width,'wrong peripheral read size');reads[k]+=1
            return mm[k]
        def write(c,off,n,v,bank):
            k=(bank,off);writes.append((bank,hex(off),hex(v)))
            if k==('R',0x14) and n==4 and v==4:
                mm[k]=6 if case=='stuck-waker' else 0
            elif k==('R',0x10180) and n==4 and v==MASK:mm['R',0x10100]&=~v
            elif k==('R',0x10280) and n==4 and v==MASK:mm['R',0x10200]&=~v
            elif k==('R',0x1041b) and n==1 and v==0xa0:mm[k]=v
            elif k==('R',0x10100) and n==4 and v==MASK:mm[k]|=v
            elif k==('D',0) and n==4 and v==0xd2:mm[k]=v
            else:raise ValueError('unqualified device write '+str((k,n,v)))
        for bank,base,size in (('D',D,0x10000),('R',R,0x20000)):c.mmio_map(base,size,read,bank,write,bank)
        regs=[getattr(a,'UC_ARM64_REG_X'+str(i)) for i in range(31)]
        boundary=[];after_rt=False;issue=[];maps=[];tree_calls=[]
        if tree is not None:
            tree_at=0xfffffff004000000+ramdisk_end(tree)-0x900000000
            c.mem_map(tree_at,0x5000);c.mem_write(tree_at,tree)
            entries={symbol(m,n):n for n in ('_SecureDTInit','_SecureDTLookupEntry','_SecureDTGetProperty',
                    '_SecureDTFindEntry','_pe_arm_get_soc_base_phys','_arm_usimple_lock_init','_ml_io_map')}
        else:entries={}
        def at(uc,pc,n,_):
            nonlocal after_rt
            if pc in entries:
                tree_calls.append(entries[pc])
                if entries[pc]=='_ml_io_map':
                    pair=(uc.reg_read(regs[0]),uc.reg_read(regs[1]))
                    need(len(maps)<2 and pair==((D,0x10000),(R,R_SIZE))[len(maps)],
                         'unexpected map request after actual SecureDT traversal')
                    maps.append(pair)
                    # This unit intentionally starts outside arm_vm_init. Supply the host MMIO
                    # binding only after verifying the PA/extent produced by the real parser.
                    uc.reg_write(regs[0],pair[0]);uc.reg_write(a.UC_ARM64_REG_PC,uc.reg_read(regs[30]));return
            if pc==stop_at or pc==rt:
                if pc==rt:
                    need(uc.reg_read(regs[0])==1,'wrong real rtclock call')
                    actions.append('entered real rtclock_intr');after_rt=True
                boundary.append(pc);uc.emu_stop();return
            if pc in code:
                nm,rd,idx=code[pc]
                if rd:
                    need(nm in sy,'unmodeled MRS '+nm)
                    if nm in ('HP','IAR'):actions.append('MRS '+nm)
                    if idx<31:uc.reg_write(regs[idx],sy[nm])
                else:
                    val=uc.reg_read(regs[idx]) if idx<31 else 0
                    need(nm in ('TCTL','TV','PMR','EN','EOI'),'unqualified MSR '+nm);writes.append(('SYS',nm,hex(val)))
                    sy[nm]=val
                    if nm=='TV':sy['CV']=sy['NOW']+val
                    if nm=='EOI':actions.append('EOI '+str(val))
                uc.reg_write(a.UC_ARM64_REG_PC,pc+4)
        permitted=[(start,start+len(body)) for start,body in intervals.values()]
        def bounded_block(uc,pc,n,_):
            need((pc==stop_at or any(left<=pc<right for left,right in permitted)),'escaped reviewed functions at '+hex(pc))
            need(uc.reg_read(a.UC_ARM64_REG_PSTATE)&0x80,'external IRQ was unmasked in a unit test')
        c.hook_add(u.UC_HOOK_BLOCK,bounded_block)
        def invalid(uc,k,addr,n,v,_):issue.append((k,hex(addr),n,hex(uc.reg_read(a.UC_ARM64_REG_PC))));return False
        c.hook_add(u.UC_HOOK_MEM_INVALID,invalid);c.hook_add(u.UC_HOOK_CODE,at,begin=rt,end=rt)
        c.hook_add(u.UC_HOOK_CODE,at,begin=stop_at,end=stop_at)
        for pc in entries:c.hook_add(u.UC_HOOK_CODE,at,begin=pc,end=pc)
        for pc in code:c.hook_add(u.UC_HOOK_CODE,at,begin=pc,end=pc)
        def go(pc):
            try:c.emu_start(pc,done,count=1000000,timeout=4_000_000)
            except u.UcError as e:raise ValueError(str((case,issue,hex(c.reg_read(a.UC_ARM64_REG_PC)),str(e)))) from e
            got=c.reg_read(a.UC_ARM64_REG_PC);need(got in (done,rt,stop_at),'unexpected native CPU exit '+hex(got));return got
        c.reg_write(regs[30],done)
        if tree is not None:
            if admitted_os_tree is None:
                c.reg_write(regs[0],tree_at);c.reg_write(regs[1],len(tree))
                need(go(symbol(m,'_SecureDTInit'))==done,'native SecureDTInit failed')
            else:
                ba_at=tree_at+0x10000;ba=bytearray(0x480);top=ramdisk_end(tree)+0x14000
                struct.pack_into('<HH4x4Q',ba,0,2,2,0xfffffff004000000,0x900000000,6<<30,top)
                struct.pack_into('<6Q',ba,0x28,0xfc800000,0,5088,1272,2800,32)
                struct.pack_into('<QI',ba,0x60,tree_at,len(tree));cmd=b'debug=0x8 rd=md0 cpus=1 bootcpu=0 -v'
                ba[0x6c:0x6c+len(cmd)]=cmd;struct.pack_into('<Q',ba,0x478,6<<30)
                c.mem_map(ba_at,0x4000);c.mem_write(ba_at,bytes(ba))
                c.reg_write(regs[0],0);c.reg_write(regs[1],ba_at)
                need(go(symbol(m,'_PE_init_platform'))==done,'native PE_init_platform failed')
                c.reg_write(regs[30],done)
                need(go(symbol(m,'_ml_parse_cpu_topology'))==done and get(count_addr,'I')==1,
                     'native CPU topology failed to derive one CPU')

            c.reg_write(regs[30],done)
        receipt=symbol(m,'_plq110_irq_receipt');endpc=go(symbol(m,'_gic_v3_irq_cpu_init'));phase=get(receipt+8)
        init=dict(phase=phase,reason=get(receipt+16),detail=get(receipt+24),writes=list(writes),
                  waker_reads=reads['R',0x14],read_registers=len(reads),ppi27_enabled=bool(mm['R',0x10100]&MASK))
        if phase==3:
            need(endpc==done and get(cpu+0xd8)==symbol(m,'_gic_irq_handler') and sy['EN']==1 and
                 c.reg_read(a.UC_ARM64_REG_PSTATE)&0x80,'real handler registration or masked boundary failed')
            c.reg_write(regs[30],done);endpc=go(get(cpu+0xd8))
            if endpc==rt:
                # Exercise only the actual EOI/counter continuation under the
                # stated condition that the full scheduler/timer callback returned.
                lr=c.reg_read(regs[30]);need(struct.unpack('<I',c.mem_read(lr,4))[0]&~31==0xd518cc20,
                                            'callback return no longer leads to EOI')
                go(lr)
        return dict(cpu_count=get(count_addr,'I'),topology_from_native_xnu=admitted_os_tree is not None,tree_input_va=hex(tree_at) if tree is not None else None,native_tree_calls=tree_calls,modeled_map_arguments=[(hex(p),hex(n)) for p,n in maps],
                    init=init,final_phase=get(receipt+8),final_reason=get(receipt+16),actions=actions,
                    conditional_callback_return=after_rt,timer_count=get(receipt+64),all_writes=writes,
                    complete_scheduler_executed=False,guest_firmware_or_device_access=False)
    if tree is not None:
        result=once('normal')
        need(result['modeled_map_arguments']==[('0x16000000','0x10000'),('0x16080000','0x200000')] and
             result['final_phase']==5 and result['init']['phase']==3 and result['final_reason']==0,'DT dispatch changed')
        return result
    names=('normal','live-efi','no-token','foreign-spi','foreign-espi','foreign-local','lpis','wrong-group',
           'stuck-waker','future-cval','hppir-foreign','unexpected-iar')
    results={case:once(case) for case in names}
    expected={'normal':0,'live-efi':1,'no-token':1,'foreign-spi':7,'foreign-espi':8,'foreign-local':6,
             'lpis':5,'wrong-group':6,'stuck-waker':11,'future-cval':0,'hppir-foreign':15,'unexpected-iar':16}
    for case,reason in expected.items():need(results[case]['final_reason']==reason,'unexpected stop for '+case)
    need(results['normal']['actions']==['MRS HP','MRS IAR','entered real rtclock_intr','EOI 27'] and
         results['normal']['timer_count']==1 and results['normal']['final_phase']==5 and
         results['stuck-waker']['init']['waker_reads']==65538 and
         results['hppir-foreign']['actions']==['MRS HP'] and
         results['unexpected-iar']['actions']==['MRS HP','MRS IAR'] and
         not any(tuple(v[:2])==('SYS','TV') for v in results['future-cval']['all_writes'])
         and all(not results[q]['all_writes'] for q in ('live-efi','no-token','foreign-spi','foreign-espi',
                                                      'foreign-local','lpis','wrong-group')),
         'positive/negative GIC ownership contracts changed')
    return results

if __name__=='__main__':
    import argparse,json,os
    from pathlib import Path
    from verify import MachO
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('kernel',type=Path)
    f=p.parse_args().kernel;need(0<f.stat().st_size<48<<20 and not f.is_symlink(),'invalid OS kernel')
    m=MachO(f);print(json.dumps(dict(kernel=sha(m.data),review=review(m),cases=scenarios(m)),indent=2))
