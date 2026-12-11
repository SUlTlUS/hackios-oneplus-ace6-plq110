"""Fixed host checks for the PLQ110 post-EBS read-only timer and PSCI reset."""
import struct
from cp20_exception_state import need,symbol,sha
from irq_replay import segments

def verify(m):
    import unicorn as u
    from unicorn import arm64_const as a
    base,body=m.body('_plq110_os_reset_after_display')
    words=struct.unpack('<'+'I'*(len(body)//4),body)
    wfi=[base+i*4 for i,w in enumerate(words) if w==0xd503207f]
    smc=[base+i*4 for i,w in enumerate(words) if w==0xd4000003]
    # The shared normal-boot checker deliberately rejects every SMC. This
    # separate verifier admits only the three linked instructions, checks their
    # runtime service numbers/arguments, and permits no calls outside this body.
    for i,w in enumerate(words):
        if w>>26&31==5:
            imm=w&0x3ffffff;imm-=1<<26 if imm&1<<25 else 0
            need(w>>26!=0x25 and 0<=i+imm<len(words),'external direct branch or linked call in terminal')
        need(w&0xfffffc1f not in (0xd61f0000,0xd63f0000,0xd65f0000),'indirect branch in terminal')
        if w&0xffe00000==0xd4000000:need(w==0xd4000003,'unreviewed exception instruction')
    need(len(wfi)==1 and len(smc)==3,'incorrect fixed PSCI sites or park loop')
    def case(name):
        c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
        c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL);areas=list(segments(m))
        lo=min(t[0] for t in areas);end=max(t[0]+t[1] for t in areas);c.mem_map(lo,end-lo)
        for va,_,off,n in areas:
            if n:c.mem_write(va,m.data[off:off+n])
        c.reg_write(a.UC_ARM64_REG_PSTATE,0x3c4);c.reg_write(a.UC_ARM64_REG_SP,symbol(m,'_intstack_top'))
        slot=symbol(m,'_loader_stub_slot');r=symbol(m,'_plq110_reset_receipt')
        for j,x in enumerate((0xc4800100 if name=='live-efi' else 0,
                        0 if name=='no-token' else 0x3153424536514c50,0x18fc000000)):
            c.mem_write(slot+(1+j)*8,struct.pack('<Q',x))
        if name=='already-attempted':c.mem_write(r+8,struct.pack('<Q',3));c.mem_write(r+56,struct.pack('<Q',1))
        regs=[getattr(a,'UC_ARM64_REG_X'+str(i)) for i in range(31)]
        services=[];timer=0;tick=0;stopped=None;delta=1920000
        if name=='unaligned-count':delta=19199993
        if name=='clock-backwards':delta=-1
        # Every store must stay inside the nine-word receipt or the current
        # subroutine's ordinary RAM stack. No MMIO is mapped anywhere.
        sp=c.reg_read(a.UC_ARM64_REG_SP)
        def store(uc,kind,at,n,val,_):
            need((r<=at and at+n<=r+72) or (sp-512<=at and at+n<=sp),'write outside owned reset RAM')
        c.hook_add(u.UC_HOOK_MEM_WRITE,store)
        if name=='wrap-around':tick=(1<<64)-30000000
        def sysread(nm,reg):
            nonlocal tick,timer
            if nm=='MPIDR':v=0x80000001 if name=='other-core' else 0x80000000
            elif nm=='FREQ':v=24000000 if name=='wrong-clock' else 19200000
            else:
                timer+=1
                tick=(tick+(0 if name=='clock-stalled' else (40000000 if name=='clock-jump' else delta)))&((1<<64)-1)
                v=tick
            if reg<31:c.reg_write(regs[reg],v)
        def hook(uc,pc,size,_):
            nonlocal stopped
            need(uc.reg_read(a.UC_ARM64_REG_PSTATE)&0xc0==0xc0,'unmasked IRQ/FIQ')
            w=words[(pc-base)//4]
            if pc==wfi[0]:stopped='terminal WFI';uc.emu_stop();return
            if pc in smc:
                x=[uc.reg_read(regs[i]) for i in range(8)]
                need(x[2:]==[0]*6 and ((pc==smc[0] and x[:2]==[0x84000000,0]) or
                     (pc==smc[1] and x[:2]==[0x8400000a,0x84000009]) or
                     (pc==smc[2] and x[:2]==[0x84000009,0])),'unexpected SMCCC call or register')
                services.append(hex(x[0]))
                if x[0]==0x84000000:v=2 if name=='old-psci' else 0x10001
                elif x[0]==0x8400000a:v=0xffffffff if name=='unsupported' else 0
                else:
                    need(services.count('0x84000009')==1 and len(services)==3,'unqualified reset')
                    if name=='accepted':stopped='modeled non-returning reset';uc.emu_stop();return
                    v=0xffffffff
                uc.reg_write(regs[0],v);uc.reg_write(a.UC_ARM64_REG_PC,pc+4);return
            if w&0xfff00000==0xd5300000:
                k=(w>>19&3,w>>16&7,w>>12&15,w>>8&15,w>>5&7)
                nm={(3,0,0,0,5):'MPIDR',(3,3,14,0,0):'FREQ',(3,3,14,0,2):'COUNTER'}.get(k)
                need(nm,'unexpected MRS '+str(k));sysread(nm,w&31);uc.reg_write(a.UC_ARM64_REG_PC,pc+4)
        for i,w in enumerate(words):
            if w in (0xd4000003,0xd503207f) or w&0xfff00000==0xd5300000:
                pc=base+4*i;c.hook_add(u.UC_HOOK_CODE,hook,begin=pc,end=pc)
        def block(uc,pc,n,_):need(base<=pc<base+len(body),'escaped reset routine')
        c.hook_add(u.UC_HOOK_BLOCK,block)
        c.emu_start(base,0,count=5000000,timeout=7_000_000)
        v=struct.unpack('<9Q',c.mem_read(r,72))
        need(stopped is not None,'no reset boundary')
        return dict(stage=v[1],elapsed_ticks=v[6],reset_attempts=v[7],services=services,
                    counter_reads=timer,terminal=stopped,firmware_modeled=True)
    cases={s:case(s) for s in ('accepted','reset-returned','wrap-around','already-attempted','live-efi','no-token',
                               'other-core','wrong-clock','old-psci','unsupported','clock-jump','clock-stalled','clock-backwards','unaligned-count')}
    for n in ('accepted','reset-returned','wrap-around'):
        x=cases[n];need(x['elapsed_ticks']==75*19200000 and x['reset_attempts']==1 and
                        x['services']==['0x84000000','0x8400000a','0x84000009'],'bad hold/reset case '+n)
    need(75*19200000 < cases['unaligned-count']['elapsed_ticks'] < 76*19200000 and
         cases['unaligned-count']['reset_attempts']==1 and cases['clock-backwards']['stage']==0x84,
         'nonintegral clock interval / backwards clock failed')
    need(cases['accepted']['stage']==3 and cases['reset-returned']['stage']==cases['wrap-around']['stage']==4,
         'returned path repeated or lost the reset')
    need(cases['already-attempted']['services']==[] and cases['already-attempted']['reset_attempts']==1 and
         all(not cases[k]['services'] for k in ('live-efi','no-token','other-core','wrong-clock')) and
         cases['old-psci']['stage']==0x82 and cases['unsupported']['stage']==0x83 and
         cases['clock-stalled']['stage']==cases['clock-jump']['stage']==0x84 and
         all('0x84000009' not in cases[k]['services'] for k in
             ('live-efi','no-token','other-core','wrong-clock','old-psci','unsupported','clock-stalled','clock-jump','clock-backwards')),
         'unsafe reset on a failed prerequisite')
    return dict(entry=hex(base),receipt=hex(symbol(m,'_plq110_reset_receipt')),function_sha256=sha(body),
                guest_smc_sites=[hex(x) for x in smc],wait_seconds=75,zero_mmio_or_efi_writes=True,cases=cases)

if __name__=='__main__':
    from pathlib import Path
    import argparse,json,os
    from verify import MachO
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('kernel',type=Path)
    f=p.parse_args().kernel;need(0<f.stat().st_size<48<<20,'unqualified kernel')
    print(json.dumps(verify(MachO(f)),indent=2))
