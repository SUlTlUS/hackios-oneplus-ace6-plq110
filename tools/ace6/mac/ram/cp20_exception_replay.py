"""Fixed, offline EL1 exception check for the PLQ110 CP20 diagnostic.

There is no interface for an exception address, syndrome, payload, or external
target. The hardware event itself is not generated: one architectural external
abort entry is modeled at the real CP20 instruction which reads the EFI slot.
"""
import argparse
import bisect
from collections import Counter
import json
import os
from pathlib import Path
import struct

from cp20_exception_state import (CUT,Frozen,KERNEL,LOAD,LOW,PAGE,POINT,VECTOR,actual_kernel,
                                  capture,limited,need,sha,symbol)
from irq_replay import PA,VP

class Boundary(Exception):
    pass


class FixedEL1:
    def __init__(self,frame,*,omit_handler_stack=False):
        import unicorn as u
        from unicorn import arm64_const as a
        need(u.__version__=="2.1.4","unreviewed CPU emulator")
        self.f,self.u,self.a=frame,u,a
        self.c=c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX);c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
        s=self.f.s
        self.reg=lambda n:getattr(a,"UC_ARM64_REG_"+n)
        self.g=lambda n:c.reg_read(self.reg(n))
        self.w=lambda n,v:c.reg_write(self.reg(n),v)
        self.live={k:int(v,16) for k,v in s['registers'].items()}
        p=self.live["PSTATE"];self.w("PSTATE",p)
        for i,v in enumerate(s["gpr"]):self.w("X"+str(i),int(v,16))
        for i,v in enumerate(s["simd"]):self.w("Q"+str(i),int(v,16))
        for reg in ("SP_EL1","TPIDR_EL1","TPIDRRO_EL0","TPIDR_EL0","CPACR_EL1","MAIR_EL1","FPCR","FPSR"):
            self.w(reg,self.live[reg])
        self.w("SP",self.live["SP"])
        for k,v in (((3,0,2,0,0),s['ttbr0']),((3,0,2,0,1),s['ttbr1']),((3,0,2,0,2),s['tcr']),
                    ((3,0,1,0,0),s['system']['SCTLR']),((3,0,12,0,0),s['system']['VBAR']),
                    ((3,0,7,4,0),s['system']['PAR']),((3,0,13,0,1),s['system']['CONTEXTIDR'])):
            c.cpr_write(*k,int(v,16))
        self.pages=set();self.pcs={};self.trace=[];self.counts=Counter();self.stores=Counter();self.system=[]
        self.pc=POINT;self.phase='normal';self.blocker=None;self.n=0;self.eframe=None;self.saved={};self.primary=[]
        self.omit=((self.live["SP_EL1"]-1)&-PAGE) if omit_handler_stack else None
        self.names={};self.ranges=[]
        for name in ('_loader_jump','_loader_return','el1_sp0_synchronous_vector_long','fleh_dispatch64',
                     '_fleh_synchronous','fleh_invalid_stack','_sleh_invalid_stack','_sleh_synchronous',
                     '_panic_with_thread_kernel_state','_loader_fault_log','_panic','_panic_trap_to_debugger',
                     '_panic_spin_forever','_DebuggerTrapWithState','_DebuggerCall','_kdp_machine_reboot_type',
                     '_gic_v3_irq_quiesce','_gic_v3_irq_cpu_init','_kernel_debug_string_early','_loader_checkpoint',
                     '_PEHaltRestart','_psci_smp_stop_others','_loader_panic_sync_ufs','_loader_log_line'):
            if name in frame.m.syms:self.names[symbol(frame.m,name)]=name
        c.hook_add(u.UC_HOOK_MEM_UNMAPPED,self.map_page)
        c.hook_add(u.UC_HOOK_CODE,self.code)
        c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)
        c.hook_add(u.UC_HOOK_INTR,self.intr)

    def name(self,pc):
        m=self.f.m;i=bisect.bisect_right(m.starts,pc)-1
        if i<0:return 'outside kernel'
        return '|'.join(sorted(m.by_addr.get(m.starts[i],['unlabeled'])))+'+'+hex(pc-m.starts[i])

    def stop(self,why,**details):
        self.blocker=dict(reason=why,pc=hex(self.pc),function=self.name(self.pc),**details)
        raise Boundary(why)

    def actual(self,va,kind):
        try:p,w,x=self.f.walk(va)
        except (KeyError,ValueError) as e:self.stop(str(e),va=hex(va),kind=kind)
        if not (p==va-VP+PA and (kind!='write' or w) and (kind!='fetch' or x)):
            self.stop("access lacks a matching owned static mapping",va=hex(va),pa=hex(p),kind=kind)
        return p,w,x

    def map_page(self,c,k,addr,n,val,_):
        u=self.u;kind={u.UC_MEM_READ_UNMAPPED:'read',u.UC_MEM_WRITE_UNMAPPED:'write',u.UC_MEM_FETCH_UNMAPPED:'fetch'}[k]
        self.actual(addr,kind)
        page=addr&-PAGE
        if page==self.omit:self.stop("required exception stack page deliberately absent",va=hex(addr),kind=kind)
        if page in self.pages:self.stop("repeated host backing request",va=hex(addr))
        try:data=self.f.data(page)
        except (ValueError,KeyError) as e:self.stop("no verified static RAM backing: "+str(e),va=hex(page))
        phys,w,x=self.actual(page,kind)
        c.mem_map(page,PAGE,u.UC_PROT_READ|(u.UC_PROT_WRITE if w else 0)|(u.UC_PROT_EXEC if x else 0))
        c.mem_write(page,data);self.pages.add(page)
        return True

    def access(self,c,k,addr,n,val,_):
        kind='write' if k==self.u.UC_MEM_WRITE else 'read'
        self.counts[kind]+=1
        for p in {addr,addr+n-1}:self.actual(p,kind)
        if kind=='write':self.stores[addr&-PAGE]+=1

    def intr(self,c,no,_):
        self.stop("reported CPU exception outside the one fixed architectural fixture",number=no)

    def code(self,c,pc,size,_):
        self.n+=1;self.pc=pc;self.actual(pc,"fetch")
        if pc in self.names:
            name=self.names[pc]
            if len(self.trace)<90:self.trace.append(name)
            if name in ('_gic_v3_irq_cpu_init','_PEHaltRestart','_psci_smp_stop_others'):
                self.stop("unqualified platform operation",destination=name)
            if name in ('_sleh_invalid_stack','_sleh_synchronous','_panic_with_thread_kernel_state'):
                if self.eframe is None:
                    addr=self.g('X0');self.eframe=hex(addr)
                    # Offsets from the linked fleh_dispatch64 STR instructions.
                    for field,delta,width in (('sp',0x100,8),('elr',0x108,8),('spsr',0x110,4),
                                              ('far',0x118,8),('esr',0x120,8)):
                        self.actual(addr+delta,'read')
                        self.saved[field]=hex(int.from_bytes(c.mem_read(addr+delta,width),'little'))
            if self.phase=='exception' and name=='_loader_jump':
                self.stop("exception path reached kernel return helper",reason_arg=hex(self.g('X0')),code_arg=hex(self.g('X1')))
        if pc not in self.pcs:
            w,=struct.unpack("<I",bytes(c.mem_read(pc,4)));self.pcs[pc]=w
        w=self.pcs[pc]
        if self.phase=='exception' and len(self.primary)<8:self.primary.append(hex(pc))
        if not self.g("PSTATE")&0x80:self.stop("unexpected unmasking of IRQ")
        if w&0xffe00000==0xd4000000:
            self.stop("next instruction requires a new architectural exception",opcode=hex(w))
        if w&0xffffffe0 in (0xd5031000,0xd5031020) or w in (0xd503205f,0xd503207f,0xd503209f,0xd50320bf):
            self.stop("next instruction waits or signals an event",opcode=hex(w))
        if w&0xffd00000==0xd5100000:
            key=(w>>19&3,w>>16&7,w>>12&15,w>>8&15,w>>5&7);rd=bool(w&1<<21)
            names={(3,0,5,2,0):'ESR',(3,0,6,0,0):'FAR',(3,0,4,0,0):'SPSR',(3,0,4,0,1):'ELR',
                   (3,0,4,1,0):'SP_EL0',(3,0,13,0,4):'TPIDR_EL1',(3,3,4,4,0):'FPCR',(3,3,4,4,1):'FPSR',
                   (3,3,4,2,1):'DAIF',(3,3,13,0,3):'TPIDRRO_EL0',(3,3,13,0,2):'TPIDR_EL0',(3,0,4,2,0):'SPSel'}
            reg=names.get(key)
            if reg=='DAIF' and not rd:
                value=(self.g('X'+str(w&31)) if w&31!=31 else 0)&0x3c0
                if value != self.g('PSTATE')&0x3c0 or not value&0x80:
                    self.stop("next DAIF write changes the active exception masks",proposed=hex(value))
            if not reg or (not rd and reg not in ('DAIF','SP_EL0','FAR','ELR','SPSR','FPCR','FPSR')):
                self.stop("system-register operation lacks a scoped state contract",register=str(key),read=rd,opcode=hex(w))
            if len(self.system)<96:self.system.append((hex(pc),'read' if rd else 'write',reg))
        elif w>>24==0xd5:
            if w not in (0xd503201f,0xd50041bf,0xd50040bf,0xd5033bbf,0xd5033f9f,0xd5033fdf,0xd5034fdf,
                         0xd50343df,0xd50347df,0xd5034bdf,0xd50339bf,0xd5033abf):
                self.stop("unreviewed system instruction",opcode=hex(w))

    def run(self,pc,until,count):
        try:self.c.emu_start(pc,until,count=count,timeout=5_000_000)
        except Boundary:pass
        except self.u.UcError as e:
            if self.blocker is None:self.blocker={'reason':str(e),'pc':hex(self.pc),'function':self.name(self.pc)}
        return self.g('PC')

    def control(self):
        c=self.c;s=self.f.s
        need(self.run(POINT,LOAD,3)==LOAD and self.blocker is None,"CP20 preparation did not match")
        addr=self.g('X8')+8
        slot=symbol(self.f.m,'_loader_stub_slot')+8
        need(addr==slot and self.actual(addr,'read')[0]==slot-VP+PA,"changed loader slot operand")
        self.slot=slot
        need(self.g('SP')==self.live['SP'] and self.g('SP_EL1')==self.live['SP_EL1'],"changed stack banks")

    def exception(self):
        self.control();c=self.c
        # Fixed modeled result of a synchronous external abort on the slot read.
        # No fault-triggering operation, writable target, or caller-supplied PC.
        oldp=self.g("PSTATE");oldsp=self.g("SP");exsp=self.g("SP_EL1")
        need(oldp&15==4 and CUT==0x96000010 and self.g('PC')==LOAD,"bad synchronous fixture")
        self.w('PSTATE',(oldp&~15)|5|0x3c0)
        self.w('SP_EL0',oldsp);self.w('SP_EL1',exsp);self.w('SP',exsp)
        for k,val in (((3,0,4,0,0),oldp),((3,0,4,0,1),LOAD),((3,0,5,2,0),CUT),((3,0,6,0,0),self.slot)):
            c.cpr_write(*k,val)
        need(self.g("SP")==exsp and self.g("SP_EL0")==oldsp,"exception stack activation failed")
        self.phase='exception'
        self.run(VECTOR,0,140000)
        if self.blocker is None:self.blocker={'reason':'instruction/time budget','pc':hex(self.g("PC"))}
        return dict(architectural_entry_modeled=True,actual_device_exception=False,esr=hex(CUT),elr=hex(LOAD),
                    far=hex(self.slot),interrupted_sp=hex(oldsp),handler_sp=hex(exsp),spsr=hex(oldp),
                    first_vector_fetch=hex(VECTOR),first_fetches=self.primary,trace=self.trace,system=self.system,
                    accesses=dict(self.counts),first_write_page=(hex(next(iter(self.stores))) if self.stores else None),
                    saved_frame=self.eframe,saved_values=self.saved,steps=self.n,mapped_pages=len(self.pages),blocker=self.blocker,
                    external_io=False,efi_return_executed=False)

    def normal(self):
        self.control()
        need(self.run(LOAD,LOAD+4,1)==LOAD+4 and self.blocker is None,"real slot read failed")
        val=self.g('X0');need(val==0xc4800100,"wrong fixed stub")
        return dict(pc=hex(LOAD),kva=hex(self.slot),pa=hex(self.actual(self.slot,'read')[0]),
                    slot=hex(val),instructions=self.n,external_io=False)


def evaluate(directory):
    m=actual_kernel();s=Frozen(m,Path(directory))
    ok=FixedEL1(s).normal()
    test=FixedEL1(s).exception()
    missing=FixedEL1(s,omit_handler_stack=True).exception()
    thread=int(s.s['registers']['TPIDR_EL1'],16)
    def u64(addr):return struct.unpack_from('<Q',s.data(addr),addr%PAGE)[0]
    kstack=u64(thread+0x150);cpu=u64(thread+0x1c8);intstack=u64(cpu+0x18)
    need(kstack==0 and test['saved_values']==dict(sp=test['interrupted_sp'],elr=test['elr'],
         spsr=test['spsr'],far=test['far'],esr=test['esr']) and
         test['trace'][-4:]==['_panic_with_thread_kernel_state','_loader_fault_log','_panic','_panic_trap_to_debugger']
         and test['blocker']['pc']=='0xfffffff007ce6664' and test['blocker']['opcode']=='0xd50b7423',
         'fixed failure path or preserved architecture differs')
    need(test['first_fetches'][:2]==[hex(VECTOR),'0xfffffff00753f000'] and
         missing['blocker']['reason']=='required exception stack page deliberately absent',
         'actual linked vector or negative stack control differs')
    return dict(kernel=s.s['kernel'],normal=ok,synchronous=test,missing_stack=missing,
                installed=s.s['vector_install'],subsequent_vbar_writes=s.s['msr_vbar_after'],
                early_thread=dict(va=hex(thread),kernel_stack_top=hex(kstack),cpu_data=hex(cpu),interrupt_top=hex(intstack)),
                first_unaudited_panic_instruction='DC ZVA,X3 in bzero; the monitor stops before its execution',
                panic_events_covered='Only a host-modeled synchronous external abort on the first in-RAM stub-slot read',
                early_low_vector_link_va=hex(LOW),irq_masked_through_observed_prefix=True,
                normal_followed_only_through_slot_read=True,firmware_exception_return_proven=False,
                persist_or_reset_observed=False,device_boot_authorized=False)


if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('capture',type=Path)
    print(json.dumps(evaluate(p.parse_args().capture),indent=2))
