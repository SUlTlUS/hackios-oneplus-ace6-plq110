"""Replay the real clock/cache functions in two linked XNU images, on host RAM only.

Hardware register reads are explicitly supplied by the caller. No guest functions
are stubbed. No firmware is executed. The emergency branch uses an injected live
cache selection as its input and stops at the entry address of the return stub.
"""
import argparse
import json
from pathlib import Path
import struct

from irq_replay import PIN, PA, VP, U64, STUB, require, segments, symbol
from verify import MachO, RET

SCRATCH, END = 0x46001000,0x46002000
GEOMETRY = "_plq110_clock_geometry"
RESTORE = "_plq110_clock_restore_selector"
WFE_INIT = "_wfe_timeout_init"
CSEL, CCS, MMFR2, CNTK, MPIDR, CLIDR = ("CSSELR_EL1","CCSIDR_EL1","ID_AA64MMFR2_EL1",
                                         "CNTKCTL_EL1","MPIDR_EL1","CLIDR_EL1")
OBSERVED = {MMFR2: 0x1221011112101011, CNTK:0, CSEL:2, MPIDR:0x80000000, CLIDR:0x2000023}
CCSIDR = {0:0xff0000001a,1:0x1ff0000001a,2:0x3fff0000005a}
SYS = {(3,2,0,0,0):CSEL, (3,1,0,0,0):CCS, (3,0,0,7,2):MMFR2, (3,0,14,1,0):CNTK,
       (3,0,0,0,5):MPIDR,(3,1,0,0,1):CLIDR}
NATIVE = {(3,0,2,0,2):"TCR_EL1", (3,0,2,0,0):"TTBR0_EL1",(3,3,14,3,1):"CNTV_CTL_EL0"}
EVENTS = {0xd503205f:"WFE",0xd503207f:"WFI",0xd503209f:"SEV",0xd50320bf:"SEVL"}
NORMAL = ("_do_cacheid","_ml_get_topology_info","_ml_get_cpu_number_local","_machine_read_clidr",
          "_machine_read_ccsidr","_machine_write_csselr","_kprintf")
RETURN = ("_loader_checkpoint","_loader_jump","_loader_jump.cold.1","_gic_v3_irq_quiesce")


class Guest:
    def __init__(self, m):
        import unicorn as u
        from unicorn import arm64_const as arm
        require(u.__version__ == "2.1.4","unreviewed Unicorn version")
        self.m,self.arm = m,arm
        c=self.cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        c.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
        c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
        rss=list(segments(m))
        lo,hi=min(t[0] for t in rss),max(t[0]+t[1] for t in rss)
        require(0 < hi-lo < (48<<20),"excessive XNU mapping")
        for va,size,off,n in rss:
            c.mem_map(va,size)
            if n:c.mem_write(va,m.data[off:off+n])
        c.mem_map(SCRATCH,8192)
        c.mem_map(STUB&~4095,4096)
        c.reg_write(arm.UC_ARM64_REG_PSTATE,0x3c5)
        c.cpr_write(3,0,2,0,2,0x22a51a251a)
        c.reg_write(arm.UC_ARM64_REG_SP,symbol(m,"_intstack_top"))
        self.x=[getattr(arm,f"UC_ARM64_REG_X{i}") for i in range(31)]
        self.registers=dict(OBSERVED)
        self.ids=dict(CCSIDR)
        self.ranges=[]
        self.entry={}
        self.ops={}
        self.allowed=frozenset()
        for n in dict.fromkeys((*NORMAL,*RETURN,WFE_INIT,GEOMETRY,RESTORE)):
            if n not in m.syms:continue
            a,b=m.body(n)
            self.entry[a]=n
            self.ranges.append((a,a+len(b),n))
            for j,(op,) in enumerate(struct.iter_unpack("<I",b)):self.ops[a+4*j]=op
        self.trace=[]
        self.visits=[]
        self.steps=0
        c.hook_add(u.UC_HOOK_CODE,self.step)

    def step(self,c,pc,size,_):
        loc=next((n for a,b,n in self.ranges if a<=pc<b),None)
        require(loc in self.allowed and size == 4, f"guest escaped the reviewed code at {pc:#x} ({loc})")
        require(c.reg_read(self.arm.UC_ARM64_REG_PSTATE)&0x80, "IRQ unmasked")
        if pc in self.entry:self.visits.append(self.entry[pc])
        self.steps+=1
        op=self.ops[pc]
        require(op not in EVENTS and (op&0xffffffe0) not in (0xd5031000,0xd5031020),
                "wait or event instruction at "+hex(pc))
        if (op&0xffd00000) != 0xd5100000:return
        key=tuple((op>>i)&k for i,k in ((19,3),(16,7),(12,15),(8,15),(5,7)))
        rd=bool(op&1<<21)
        x=op&31
        name=SYS.get(key)
        if name is None:
            require(key in NATIVE and loc in RETURN,"unexpected system register at "+hex(pc))
            value = None if rd else (c.reg_read(self.x[x]) if x<31 else 0)
            require(NATIVE[key]!="CNTV_CTL_EL0" or (not rd and value==2), "return must mask the virtual timer")
            self.trace.append((NATIVE[key],"native-read" if rd else "native-write",value))
            return
        if rd:
            value=self.ids[self.registers[CSEL]] if name==CCS else self.registers[name]
            if x!=31:c.reg_write(self.x[x],value)
        else:
            require(name in (CNTK,CSEL),"unexpected write to query register")
            value=c.reg_read(self.x[x]) if x!=31 else 0
            self.registers[name]=value
        self.trace.append((name,"read" if rd else "write",value))
        c.reg_write(self.arm.UC_ARM64_REG_PC,pc+4)

    def call(self,name,targets=(),until=END):
        self.allowed=frozenset((name,*targets))
        c=self.cpu
        c.reg_write(self.x[30],END)
        c.emu_start(symbol(self.m,name),until,timeout=2000000,count=16000)
        require(c.reg_read(self.arm.UC_ARM64_REG_PC)==until, "missed bounded return from "+name)

    def put(self,name,fmt,*values,off=0):
        self.cpu.mem_write(symbol(self.m,name)+off,struct.pack("<"+fmt,*values))

    def get(self,name,fmt):
        return struct.unpack("<"+fmt,bytes(self.cpu.mem_read(symbol(self.m,name),struct.calcsize(fmt))))[0]

    def geometry(self,sel):
        self.trace.clear()
        self.cpu.mem_write(SCRATCH,bytes(16))
        self.cpu.reg_write(self.x[0],sel)
        self.cpu.reg_write(self.x[1],SCRATCH)
        self.call(GEOMETRY,(RESTORE,))
        success=self.cpu.reg_read(self.x[0])
        vals=list(struct.unpack("<4I",bytes(self.cpu.mem_read(SCRATCH,16))))
        return success,vals,list(self.trace)


def event_case(guest,initial):
    guest.registers[CNTK]=initial
    guest.put("_arm64_eventi","I",4)
    # In this build user_timebase_type's two globals are dec_clock_rate_hz @0x10
    # and timebase_frequency_hz @0x48. Firmware counter frequency is 19.2 MHz.
    guest.put("_gPEClockFrequencyInfo","Q",19_200_000,off=0x10)
    guest.put("_gPEClockFrequencyInfo","Q",24_000_000,off=0x48)
    guest.trace.clear()
    start=guest.steps
    guest.call(WFE_INIT)
    return {"initial":initial,"final":guest.registers[CNTK],"tools_supplied_register_accesses":list(guest.trace),
            "instructions":guest.steps-start}


def cache_prefix(m, page_shift):
    """Run to the first kprintf, without calling or replacing the logger."""
    g=Guest(m)
    # Synthetic one-CPU topology, captured Aff0=0, one CPU of cluster type 0.
    # Data is in ordinary guest RAM. No function, code byte or branch is replaced.
    cpus=SCRATCH+0x200
    g.put("_topology_info","I",1,off=4)
    g.put("_topology_info","I",0,off=8)
    g.put("_topology_info","Q",cpus,off=0x18)
    g.cpu.mem_write(cpus,bytes(128))
    require(page_shift in (0,12,14),"unexpected cache ordering fixture")
    g.put("_PAGE_SHIFT_CONST","I",page_shift)
    # The diagnostic image reaches its first logging call after marking c_valid.
    # The reference image first prints cache colors before checking L1I.
    g.call("_do_cacheid",(*NORMAL,GEOMETRY,RESTORE),until=symbol(m,"_kprintf"))
    ptr=g.get("_cpuid_cache_info_boot_cpu","Q")
    require(ptr==symbol(m,"_cpuid_cache_info"),"boot cluster cache pointer")
    vals=struct.unpack("<12I",bytes(g.cpu.mem_read(ptr,48)))
    return g, vals


def cache_fields(m, page_shift):
    g,vals=cache_prefix(m,page_shift)
    expected=(1,0,131072,0,65536,0,4,64,12,12582912,12582912,65536)
    require(vals==expected and g.get("_vm_cache_geometry_colors","I")==1048576 >> page_shift, "linked cache_info fields differ: "+str(vals))
    require(g.registers[CSEL]==2 and g.get("_plq110_clock_csselr_live","I")==0, "selector leaked")
    require([v for n,o,v in g.trace if (n,o)==(CSEL,"write")]==[0,2,1,2,2,2], "unexpected selection sequence")
    return {"input":"synthetic single-CPU topology in RAM, captured CLIDR/CCSIDR/MPIDR",
            "stop":"first kprintf entry after c_valid","after_kprintf_executed":False,"instructions":g.steps,
            "page_shift_fixture":page_shift,"c_isize":vals[2],"c_dsize":vals[4],"c_linesz":vals[7],"c_assoc":vals[8],"c_l2size":vals[9],
            "cache_colors":g.get("_vm_cache_geometry_colors","I"),"selector":g.registers[CSEL],
            "selector_writes":[v for n,o,v in g.trace if (n,o)==(CSEL,"write")]}


def emergency(m,n=16):
    g=Guest(m)
    require(g.get("_gicd_base","Q")==g.get("_gicr_base","Q")==0,"GIC initialized at test setup")
    # Run the real selector-save path and stop just after its first MSR CSSELR.
    # Only the choice to dispatch a checkpoint at that instruction is synthetic.
    a,body=m.body(GEOMETRY)
    changes=[a+4*j+4 for j,(op,) in enumerate(struct.iter_unpack("<I",body))
             if (op&~31)==0xd51a0000]
    require(len(changes)==1,"expected one transient selection")
    g.cpu.reg_write(g.x[0],1)
    g.cpu.reg_write(g.x[1],SCRATCH)
    g.call(GEOMETRY,(RESTORE,),until=changes[0])
    require(g.registers[CSEL]==1 and g.get("_plq110_clock_saved_csselr","Q")==2 and
            g.get("_plq110_clock_csselr_live","I")==1,"real interrupted selection was not live")
    g.trace.clear()
    g.visits.clear()
    slot=symbol(m,"_loader_stub_slot")
    require(bytes(g.cpu.mem_read(slot,32))==b"XNULDRST"+bytes(24),"different return header")
    g.cpu.mem_write(slot+8,struct.pack("<3Q",STUB,n,(PA-VP)&U64))
    g.cpu.reg_write(g.x[0],n)
    g.call("_loader_checkpoint",(*RETURN,RESTORE),until=STUB)
    abi=[g.cpu.reg_read(i) for i in g.x[:5]]
    require(abi==[symbol(m,"_loader_log")-VP+PA,0,2,n,0],"incorrect stub ABI")
    require(g.registers[CSEL]==2 and g.get("_plq110_clock_csselr_live","I")==0 and
            g.visits==[*RETURN[:3],RESTORE,RETURN[-1]], "unexpected cleanup or quiesce order")
    require([v for r,o,v in g.trace if (r,o)==(CSEL,"write")]==[2], "selector recovery failed")
    req=dict(zip(("_loader_l1","_loader_l2"),(1,1)))
    tables=[struct.unpack("<512Q",bytes(g.cpu.mem_read(symbol(m,k),4096))) for k in req]
    l1,l2=map(lambda k:symbol(m,k)-VP+PA,req)
    require(all(sum(bool(v) for v in table)==1 for table in tables) and
            g.cpu.reg_read(g.arm.UC_ARM64_REG_TTBR0_EL1)==l1 and
            tables[0][STUB>>30]==l2|3 and tables[1][STUB>>21&511]&0x0000ffffffe00403==(STUB&~0x1fffff)|0x401,
            "return identity map mismatch")
    path=list(g.visits);steps=g.steps
    g.trace.clear()
    g.call(RESTORE)
    require(not g.trace,"inactive cleanup changed hardware")
    return {"real_interrupted_selection":1,"synthetic_checkpoint_dispatch":True,"interrupted_pc":hex(changes[0]),"restored_selection":2,"live_cleared":True,"second_cleanup_has_no_write":True,
            "reason":n,"stub_abi":abi,"branch_trace":path,"instructions":steps,"ttbr0_identity_verified":True,"virtual_timer_masked_by_return":True,
            "firmware_stub_executed":False, "physical_mmio_mapped":False}


def review(m,old):
    import hashlib
    require(hashlib.sha256(old.data).hexdigest()==PIN,"wrong reference")
    require(m.body(WFE_INIT)[1]==struct.pack("<I",RET) and not m.edges(WFE_INIT) and
            m.edges(GEOMETRY)=={RESTORE} and not m.edges(RESTORE) and
            m.edges("_loader_jump.cold.1")=={RESTORE,"_gic_v3_irq_quiesce"} and
            "_gic_v3_irq_quiesce" in old.edges("_loader_jump.cold.1") and RESTORE not in old.syms,
            "unexpected linked profile")
    original,diag=Guest(old),Guest(m)
    kernel_cases=[event_case(diag,i) for i in (0,0x4c,3,0x4fd)]
    old_case=event_case(original,0)
    require(old_case["final"]==0x4c and
            all(r["final"]==r["initial"] and not r["tools_supplied_register_accesses"] and
                r["instructions"]==1 for r in kernel_cases),"timer event counterexample did not reproduce")
    measurements={}
    for sel, expected in {0:[64,4,256,65536],1:[64,4,512,131072],2:[64,12,16384,12582912]}.items():
        success,actual,trace=diag.geometry(sel)
        require(success==1 and actual==expected and
                trace==[(MMFR2,"read",OBSERVED[MMFR2]),(CSEL,"read",2),(CSEL,"write",sel),
                        (CCS,"read",CCSIDR[sel]),(CSEL,"write",2)] and
                diag.get("_plq110_clock_csselr_live","I")==0,"CCIDX=1 run mismatch")
        measurements[str(sel)]=actual
    diag.registers[MMFR2]&=~(15<<20)
    diag.ids[0]=((256-1)<<13)|((4-1)<<3)|2
    ok,vals,trace=diag.geometry(0)
    require(ok==1 and vals==[64,4,256,65536] and diag.registers[CSEL]==2,"legacy cache format")
    diag.registers[MMFR2]|=2<<20
    bad,_,reserved=diag.geometry(0)
    require(bad==0 and len(reserved)==1 and reserved[0][:2]==(MMFR2,"read"),"reserved CCIDX made a selection")
    diag.registers[MMFR2]=OBSERVED[MMFR2]
    diag.ids[0]=(0xffffff<<32)|(0x1fffff<<3)|7
    bad,_,too_big=diag.geometry(0)
    require(bad==0 and diag.registers[CSEL]==2 and too_big[-1]==(CSEL,"write",2) and
            diag.get("_plq110_clock_csselr_live","I")==0,"cache size overflow not rejected after restoring selector")
    ref_cache,ref_fields=cache_prefix(old,12)
    require(ref_fields[2]==ref_fields[4]==256 and ref_fields[9]==768 and
            ref_cache.get("_vm_cache_geometry_colors","I")==0,"old CCIDX counterexample changed")
    counterexample={"stop":"first kprintf after outer-cache calculation, before L1I",
                    "c_dsize":ref_fields[4],"c_l2size":ref_fields[9],"page_shift_fixture":12,"cache_colors":0,
                    "register_trace":ref_cache.trace,"instructions":ref_cache.steps}
    return {"kernel_sha256":hashlib.sha256(m.data).hexdigest(),"reference_sha256":PIN,
            "device_boot_authorized":False,"event_case_reference":old_case,"event_cases_diagnostic":kernel_cases,
            "reference_cache_counterexample":counterexample,"observed_cache_fields":measurements, "ccidx0_synthetic":vals,"reserved_ccidx_no_selector_write":True,
            "oversize_cache_rejected_after_restore":True,"do_cacheid_cases":[cache_fields(m,n) for n in (0,12,14)],"emergency":emergency(m)}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--kernel",required=True);p.add_argument("--reference",required=True)
    a=p.parse_args()
    print(json.dumps(review(MachO(Path(a.kernel)),MachO(Path(a.reference))),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
