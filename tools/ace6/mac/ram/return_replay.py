"""Replay the first arm_init C checkpoint and its same-CPU return without a device."""

import struct

from board import REFERENCE, load_module
from mmu import VIRT
from verify import MachO

MASK=(1<<64)-1
PAGE=4096
BLOCK=2<<20


def check(ok,message):
    if not ok:
        raise ValueError(message)


def replay(path,layout,bootstrap,stub):
    import unicorn as u
    from unicorn import arm64_const as arm
    check(u.__version__=="2.1.4" and 0xbe360000<=stub<0xc8400000 and not stub%4,"unexpected replay profile")
    m=MachO(path)
    record=load_module(REFERENCE/"inspect-kernel.py").inspect(m.data,layout,allow_unqualified=True)
    base=int(record["window_start"],0)
    check(bootstrap["kernel_sha256"]==record["kernel_sha256"] and int(bootstrap["window"],0)==base
          and bootstrap["bytes"]==record["window_bytes"],"kernel or window differs from bootstrap replay")
    vm_lo=int(record["loaded_start_physical"],0)-base+VIRT
    vm_end=int(record["loaded_end_physical"],0)-base+VIRT
    check(vm_lo%PAGE==vm_end%PAGE==0 and 0<vm_end-vm_lo<48<<20,"kernel mapping outside host budget")
    def sym(name):
        vals=m.syms.get(name,())
        check(len(vals)==1,"missing or ambiguous replay symbol "+name)
        return next(iter(vals))
    def phys(va):
        return va-VIRT+base
    cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    # The bootstrap page tables were walked independently. Model the validated
    # aliases here and explicitly walk the table that C installs for the return.
    cpu.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    cpu.mem_map(vm_lo,vm_end-vm_lo)
    for seg in record["segments"]:
        va,n,off=int(seg["vm"],0),seg["file_bytes"],seg["file_offset"]
        check(vm_lo<=va and va+seg["bytes"]<=vm_end and off+n<=len(m.data),"bad segment in C replay")
        if n: cpu.mem_write(va,m.data[off:off+n])
    ba=int(bootstrap["boot_args"],0)
    top=int(bootstrap["top"],0)
    check(ba%PAGE==0 and top==ba+0x4000,"boot arguments outside reviewed early layout")
    ba_va=VIRT+ba-base
    cpu.mem_map(ba_va,0x4000)
    args=bytearray(0x480)
    struct.pack_into("<HH4x4Q",args,0,2,2,VIRT,base,record["window_bytes"],top)
    cmd=(b"debug=0x8 rd=md0 cpus=1 bootcpu=0 -v" if record["window_bytes"]==6<<30 else
         b"debug=0x8 cpus=1 bootcpu=0")
    args[0x6c:0x6c+len(cmd)]=cmd
    struct.pack_into("<Q",args,0x478,record["window_bytes"])
    cpu.mem_write(ba_va,bytes(args))
    cpu.mem_map(stub&~(PAGE-1),PAGE)
    slot=sym("_loader_stub_slot")
    check(bytes(cpu.mem_read(slot,32))==b"XNULDRST"+bytes(24),"unexpected loader slot")
    cpu.mem_write(slot+8,struct.pack("<3Q",stub,10,(base-VIRT)&MASK))
    # Read the actual TCR movk sequence from common_start, including all four halfwords.
    pc=sym("common_start")
    words=struct.unpack("<5I",bytes(cpu.mem_read(pc,20)))
    check(words[-1]==0xd5182041 and
          all((op&0xff80001f)==0xf2800001 for op in words[:-1]) and
          {op>>21&3 for op in words[:-1]}==set(range(4)),"unknown bootstrap TCR sequence")
    tcr=sum((op>>5&0xffff)<<(16*(op>>21&3)) for op in words[:-1])
    cpu.reg_write(arm.UC_ARM64_REG_PSTATE,0x3c5)
    cpu.cpr_write(3,0,2,0,2,tcr)
    cpu.reg_write(arm.UC_ARM64_REG_SP,sym("_intstack_top"))
    from checkpoint import check_entry
    from kernel_review import check_early_regions
    check_early_regions(m.data,record)
    off=m.data.index(b"XNULDRST"+bytes(24))
    site=check_entry(m.data,record,off,5)[5]
    # At CP5 the boot CPU still executes via the identity map. The real
    # instructions calculate the KVA for boot_args and return into arm_init.
    for va in sorted({site&~(PAGE-1),slot&~(PAGE-1)}):
        cpu.mem_map(phys(va),PAGE)
        cpu.mem_write(phys(va),bytes(cpu.mem_read(va,PAGE)))
    cpu.reg_write(arm.UC_ARM64_REG_X20,ba)
    cpu.reg_write(arm.UC_ARM64_REG_X21,0)
    cpu.reg_write(arm.UC_ARM64_REG_X22,VIRT)
    cpu.reg_write(arm.UC_ARM64_REG_X23,base)
    cpu.reg_write(arm.UC_ARM64_REG_X30,sym("_arm_init"))
    check(bytes(cpu.mem_read(sym("_gicd_base"),8))==bytes(8),"GIC already initialized before first C checkpoint")
    visits={sym(n):n for n in ("_arm_init","_loader_checkpoint","_loader_jump","_gic_v3_irq_quiesce")}
    no_entry={sym(n) for n in ("_cpu_data_init","_PE_init_platform","_gic_v3_irq_cpu_shutdown","_halt_all_cpus")}
    seq=[]; accesses=[0,0]; count=[0]
    def step(machine,addr,size,_):
        count[0]+=1
        check(addr not in no_entry,"execution continued into an unqualified initialization path")
        if addr==sym("_arm_init"):
            check(machine.reg_read(arm.UC_ARM64_REG_X0)==ba_va,"bootstrap passed the wrong C boot argument alias")
        if addr in visits: seq.append(visits[addr])
        if addr==stub: machine.emu_stop();return
        check(vm_lo<=addr<vm_end or phys(site)<=addr<phys(site)+0x100,"instruction fetched outside loaded XNU")
    def access(machine,kind,addr,size,value,_):
        check(vm_lo<=addr and addr+size<=vm_end or
              kind==u.UC_MEM_READ and (ba_va<=addr and addr+size<=ba_va+0x4000 or
                                         phys(slot)<=addr and addr+size<=phys(slot)+32),"C replay touched unqualified memory")
        accesses[kind==u.UC_MEM_WRITE]+=1
    cpu.hook_add(u.UC_HOOK_CODE,step)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    try:
        cpu.emu_start(phys(site),stub+4,count=4000000,timeout=15000000)
    except u.UcError as e:
        raise ValueError(f"early C replay stopped at {cpu.reg_read(arm.UC_ARM64_REG_PC):#x}: {e}") from e
    check(cpu.reg_read(arm.UC_ARM64_REG_PC)==stub and seq==list(visits.values()),"first C checkpoint failed to reach the return stub")
    regs=[cpu.reg_read(getattr(arm,f"UC_ARM64_REG_X{i}")) for i in range(5)]
    check(regs==[phys(sym("_loader_log")),0,2,10,0],"unexpected checkpoint return ABI")
    l1,l2=sym("_loader_l1"),sym("_loader_l2")
    root=bytes(cpu.mem_read(l1,PAGE));table=bytes(cpu.mem_read(l2,PAGE))
    entries1=struct.unpack("<512Q",root); entries2=struct.unpack("<512Q",table)
    pte=entries2[(stub>>21)&511]
    check(cpu.reg_read(arm.UC_ARM64_REG_TTBR0_EL1)==phys(l1) and
          sum(bool(v) for v in entries1)==sum(bool(v) for v in entries2)==1 and
          entries1[stub>>30]==phys(l2)|3 and pte&3==1 and pte&(1<<10) and
          pte&0x0000ffffffe00000==stub&~(BLOCK-1),"return tables do not map the supplied EFI stub")
    return dict(checkpoint=10,reason=2,compiled_tcr=hex(tcr),stub_address=hex(stub),instructions=count[0],
                locations=seq,memory_reads=accesses[0],memory_writes=accesses[1],
                cpu_shutdown_entered=False,device_mmio=False,efi_stub_executed=False,hardware_tested=False)
