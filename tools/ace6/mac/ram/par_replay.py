"""Execute all real EFI save/stub instructions. PAR reads and writes execute natively.

Other system-register inputs are synthetic, including firmware timer and GIC
CPU-interface registers. There is no external address or device I/O.
"""
import struct
from par_firmware import section,require,PAR_SLOT,VALID_SLOT,UNSUPPORTED

BASE=0x48000000
DONE=0x57000000
STACK=0x56000000
MASK=(1<<64)-1
PAR=0xd5187400


def one(data,layout,reason,initial,*,corrupt_read=False):
    import unicorn as u
    from unicorn import arm64_const as a
    require(u.__version__=="2.1.4","new CPU model")
    cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX);cpu.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    entry,secs,_=section(data)
    high=max(v+s for _,v,s,_,_ in secs);cpu.mem_map(BASE,(high+4095)&~4095)
    for _,v,_,_,raw in secs:
        if raw:cpu.mem_write(BASE+v,raw)
    cpu.mem_map(STACK,0x8000);cpu.mem_map(DONE,4096)
    cpu.reg_write(a.UC_ARM64_REG_PSTATE,0x3c5)
    cpu.reg_write(a.UC_ARM64_REG_SP,STACK+0x6000)
    xs=[getattr(a,f"UC_ARM64_REG_X{i}") for i in range(31)]
    ctx=BASE+layout["context"]
    get=lambda off:struct.unpack("<Q",bytes(cpu.mem_read(ctx+off,8)))[0]
    vals={}
    log=[];phase="save"
    def code(c,pc,size,_):
        if phase in ("save","return"):
            lo=BASE+layout["save" if phase=="save" else "ret"]
            require(lo<=pc<lo+640 and size==4,"escaped reviewed stub")
        op,=struct.unpack("<I",bytes(c.mem_read(pc,4)))
        if op&0xffd00000!=0xd5100000:return
        kind=(op&~31)&~(1<<21);rd=bool(op&(1<<21));x=op&31
        if kind==PAR:
            log.append((phase,"PAR read" if rd else "PAR write",pc-BASE))
            if corrupt_read and phase=="return" and rd:
                require(x==11,"unexpected readback destination")
                c.reg_write(xs[x],initial^4096);c.reg_write(a.UC_ARM64_REG_PC,pc+4)
            return
        white={0xd5182000,0xd5182020,0xd5182040,0xd518a200,0xd5181000,0xd518c000,0xd5181040,
               0xd5184200,0xd51b4220,0xd51be320,0xd51be340,0xd518e100,0xd518d080,0xd51bd040,0xd51bd060,
               0xd518d020,0xd5100240,0xd51b4400,0xd51b4420,0xd5184600,0xd518cce0,0xd518cc60,0xd5184100}
        require(kind in white,"unexpected stub register "+hex(kind))
        if kind==0xd51b4220 and not rd:
            log.append((phase,"restore DAIF",pc-BASE))
        if rd:
            val=vals.setdefault(kind,1 if kind==0xd5184200 else 0x3c0 if kind==0xd51b4220 else 0)
            if x!=31:c.reg_write(xs[x],val)
        else:vals[kind]=c.reg_read(xs[x]) if x!=31 else 0
        c.reg_write(a.UC_ARM64_REG_PC,pc+4)
    cpu.hook_add(u.UC_HOOK_CODE,code)
    def call(at):
        cpu.reg_write(xs[30],DONE);cpu.emu_start(BASE+at,DONE,count=320,timeout=1000000)
        require(cpu.reg_read(a.UC_ARM64_REG_PC)==DONE,"did not return to host sentinel")
    phase="entry";call(entry);require(cpu.reg_read(xs[0])==UNSUPPORTED,"EFI entry did not refuse boot")
    phase="save";cpu.cpr_write(3,0,7,4,0,initial);call(layout["save"])
    require(get(PAR_SLOT)==initial and get(VALID_SLOT)==0,"saved PAR or clearing of previous readback failed")
    cpu.cpr_write(3,0,7,4,0,0x76543000)
    argv=[0x905000000,0,reason,17 if reason==2 else 0x96000044,0,0,0,0]
    for x,v in zip(xs,argv):cpu.reg_write(x,v)
    phase="return"
    cpu.emu_start(BASE+layout["ret"],DONE,count=384,timeout=1000000)
    require(cpu.reg_read(a.UC_ARM64_REG_PC)==DONE and cpu.reg_read(xs[0])==1,"stub did not resume caller")
    require(cpu.cpr_read(3,0,7,4,0)==initial and get(VALID_SLOT)==int(not corrupt_read) and
            [get(216+8*i) for i in range(8)]==argv,"lost return values or invalid PAR acceptance")
    require([op for phase,op,pc in log]==["PAR read","PAR write","PAR read","restore DAIF"],
            "return unmasked before PAR readback")
    return dict(reason=reason,initial=hex(initial),actual=hex(cpu.cpr_read(3,0,7,4,0)),
                forced_readback_mismatch=corrupt_read,valid=get(VALID_SLOT),native_par=not corrupt_read,
                return_before_daif=True,firmware_calls_or_mmio=False)


def test_paths(raw,layout):
    return [one(raw,layout,2,0x12345000),one(raw,layout,1,0x842000),
            one(raw,layout,2,0),one(raw,layout,1,0x842000,corrupt_read=True)]
