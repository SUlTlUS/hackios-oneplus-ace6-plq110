"""Audit the unchanged PLQ110 osxa console. No kernel link, display or device access."""
import argparse
import json
from pathlib import Path
import struct

import userspace_evidence as ev
import userspace_evidence_os as profile
from verify import MachO

KERNEL = ev.BUILD / "userspace-os-rftt6wj7/mach.plq110.userspace-os.bin"
STOP = 0x700000
STACK = 0x420000


def link_calls(m, source, targets):
    at, code = m.body(source)
    addresses = {ev.sym(m,t):t for t in targets}
    found = []
    for i,(op,) in enumerate(struct.iter_unpack("<I",code)):
        if op & 0x7c000000 == 0x14000000:
            d = op & 0x3ffffff
            if d & (1<<25):
                d -= 1<<26
            target = at + i*4 + d*4
            if target in addresses:
                found.append((i*4, addresses[target]))
    return found


def bounded_path(m, name, start, ends, inputs, writable=(), x0=0):
    """Run real instructions from a named point to a boundary, with explicit memory ranges."""
    import unicorn as u
    from unicorn import arm64_const as arm
    ev.require(u.__version__ == "2.1.4", "unreviewed host emulator")
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    cpu.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    entry,body = m.body(name)
    code = {entry:body}
    final = {ev.sym(m,k):k for k in ends}
    for address,fn in final.items():
        code[address] = m.body(fn)[1][:4]
    final[STOP] = "returned"
    pages = {}
    def mark(addr,size,prot):
        for pg in range(addr & ~4095, (addr+size+4095)&~4095,4096):
            pages[pg] = pages.get(pg,0) | prot
    for addr,raw in code.items():
        mark(addr,len(raw),u.UC_PROT_READ|u.UC_PROT_EXEC)
    mark(STOP,4,u.UC_PROT_READ|u.UC_PROT_EXEC)
    mark(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for addr,raw in inputs.items():
        mark(addr,len(raw),u.UC_PROT_READ|(u.UC_PROT_WRITE if addr in writable else 0))
    for address,flags in pages.items(): cpu.mem_map(address,4096,flags)
    for address,raw in {**code,**inputs}.items(): cpu.mem_write(address,raw)
    cpu.reg_write(arm.UC_ARM64_REG_SP, STACK+4096)
    cpu.reg_write(arm.UC_ARM64_REG_LR, STOP)
    cpu.reg_write(arm.UC_ARM64_REG_X0, x0)
    cpu.reg_write(arm.UC_ARM64_REG_PSTATE, 0x3c5)
    pc_trace = []
    def ins(uc,pc,n,_):
        if pc in final:
            uc.emu_stop()
            return
        ev.require(n==4 and entry+start<=pc<entry+len(body),"execution left named region")
        pc_trace.append(pc)
    def mem(uc,kind,addr,n,val,_):
        if STACK<=addr and addr+n<=STACK+4096:
            return
        ev.require(any(a<=addr and addr+n<=a+len(raw) and (kind==u.UC_MEM_READ or a in writable)
                       for a,raw in inputs.items()),"unexpected data or physical access")
    cpu.hook_add(u.UC_HOOK_CODE,ins)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    cpu.emu_start(entry+start,0,count=600)
    pc = cpu.reg_read(arm.UC_ARM64_REG_PC)
    ev.require(pc in final and pc_trace,"did not reach console boundary")
    return (dict(stop=final[pc],instructions=len(pc_trace),x0=cpu.reg_read(arm.UC_ARM64_REG_X0),
                 x1=cpu.reg_read(arm.UC_ARM64_REG_X1)),{a:bytes(cpu.mem_read(a,len(inputs[a]))) for a in writable})


def audit(kernel=KERNEL):
    m = MachO(kernel)
    ev.require(ev.sha(m.data)==profile.FINAL,"wrong osxa kernel")
    # Each source/target offset is unique in the selected Mach-O. A branch
    # site establishes an available path and alone says nothing about a board run.
    graph = {
        "_arm_init": [(0x900,"_PE_create_console"),(0x910,"_PE_init_printf")],
        "_kernel_bootstrap_thread": [(0x20c,"_PE_init_iokit"),(0x238,"_initialize_screen"),(0x3d0,"_bsd_init")],
        "_bsd_init": [(0x74c,"_IOFindBSDRoot"),(0x7a8,"_vfs_mountroot"),(0x820,"_VFS_ROOT"),
                      (0xa44,"_devfs_kernel_mount"),(0xa74,"_bsd_utaskbootstrap")],
    }
    for src,expect in graph.items():
        ev.require(link_calls(m,src,[target for _,target in expect])==expect,"changed boot path: "+src)
    index, = struct.unpack("<I",ev.data_at(m,ev.sym(m,"_cons_ops_index"),4))
    initial_putc, = struct.unpack("<Q",ev.data_at(m,ev.sym(m,"_cons_ops")+index*16,8))
    ev.require(index==1 and initial_putc==ev.sym(m,"_vcputc_options"),"default console is not video")
    addr = ev.sym(m,"_PE_putc")
    early,written = bounded_path(m,"_PE_init_printf",0,("_vcattach",),{addr:bytes(8)},(addr,),0)
    late,_ = bounded_path(m,"_PE_init_printf",0,("_vcattach",),{},(),1)
    ev.require(early["stop"]=="returned" and struct.unpack("<Q",written[addr])[0]==ev.sym(m,"_console_write_char")
               and late["stop"]=="_vcattach","different early/late printf state")
    # At this suffix the optional panic-log processing is already complete.
    # Only the v_display word is consumed: no earlier initialization is inferred.
    video = ev.sym(m,"_PE_state")+8
    modes = {}
    for flag,want in ((0,2),(1,1)):
        r,_ = bounded_path(m,"_PE_create_console",0x130,("_initialize_screen",),
                           {video+40:struct.pack("<Q",flag)})
        ev.require(r["stop"]=="_initialize_screen" and (r["x0"],r["x1"])==(video,want),
                   "unexpected video-mode selection")
        modes[str(flag)]=dict(mode="text" if want==2 else "graphics",op=want,instructions=r["instructions"])
    gates = []
    for ok in (0,1):
        for enabled in (0,1):
            status,_ = bounded_path(m,"_vcputc_options",0,("_lck_ticket_lock",),
                                    {ev.sym(m,"_gc_initialized"):bytes([ok]),
                                     ev.sym(m,"_gc_enabled"):struct.pack("<I",enabled)},x0=ord("A"))
            ev.require(status["stop"]==("_lck_ticket_lock" if ok and enabled else "returned"),
                       "uncertain video gate")
            gates.append(dict(initialized=bool(ok),enabled=bool(enabled),boundary=status["stop"]))
    putc_calls=m.edges("_console_write")
    ev.require({"_loader_log_putc","__cnputs"} <= putc_calls and
               "_plq110_stage0_screen" in m.edges("_plq110_stage0_observe_first_svc"),
               "console routing or user witness missing")
    # This old marker immediately follows a callback whose error is ignored.
    # Decode the literal from the ADRP/ADD that overwrites its return register.
    pc,b=m.body("_bsd_init")
    adrp,add,branch=struct.unpack_from("<3I",b,0xa48)
    ev.require(adrp&0x9f00001f==0x90000000 and add&0xffc003ff==0x91000000 and
               branch&0xfc000000==0x94000000 and
               (0xa50,"_printf") in link_calls(m,"_bsd_init",["_printf"]),
               "devfs return handling changed")
    imm=((adrp>>5&0x7ffff)<<2)|(adrp>>29&3)
    imm=imm-(1<<21) if imm&(1<<20) else imm
    literal=((pc+0xa48)&~4095)+(imm<<12)+(add>>10&0xfff)
    old=b"PLQ110 RAM boot mounted devfs without K90 peripherals.\n\0"
    ev.require(ev.data_at(m,literal,len(old))==old,"different BSD message")
    return dict(scope="linked osxa and bounded host function paths only", kernel_sha256=ev.sha(m.data),
                default_console="XNU video", selection_after_paniclog=modes,
                early_printf="assigns PE_putc to console_write_char; does not acquire the screen",
                late_printf="enters vcattach", video_gate=gates,
                linked_calls={k:[dict(offset=hex(o),callee=n) for o,n in v] for k,v in graph.items()},
                devfs_legacy_message=dict(return_value_checked=False,printed_after="mount attempt returned",
                                          establishes_devfs_success=False,establishes_apfs_md0=False),
                pixel_accessed=False,actual_screen_acquired=False,actual_bsd_reached=False,actual_md0_mounted=False,
                actual_pid1=False,device_access=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel",nargs="?",type=Path,default=KERNEL)
    print(json.dumps(audit(p.parse_args().kernel),indent=2))
