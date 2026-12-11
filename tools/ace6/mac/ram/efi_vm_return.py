"""Execute a bounded EFI return prefix with the actual CP20 register state."""
import hashlib
import struct

import boot_progress as bp
from par_firmware import section

PAGE = 4096
MASK = 0x0000fffffffff000
OPS = (0xd5034fdf, 0xd500409f, 0xd500407f, 0xd5381009, 0x927ff929,
       0x927df929, 0x9273f929, 0xd5181009, 0xd5033fdf, 0xb000014a,
       0x9102014a, 0xf9400149)


def need(ok, why):
    if not ok:
        raise bp.Guard(why)


def state(cpu):
    from unicorn import arm64_const as a
    regs = [getattr(a,'UC_ARM64_REG_X'+str(i)) for i in range(31)]
    regs += [a.UC_ARM64_REG_PC, a.UC_ARM64_REG_SP, a.UC_ARM64_REG_PSTATE,
             a.UC_ARM64_REG_SP_EL0, a.UC_ARM64_REG_SP_EL1]
    sys = ((3,0,2,0,0),(3,0,2,0,1),(3,0,2,0,2),(3,0,10,2,0),(3,0,1,0,0),
           (3,0,12,0,0),(3,0,7,4,0),(3,6,1,1,0),(3,4,1,1,0))
    return tuple(cpu.reg_read(r) for r in regs) + tuple(cpu.cpr_read(*r) for r in sys)


def prefix(source, raw, layout, tables, stub):
    import unicorn as u
    from unicorn import arm64_const as a
    _, _, (text, code) = section(raw)
    rva = layout['ret']
    base = stub - rva
    page = stub & -PAGE
    begin = (rva & -PAGE) - text
    contents = code[begin:begin+PAGE]
    need(base % PAGE == 0 and begin >= 0 and len(contents) == PAGE, 'EFI text page is incomplete')
    need(struct.unpack_from('<12I',contents,stub-page) == OPS, 'different EFI prefix')
    ctx = base + layout['context']
    need((ctx & -PAGE) not in tables and ctx & -PAGE != page, 'context unexpectedly shares the prefix page')
    snapshot = source.context_save()
    origin = state(source)
    need(origin[31] == stub, 'not at the natural CP20 branch destination')
    root = source.cpr_read(3,0,2,0,0)
    child = struct.unpack_from('<Q',tables[root],8*(stub>>30))[0] & MASK
    need(set(tables) == {root,child}, 'unexpected number of kernel return tables')
    output = {}
    for control in ('valid','no_block','no_text'):
        cpu = u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        cpu.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
        cpu.ctl_set_tlb_mode(u.UC_TLB_CPU)
        cpu.context_restore(snapshot)
        need(state(cpu) == origin, 'architectural state changed across the emulator snapshot')
        for addr,data in tables.items():
            if control == 'no_block' and addr == child:
                data = bytes(PAGE)
            cpu.mem_map(addr,PAGE,u.UC_PROT_READ)
            cpu.mem_write(addr,data)
        if control != 'no_text':
            cpu.mem_map(page,PAGE,u.UC_PROT_EXEC|u.UC_PROT_READ)
            cpu.mem_write(page,contents)
        seen = []
        def step(c, pc, n, _):
            need(control == 'valid' and pc == stub+4*len(seen) and len(seen) < 11 and n==4,
                 'unexpected low-VA instruction fetch')
            seen.append(pc)
        def data(c, k, addr, n, value, _):
            raise bp.Guard('unexpected guest data access in register-only EFI prefix')
        cpu.hook_add(u.UC_HOOK_CODE,step)
        cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,data)
        error = None
        try:
            cpu.emu_start(stub,stub+44,count=16,timeout=1000000)
        except u.UcError as e:
            error = e.errno
        if control != 'valid':
            need(not seen and (error is not None or cpu.reg_read(a.UC_ARM64_REG_PC) != stub+44),
                 'absent mapping unexpectedly executed EFI')
            output[control] = dict(instructions=0,failed_to_fetch=True,unicorn_errno=error)
            continue
        expected = source.cpr_read(3,0,1,0,0) & ~0x1005
        need(error is None and len(seen)==11 and cpu.reg_read(a.UC_ARM64_REG_PC)==stub+44
             and cpu.reg_read(a.UC_ARM64_REG_X10)==ctx and cpu.cpr_read(3,0,1,0,0)==expected
             and cpu.cpr_read(3,0,2,0,0)==root and (cpu.reg_read(a.UC_ARM64_REG_PSTATE)&0x3c0)==0x3c0,
             'EFI did not reach the saved TTBR0 load with MMU and caches disabled')
        output[control]=dict(instructions=len(seen), stop=hex(stub+44), context=hex(ctx),
             first_unread_slot='TTBR0_EL1', sctlr=hex(expected), guest_data_accesses=0,
             copied_architectural_registers=len(origin), physical_pages=3, hardware_stage1_walk=True,
             code_sha256=hashlib.sha256(contents).hexdigest())
    return output
