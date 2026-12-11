"""Exhaust the linked arithmetic after early_random returns in the 6 GiB profile."""
import hashlib
import struct

import boot_progress as bp

START = 0xfffffff007539dd0
END = 0xfffffff007539e38
WORDS = (0xb9412348,0x52800029,0x1ac82128,0x71000515,0x54008426,0x92407408,
         0x14000001,0x2a3503e9,0x8a09010b,0xf940166c,0x8b0b0188,0xf9001668,
         0xf9437373,0x8b080275,0x52a02009,0x8b0902b8,0x90ffe4aa,0xf9017158,
         0xf9408a8a,0x8b090149,0x8b090108,0x90ffe4a9,0xf9001928,0xb25e77e8,
         0xeb08031f,0x54008242)
MASK = (1 << 30) - 1
STEP = 16384
SIZE = 6 << 30
PADDING = 16 << 20
LIMIT = (1 << 64) - (16 << 30)


def check(ok, why):
    if not ok:
        raise bp.Guard(why)


def evaluate(m, g):
    import unicorn as u
    from unicorn import arm64_const as a
    root, body = m.body('_arm_vm_init')
    raw = body[START-root:END-root]
    check(raw == struct.pack('<26I', *WORDS), 'different VM slide arithmetic')
    base = bp.VP+(bp.TOP+bp.ROOT_SIZE-bp.PA)
    check((g['pre'],g['mem'],g['real'],g['shift'])==(base,SIZE,SIZE,14)
          and g['slide'] & ~0x3fffc000 == 0 and g['physmap']==base+g['slide']
          and g['physmap_end']==g['static_end']==g['physmap']+SIZE+PADDING,
          'unreviewed live arithmetic inputs')
    reg = g['input_registers']
    sy = lambda s:bp.symbol(m,s)
    slots = [sy(s) for s in ('_physmap_base','_physmap_end','_static_memory_end',
                              '_PAGE_SHIFT_CONST','_mem_size','_real_phys_size')]
    # The three ADRP targets in the actual slice identify the output globals.
    check(slots[:3] == [reg['X19']+0x28,0xfffffff0071cd030,0xfffffff0071cd2e0]
          and slots[3:] == [reg['X26']+0x120,reg['X27']+0x6e0,reg['X20']+0x110],
          'symbols do not match the actual global addresses')
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    c.mem_map(START&-4096,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    c.mem_write(START,raw)
    for p in {addr&-4096 for addr in slots}:
        c.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for n in ('X20','X26','X27'):
        c.reg_write(getattr(a,'UC_ARM64_REG_'+n),reg[n])
    c.mem_write(slots[3],struct.pack('<I',14))
    for addr in slots[4:]:
        c.mem_write(addr,struct.pack('<Q',SIZE))
    points = (MASK+1)//STEP
    digest = hashlib.sha256()
    read = lambda p:struct.unpack('<Q',c.mem_read(p,8))[0]
    for i in range(points):
        delta=i*STEP
        # All higher bits and the page offset are discarded by the linked ANDs.
        bits=0xa5a55a5ac0003fff | delta
        c.reg_write(a.UC_ARM64_REG_X0,bits)
        c.reg_write(a.UC_ARM64_REG_X19,reg['X19'])
        c.mem_write(slots[0],struct.pack('<Q',base))
        c.emu_start(START,END,count=len(WORDS)+1)
        phys,limit,static=(read(p) for p in slots[:3])
        check(c.reg_read(a.UC_ARM64_REG_PC)==END and phys==base+delta and
              limit==static==phys+SIZE+PADDING and base<=phys<limit<LIMIT,
              'VM slide bounds or linked arithmetic diverged')
        digest.update(struct.pack('<3Q',phys,limit,static))
    return dict(distinct_aligned_offsets=points,compiled_slice_instructions=len(WORDS),
                input_mask=hex(MASK),page_bytes=STEP,lowest_base=hex(base),
                highest_base=hex(base+MASK+1-STEP),lowest_end=hex(base+SIZE+PADDING),
                highest_end=hex(base+MASK+1-STEP+SIZE+PADDING),panic_limit=hex(LIMIT),
                ordered_results_sha256=digest.hexdigest(),kernel_rng_modified=False,
                full_vm_runs_in_this_check=0,physical_allocations_proven_for_all_offsets=False)
