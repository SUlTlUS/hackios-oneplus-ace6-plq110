"""Replay the two first XNU VM table allocations on the host. No device interface."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from types import FunctionType

import boot_progress as bp

PAGE = 0x1000
BZERO = 0xfffffff007ce6640
VM_INIT = 0xfffffff007539c58
# These are the return addresses after the two direct bzero calls. Each is
# preceded by mov w1, #4096 and BL _bzero in the digest-bound Mach-O.
ALLOCS = (
    (0xfffffff007539e44, "_invalid_tte", "_invalid_ttep"),
    (0xfffffff007539e98, "_cpu_tte", "_cpu_ttep"),
)
ZVA = BZERO + 0x44
STP = BZERO + 0x1c
L1_LOAD = 0xfffffff007539f50
L1_STORE = 0xfffffff007539f2c
L2_ZERO_LR = 0xfffffff007539f3c
TABLE_BITS = 0x2000000000000003


def check(value, message):
    if not value:
        raise bp.Guard(message)


def freeze(kernel):
    check(hashlib.sha256(kernel.data).hexdigest() == bp.PIN, "unreviewed kernel")
    b, body = kernel.body("_bzero")
    v, vm = kernel.body("_arm_vm_init")
    check((b, len(body), v) == (BZERO, 160, VM_INIT), "changed function ranges")
    check(struct.unpack_from("<I", body, STP-b)[0] == 0xa9000401 and
          struct.unpack_from("<I", body, ZVA-b)[0] == 0xd50b7423, "changed bzero implementation")
    for lr, _, _ in ALLOCS:
        move, branch = struct.unpack_from("<II", vm, lr-8-v)
        imm = branch & 0x3ffffff
        check(move == 0x52820001 and branch >> 26 == 0x25 and
              lr-4 + 4 * ((imm ^ 0x2000000)-0x2000000) == b, "changed table zero call")
    check(struct.unpack_from("<I",vm,L1_LOAD-v)[0] == 0xf94002a8 and
          struct.unpack_from("<I",vm,L1_STORE-v)[0] == 0xf90002a8 and
          struct.unpack_from("<III",vm,L2_ZERO_LR-v-12) == (0xaa1403e0,0x52820001,0x941eb1c2),
          "unknown first L1 table access or child clear call")
    return {k: bp.symbol(kernel, k) for k in ("_first_avail_phys", "_avail_start",
            *[n for _, va, pa in ALLOCS for n in (va, pa)])}


def va(pa):
    return bp.VP + pa-bp.PA


def pa(virt):
    return bp.PA + virt-bp.VP


def allocation(top, window, index):
    check(type(index) is int and 0 <= index < len(ALLOCS), "allocation index out of scope")
    check((window, top) in ((1 << 30, bp.TOP), (6 << 30, bp.TOP+bp.ROOT_SIZE)),
          "unreviewed firmware window or loader boundary")
    start = top + index*PAGE
    check(bp.PA <= start < start+PAGE <= bp.PA+window and start % PAGE == 0, "table outside RAM")
    return start


def block_for_zva(target, dczid, base):
    check(type(dczid) is int and dczid == 4, "this assembly needs a 64-byte DC ZVA in the host model")
    stride = 4 << dczid
    low = target & ~(stride-1)
    check(base <= low < low+stride <= base+PAGE, "DC ZVA crosses granted page")
    return low, stride


def bootstrap(m, rec, manifest):
    """Retain the 128 KiB table pool from the original checked CP2 to CP3 replay."""
    import mmu
    from ram_root_contract import KERNEL_BYTES, ROOT_BYTES, ROOT_SHA256, XNUP_BYTES, XNUP_SHA256
    raw_root = b""
    if "ramdisk" in rec:
        xnup = bp.read_bounded(Path(manifest).with_name("ace6-xnu26.xnup"), XNUP_BYTES)
        offset = 8+24+((KERNEL_BYTES+15)&~15)
        check(hashlib.sha256(xnup).hexdigest() == XNUP_SHA256 and
              struct.unpack_from("<16sII", xnup, offset) == (b"ramdisk".ljust(16,b"\0"), ROOT_BYTES, 0),
              "wrong captured RAMDisk record")
        raw_root = xnup[offset+24:offset+24+ROOT_BYTES]
        check(hashlib.sha256(raw_root).hexdigest() == ROOT_SHA256, "wrong bootstrap RAMDisk")
    sites = bp.check_entry(m.data,rec,m.data.index(b"XNULDRST"+bytes(24)),5)
    records = []
    def view(read, base, pool, window):
        records.append((base,pool,window,bytes(read(pool[0],pool[1]-pool[0]))))
        return mmu.page_map(read,base,pool,window)
    runner = FunctionType(mmu.replay_tables.__code__,{**mmu.replay_tables.__globals__,"page_map":view},
                          mmu.replay_tables.__name__,mmu.replay_tables.__defaults__)
    proof = runner(m.data,rec,sites,raw_root)
    check(proof == rec["bootstrap_mmu"] and len(records) == 2, "bootstrap proof mismatch")
    first, second = records
    check(first[0] == first[1][0] and second[0] == first[0]+PAGE and first[1:] == second[1:],
          "wrong TTBR0/TTBR1 or differing pool snapshots")
    return first[1],first[3]


def walk(virtual, pool, raw):
    """Strict read-only TTBR1 software walk over the linked, executed guest tables."""
    import mmu
    check(bp.VP <= virtual < bp.VP+(6<<30), "unreviewed virtual address")
    def read64(where):
        check(where % 8 == 0 and pool[0] <= where <= pool[1]-8, "table read outside pool")
        return struct.unpack_from("<Q",raw,where-pool[0])[0]
    l1_addr = pool[0]+PAGE + 8*((virtual >> 30)&255)
    l1 = read64(l1_addr)
    l2_base = l1 & mmu.PA_MASK
    check(l1 == (l2_base|3) and pool[0]+2*PAGE <= l2_base <= pool[1]-PAGE,
          "invalid or unexpected L1 descriptor")
    l2_addr = l2_base + 8*((virtual>>21)&511)
    leaf = read64(l2_addr)
    block = leaf & (mmu.PA_MASK & -mmu.BLOCK)
    check(leaf == (block|0x40000000000601), "unexpected L2 block descriptor")
    phys = block+(virtual&(mmu.BLOCK-1))
    check(phys == pa(virtual), "bootstrap block is not the fixed linear kernel map")
    return dict(physical=hex(phys),l1_at=hex(l1_addr),l1=hex(l1),l2_at=hex(l2_addr),l2=hex(leaf))


def installed_registers(m):
    """Decode only the reviewed MOV/ORR sequences in the fixed common_start."""
    base=bp.symbol(m,"common_start")
    for start,end,offset in m.exec_segments:
        if start <= base and base+0x10c <= end:
            ops=struct.unpack_from("<67I",m.data,offset+base-start)
            break
    else:
        raise bp.Guard("common_start is out of the executable range")
    def four(i,rd,msr):
        ws=ops[i:i+4]
        check([w>>21&3 for w in ws]==[3,2,1,0] and
              all(w&0xff80001f == 0xf2800000|rd for w in ws) and ops[i+4]==msr,
              "unexpected linked system register construction")
        return sum((w>>5&0xffff)<<(16*(w>>21&3)) for w in ws)
    tcr=four(0,1,0xd5182041)
    sctlr=four((0x420-0x32c)//4,0,0xd5181000)
    check(ops[12]==0xaa1f03e0 and ops[0x74//4]==0xd518a200, "unexpected MAIR setup")
    mair=0
    for i in range(13,29,2):
        w=ops[i]
        check(w&0xff80001f==0xd2800001 and ops[i+1]==0xaa010000, "unreviewed MAIR population")
        mair |= (w>>5&0xffff)<<(16*(w>>21&3))
    check(tcr==0x22a51a251a and sctlr==0x3454593d and mair&255==255,
          "unexpected kernel stage-1 values")
    return tcr,mair,sctlr


def configure_el1(uc, pool, registers):
    # The linked kernel executes in non-secure AArch64 EL1. Upper EL reset
    # values on this host CPU would otherwise choose AArch32 table walks.
    # These are modeled upper-EL inputs, not readings from a physical phone.
    uc.cpr_write(3,6,1,1,0,0x401)  # SCR_EL3.NS and RW
    uc.cpr_write(3,4,1,1,0,1<<31)  # HCR_EL2.RW, stage 2 disabled
    for reg,value in zip(((2,0,0),(2,0,1),(2,0,2),(10,2,0),(1,0,0)),
                         (pool[0],pool[0]+PAGE,*registers)):
        uc.cpr_write(3,0,*reg,value)


def direct_translator(m, pool, tables, registers):
    """Use native CPU-TLB instruction fetch, native AT and only two RAM regions."""
    import unicorn as u
    from unicorn import arm64_const as a
    uc=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    uc.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
    uc.ctl_set_tlb_mode(u.UC_TLB_CPU)
    at=bp.symbol(m,"_mmu_kvtop")+8
    page=at&-PAGE
    code=[m.data[off+page-lo:off+page-lo+PAGE] for lo,hi,off in m.exec_segments
          if lo<=page and page+PAGE<=hi]
    check(len(code)==1 and code[0][at-page:at-page+12]==struct.pack("<III",
          0xd5087800,0xd5033fdf,0xd5387401),"missing linked address translation instructions")
    uc.mem_map(pool[0],len(tables),u.UC_PROT_READ)
    uc.mem_write(pool[0],tables)
    uc.mem_map(pa(page),PAGE,u.UC_PROT_READ|u.UC_PROT_EXEC)
    uc.mem_write(pa(page),code[0])
    uc.reg_write(a.UC_ARM64_REG_PSTATE,0x3c5)
    configure_el1(uc,pool,registers)
    def query(virtual):
        uc.reg_write(a.UC_ARM64_REG_X0,virtual)
        uc.emu_start(at,at+12,count=3,timeout=250000)
        par=uc.cpr_read(3,0,7,4,0)
        check(uc.reg_read(a.UC_ARM64_REG_PC)==at+12 and uc.reg_read(a.UC_ARM64_REG_X1)==par
              and not par&1 and (par&0x0000fffffffff000)+(virtual&4095)==
              int(walk(virtual,pool,tables)["physical"],16), "native isolated AT or translated fetch failed")
        return par
    return query


def new_run(m, manifest, tree, cpu, *, root, grants, real_tables=True):
    """Keep boot_progress intact. Grant zero, one or two RW/XN pages on named calls."""
    import unicorn as u
    from unicorn import arm64_const as arm
    check(type(grants) is int and 0 <= grants <= len(ALLOCS), "page budget must be 0, 1 or 2")
    check(type(real_tables) is bool and (real_tables or grants == 0),
          "the original translation context is a zero-page control only")
    rec = bp.reference_profile(m, manifest, root)
    raw = bp.read_bounded(tree, 65536)
    inventory = bp.read_inventory(cpu)
    globals_at = freeze(m)
    pool, tables = bootstrap(m,rec,manifest)
    stage1_regs = installed_registers(m)
    independent_at = direct_translator(m,pool,tables,stage1_regs)
    evidence = dict(bzero_calls=[], completed=[], first_fault=None, table_data_accesses=[],
                    diagnostic_only=True, device_tested=False, page_budget=grants, actual_bootstrap_tables=real_tables,
                    tables_sha256=hashlib.sha256(tables).hexdigest(), at_s1e1r=[], first_l1_entry=None,
                    active_table_pool_mutated=False, par_or_pc_substituted=False)
    active = None
    pages = {}
    saved = {}

    def r(uc, n):
        return uc.reg_read(getattr(arm, "UC_ARM64_REG_"+n))

    def globals_now(uc):
        return {name: int.from_bytes(uc.mem_read(v,8), "little") for name, v in globals_at.items()}

    def on_call(uc, pc, n, ignored):
        nonlocal active
        lr = r(uc, "LR")
        if lr == L2_ZERO_LR:
            pointer = evidence["first_l1_entry"]
            check(pointer is not None and r(uc,"X0") == va(saved["top"]+2*PAGE) and
                  r(uc,"X1") == PAGE and int.from_bytes(uc.mem_read(int(pointer["destination_va"],16),8),"little")
                  == int(pointer["descriptor"],16), "first child table descriptor did not commit")
            evidence["first_l1_entry"]["readback_verified"] = True
            return
        if lr not in {p[0] for p in ALLOCS}:
            return
        idx = len(evidence["bzero_calls"])
        check(idx < len(ALLOCS) and ALLOCS[idx][0] == lr and active is None,
              "unexpected VM table allocation order")
        hard, vname, pname = ALLOCS[idx]
        phys = allocation(saved["top"], rec["window_bytes"], idx)
        base = va(phys)
        gs = globals_now(uc)
        dczid = uc.cpr_read(3,3,0,0,7)
        evidence["allocator_at_entry"] = dict(x0=hex(r(uc,"X0")),x1=hex(r(uc,"X1")),
            expected_physical=hex(phys), expected_virtual=hex(base), expected_top=hex(saved["top"]),
            globals={k:hex(v) for k,v in gs.items()})
        check(r(uc, "X0") == base and r(uc, "X1") == PAGE and gs[vname] == base
              and (gs[pname] == phys or not real_tables and grants == 0) and gs["_first_avail_phys"] == saved["top"]
              and gs["_avail_start"] == phys+PAGE, "guest arguments or allocator globals disagree")
        shift=int.from_bytes(uc.mem_read(bp.symbol(m,"_PAGE_SHIFT_CONST"),4),"little")
        check(shift==(14 if root else 12), "unexpected XNU software page shift")
        evidence["software_page_shift_const"]=shift
        evidence["translation_granule_bytes"]=PAGE
        event = dict(name=vname, physical=hex(phys), virtual=hex(base), bytes=PAGE,
                     call_pc=hex(hard-4), caller_return=hex(lr), dczid_model=hex(dczid),
                     globals={k:hex(v) for k,v in gs.items()}, granted=idx<grants)
        evidence["bzero_calls"].append(event)
        if idx >= grants:
            return
        check(base not in pages, "grant collides with a prior allocation")
        uc.mem_map(base, PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE)
        # Poison is inaccessible to guest reads until the linked guest zeroes
        # all bytes and returns to the known caller. No zero/data is synthesized.
        uc.mem_write(base, b"\xa5"*PAGE)
        pages[base] = dict(name=vname, marks=bytearray(PAGE), done=False, dczid=dczid,
                           store_count=0, zva_count=0, zva_strides=set())
        active = base

    def on_zva(uc, pc, n, ignored):
        if active is None:
            return
        page = pages[active]
        low, count = block_for_zva(r(uc, "X3"), page["dczid"], active)
        page["marks"][low-active:low-active+count] = b"\1"*count
        page["zva_count"] += 1
        page["zva_strides"].add(count)

    def on_return(uc, pc, n, ignored):
        nonlocal active
        idx = next(i for i,x in enumerate(ALLOCS) if x[0] == pc)
        base = va(allocation(saved["top"],rec["window_bytes"],idx))
        check(base == active and base in pages and pages[base]["name"] == ALLOCS[idx][1],
              "returned from an ungranted bzero")
        p = pages[base]
        check(p["marks"] == b"\1"*PAGE and bytes(uc.mem_read(base,PAGE)) == bytes(PAGE),
              "incomplete guest zeroing or residual poison")
        p["done"] = True
        evidence["completed"].append(dict(name=p["name"],physical=hex(pa(base)),bytes_zeroed=PAGE,
               all_bytes_witnessed=True,no_residual_poison=True,store_hooks=p["store_count"],
               dc_zva_instructions=p["zva_count"],dc_zva_model_bytes=sorted(p["zva_strides"])))
        active = None

    class ObservedCPU:
        def __init__(self, uc):
            self.uc = uc

        def __getattr__(self, name):
            return getattr(self.uc, name)

        def hook_add(self, kind, callback):
            if kind == (u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE):
                def observe(uc, k, addr, size, val, ctx):
                    base = addr & ~(PAGE-1)
                    if saved.get("real") and k == u.UC_MEM_WRITE:
                        for start in (pool[0],va(pool[0])):
                            check(addr+size <= start or addr >= start+len(tables),
                                  "guest mutated the active bootstrap tables")
                    if base not in pages:
                        return callback(uc,k,addr,size,val,ctx)
                    p = pages[base]
                    pc = r(uc, "PC")
                    check(0 < size <= 16 and addr+size <= base+PAGE, "invalid table access span")
                    if active == base:
                        check(k == u.UC_MEM_WRITE and val == 0 and BZERO <= pc < BZERO+160,
                              "uninitialized table read or uncontrolled write")
                        p["marks"][addr-base:addr-base+size] = b"\1"*size
                        p["store_count"] += 1
                    else:
                        # Only the first L1 slot for gVirtBase may be read and
                        # populated. The pointed-to third (L2) page stays absent.
                        top=saved["top"]
                        slot=va(top+PAGE) + 8*((bp.VP>>30)&255)
                        check(p["done"] and p["name"]=="_cpu_tte" and addr==slot and size==8
                              and evidence["first_l1_entry"] is None, "unreviewed page-table access")
                        if k == u.UC_MEM_READ:
                            check(pc==L1_LOAD and not evidence["table_data_accesses"]
                                  and not any(uc.mem_read(addr,size)), "unexpected populated L1 slot")
                            evidence["table_data_accesses"].append(dict(pc=hex(pc),address=hex(addr),bytes=size))
                        else:
                            child=top+2*PAGE
                            check(k==u.UC_MEM_WRITE and pc==L1_STORE and len(evidence["table_data_accesses"])==1
                                  and val==(child|TABLE_BITS) and r(uc,"X8")==val and r(uc,"X21")==addr
                                  and globals_now(uc)["_avail_start"]==child+PAGE
                                  and evidence["at_s1e1r"][-1]["physical"]==hex(child),
                                  "unexpected L1 address, descriptor, or child allocation")
                            evidence["first_l1_entry"]=dict(store_pc=hex(pc),destination_va=hex(addr),
                                destination_pa=hex(pa(addr)),descriptor=hex(val),child_pa=hex(child),
                                readback_verified=False)
                return self.uc.hook_add(kind, observe)
            if kind == u.UC_HOOK_MEM_INVALID:
                def fault(uc, k, addr, size, val, ctx):
                    if evidence["first_fault"] is None:
                        pc = r(uc,"PC")
                        evidence["first_fault"] = dict(kind=k, address=hex(addr), size=size,
                            pc=hex(pc), op=hex(int.from_bytes(uc.mem_read(pc,4),"little")),
                            lr=hex(r(uc,"LR")), x0=hex(r(uc,"X0")), x1=hex(r(uc,"X1")),
                            x2=hex(r(uc,"X2")), x3=hex(r(uc,"X3")),
                            globals={k:hex(v) for k,v in globals_now(uc).items()})
                    return callback(uc,k,addr,size,val,ctx)
                return self.uc.hook_add(kind, fault)
            return self.uc.hook_add(kind, callback)

    def instrumented_setup(*args):
        uc, *info = bp.setup(*args)
        saved["top"] = info[-1]
        saved["real"] = real_tables
        if real_tables:
            uc.mem_map(pool[0],len(tables),u.UC_PROT_READ)
            uc.mem_write(pool[0],tables)
            uc.mem_write(va(pool[0]),tables)
            configure_el1(uc,pool,stage1_regs)
        at = bp.symbol(m,"_mmu_kvtop")+8
        check(bytes(uc.mem_read(at,12)) == struct.pack("<3I",0xd5087800,0xd5033fdf,0xd5387401),
              "different AT/ISB/MRS PAR sequence")
        def on_par(uc,pc,n,ignored):
            check(len(evidence["at_s1e1r"])<4, "unreviewed additional AT query")
            value=r(uc,"X0")
            par=uc.cpr_read(3,0,7,4,0)
            expected = (bp.symbol(m,"_bootstrap_pagetables"),
                        *(va(saved["top"]+i*PAGE) for i in range(3)))
            check(value == expected[len(evidence["at_s1e1r"])], "unexpected translated VA or AT order")
            record=walk(value,pool,tables)
            record.update(query=hex(value), par=hex(par), isolated_cpu_tlb_par=hex(independent_at(value)),
                ttbr0=hex(uc.cpr_read(3,0,2,0,0)),ttbr1=hex(uc.cpr_read(3,0,2,0,1)),
                tcr=hex(uc.cpr_read(3,0,2,0,2)),sctlr=hex(uc.cpr_read(3,0,1,0,0)),
                mair=hex(uc.cpr_read(3,0,10,2,0)),scr_model=hex(uc.cpr_read(3,6,1,1,0)),
                hcr_model=hex(uc.cpr_read(3,4,1,1,0)))
            evidence["at_s1e1r"].append(record)
            if real_tables:
                check(not par&1 and (par&0x0000fffffffff000)+(value&4095) == int(record["physical"],16),
                      "native AT S1E1R differs from actual XNU bootstrap descriptors")
        uc.hook_add(u.UC_HOOK_CODE,on_par,begin=at+8,end=at+8)
        for pc, cb in ((BZERO,on_call),(ZVA,on_zva), *((lr,on_return) for lr,_,_ in ALLOCS)):
            uc.hook_add(u.UC_HOOK_CODE, cb, begin=pc, end=pc)
        return (ObservedCPU(uc), *info)

    # Isolate instrumentation in this call's Python globals. No shared builder,
    # guest image, instruction, PC or checkpoint selector is modified.
    runner = FunctionType(bp.run.__code__, {**bp.run.__globals__,"setup":instrumented_setup},
                          bp.run.__name__, bp.run.__defaults__, bp.run.__closure__)
    runner.__kwdefaults__ = bp.run.__kwdefaults__
    result = runner(m,rec,raw,bp.STUBS[1],17,explore=True,trace_seed_clear=True,cpu_inventory=inventory)
    for k in ("top","window_bytes","root_profile","root_apfs_sha256","apfs_memory_mapped","tree_address",
              "boot_args_address","steps","checkpoints","route","failure","stop_pc","stopped_in",
              "faults","seed_bytes_cleared","cntkctl_unchanged","hardware_boot_authorized","measured_cpu_inputs",
              "no_guest_helper_calls_mocked","hardware_tested","reached"):
        evidence[k] = result[k]
    evidence.update(kernel_sha256=bp.PIN, tree_sha256=hashlib.sha256(raw).hexdigest(),
                    linked_bootstrap_table_pool=rec["bootstrap_mmu"]["table_pool"],
                    window_start=rec["window_start"],window_end=hex(bp.PA+rec["window_bytes"]))
    return evidence


def verify_result(result):
    """Reject evidence unless the exact expected observer boundary was reached."""
    import unicorn as u
    k=result
    check(k["kernel_sha256"]==bp.PIN and k["measured_cpu_inputs"] and k["no_guest_helper_calls_mocked"]
          and k["diagnostic_only"] and not (k["apfs_memory_mapped"] or k["hardware_boot_authorized"]
              or k["hardware_tested"] or k["reached"] or k["par_or_pc_substituted"]
              or k["active_table_pool_mutated"]), "unreviewed replay context")
    check(k["checkpoints"]==list(bp.ORDER[:bp.ORDER.index(17)]) and k["route"][-1]=="_arm_vm_init"
          and k["seed_bytes_cleared"]==64, "wrong route through early VM")
    g=k["page_budget"]
    check(type(g) is int and g in (0,1,2) and (k["actual_bootstrap_tables"] or g==0),
          "unexpected page scope")
    top=int(k["top"],16)
    check(top==allocation(top,k["window_bytes"],0) and
          k["software_page_shift_const"]==(14 if k["root_profile"] else 12)
          and k["translation_granule_bytes"]==4096, "wrong per-profile page geometry")
    check("UC_ERR_WRITE_UNMAPPED" in (k["failure"] or "") and k["stop_pc"]==hex(STP),
          "wrong class of terminal stop")
    fault=k["first_fault"]
    want=top+g*PAGE
    lr=ALLOCS[g][0] if g<len(ALLOCS) else L2_ZERO_LR
    check(k["faults"]==[dict(kind=u.UC_MEM_WRITE_UNMAPPED,address=hex(va(want)),size=8)]
          and fault["address"]==fault["x0"]==fault["x3"]==hex(va(want))
          and fault["kind"]==u.UC_MEM_WRITE_UNMAPPED and fault["size"]==8 and fault["pc"]==hex(STP)
          and fault["op"]=="0xa9000401" and fault["x1"]=="0x0" and fault["x2"]=="0x1000"
          and fault["lr"]==hex(lr), "unexpected first invalid store")
    completed=k["completed"]
    check(len(completed)==g and len(k["bzero_calls"])==min(g+1,len(ALLOCS))
          and len(k["at_s1e1r"])==g+2, "incomplete page allocation/translation history")
    for i,event in enumerate(k["bzero_calls"]):
        hard,vname,pname=ALLOCS[i]
        phys=top+i*PAGE
        expected_ttep=phys if k["actual_bootstrap_tables"] else va(phys)&0x0000ffffffffffff
        gs=event["globals"]
        check(event["name"]==vname and event["physical"]==hex(phys) and event["virtual"]==hex(va(phys))
              and event["bytes"]==PAGE and event["call_pc"]==hex(hard-4) and event["caller_return"]==hex(hard)
              and event["granted"]==(i<g) and gs[vname]==hex(va(phys)) and gs[pname]==hex(expected_ttep)
              and gs["_first_avail_phys"]==hex(top) and gs["_avail_start"]==hex(phys+PAGE),
              "unexpected guest VM allocator state")
    for i,entry in enumerate(completed):
        check(entry["name"]==ALLOCS[i][1] and entry["physical"]==hex(top+i*PAGE)
              and entry["bytes_zeroed"]==PAGE and entry["all_bytes_witnessed"]
              and entry["no_residual_poison"] and entry["dc_zva_instructions"]==62
              and entry["dc_zva_model_bytes"]==[64], "incomplete linked bzero proof")
    for t in k["at_s1e1r"]:
        par=int(t["par"],16)
        translated=(par&0x0000fffffffff000)+(int(t["query"],16)&4095)
        cpu_par=int(t["isolated_cpu_tlb_par"],16)
        check(not cpu_par&1 and (cpu_par&0x0000fffffffff000)+(int(t["query"],16)&4095)==int(t["physical"],16)
              and (cpu_par==par)==k["actual_bootstrap_tables"], "isolated hardware table walk disagrees")
        check(not par&1 and (translated==int(t["physical"],16))==k["actual_bootstrap_tables"],
              "wrong native translation or unqualified control")
    child=k["first_l1_entry"]
    check((g<2 and child is None) or (g==2 and child==dict(
          store_pc=hex(L1_STORE),destination_va=hex(va(top+PAGE)+0x600),
          destination_pa=hex(top+PAGE+0x600),descriptor=hex((top+2*PAGE)|TABLE_BITS),
          child_pa=hex(top+2*PAGE),readback_verified=True)), "unexpected L1 descriptor")
    return True


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel","manifest","tree","inventory"):
        p.add_argument(name,type=Path)
    p.add_argument("--root",action="store_true")
    p.add_argument("--grants",type=int,choices=(0,1,2),required=True)
    p.add_argument("--original-stage1",action="store_true")
    a = p.parse_args()
    result=new_run(bp.MachO(a.kernel), a.manifest, a.tree, a.inventory,
                   root=a.root,grants=a.grants,real_tables=not a.original_stage1)
    verify_result(result)
    print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()
