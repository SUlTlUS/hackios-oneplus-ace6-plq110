"""Replay the release kernel's bootstrap page-table writes on the host."""

import hashlib
import struct

from kernel_review import expected_review, validate_mmu

VIRT = 0xfffffff004000000
PAGE = 4096
BLOCK = 2 << 20
VA_MASK = (1 << 38)-1
PA_MASK = 0x0000fffffffff000


def symbols(blob, names):
    """Read named nlist_64 entries from the pinned, thin Mach-O executable."""
    count, length = struct.unpack_from("<II", blob, 16)
    pos, tables = 32, []
    for _ in range(count):
        cmd, size = struct.unpack_from("<II",blob,pos)
        if size < 8 or pos+size > 32+length:
            raise ValueError("bad Mach-O load command in bootstrap profile")
        if cmd == 2 and size == 24:
            tables.append(struct.unpack_from("<4I",blob,pos+8))
        pos += size
    if len(tables)!=1 or pos!=32+length:
        raise ValueError("missing bootstrap symbol table")
    at, n, strings, size = tables[0]
    if at+n*16>len(blob) or strings+size>len(blob):
        raise ValueError("truncated bootstrap symbol table")
    targets={name.encode():name for name in names}
    result={}
    for name_at, typ, section, _, value in struct.iter_unpack("<IBBHQ",memoryview(blob)[at:at+n*16]):
        if name_at >= size or typ & 0xe0 or (typ & 0xe)!=0xe or not section:
            continue
        end=blob.find(b"\0",strings+name_at,min(strings+size,strings+name_at+80))
        key=targets.get(blob[strings+name_at:end]) if end>=0 else None
        if key is not None:
            if key in result:
                raise ValueError("duplicate bootstrap symbol")
            result[key]=value
    if set(result)!=set(names):
        raise ValueError("missing required bootstrap symbols")
    return result


def page_map(read, root, pool, window):
    """Walk the actual L1/L2 descriptors. T0SZ and T1SZ both equal 26."""
    result, used = {}, set()
    for hi,(desc,) in enumerate(struct.iter_unpack("<Q",read(root,PAGE))):
        if not desc:
            continue
        child=desc & PA_MASK
        if (hi>=256 or desc!=child|3 or child in used or
                not pool[0]+2*PAGE <= child <= pool[1]-PAGE):
            raise ValueError("unexpected bootstrap table descriptor")
        used.add(child)
        for lo,(leaf,) in enumerate(struct.iter_unpack("<Q",read(child,PAGE))):
            if not leaf:
                continue
            pa=leaf & (PA_MASK & -BLOCK)
            if leaf!=pa|0x40000000000601 or not window[0] <= pa <= window[1]-BLOCK:
                raise ValueError("bootstrap block descriptor leaves the reserved RAM profile")
            result[hi<<30 | lo<<21]=pa
    return result,used


def replay(blob, record, sites):
    digest = hashlib.sha256(blob).hexdigest()
    if record.get("early_review") != expected_review(digest) or record["kernel_sha256"] != digest:
        raise ValueError("page-table replay needs this kernel's verified early code")
    result = replay_tables(blob, record, sites)
    validate_mmu(digest, result)
    return result


def replay_tables(blob, record, sites, ramdisk=b""):
    """Measure the bootstrap mappings in host memory. Callers verify the early code first."""
    try:
        import unicorn as u
        from unicorn import arm64_const as arm
    except ImportError as e:
        raise ValueError("install Unicorn 2.1.4 for the host page-table replay") from e
    if u.__version__!="2.1.4":
        raise ValueError("the tested page-table replay uses Unicorn 2.1.4")
    sym=symbols(blob,("_bootstrap_pagetables","_avail_end","_ExceptionVectorsBase","_LowExceptionVectorBase",
                      "_loader_stub_slot","_excepstack_top","_intstack_top","_set_mmu_ttb"))
    window=int(record["window_start"],0), int(record["window_start"],0)+record["window_bytes"]
    low=int(record["loaded_start_physical"],0)
    kernel_end=int(record["loaded_end_physical"],0)
    top=int(record["top_of_kernel_data_without_ramdisk"],0)+len(ramdisk)
    ba=top-0x4000
    def phys(va):
        return va-VIRT+window[0]
    pool=phys(sym["_bootstrap_pagetables"]),phys(sym["_avail_end"])
    expected_end = 0xa80000000 if ramdisk else 0x940000000
    if (window!=(0x900000000,expected_end) or len(ramdisk) not in (0,4<<20) or low%PAGE or
            not window[0] <= low < kernel_end < ba < top <= window[1] or
            ba != kernel_end + len(ramdisk) + 0x10000 or top-low>64<<20 or
            pool[0]%PAGE or pool[1]-pool[0]!=0x20000 or not low<=pool[0]<pool[1]<=kernel_end):
        raise ValueError("unexpected memory layout for the bootstrap replay")
    cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    cpu.mem_map(low,top-low)
    for seg in record["segments"]:
        pa,off,count=phys(int(seg["vm"],0)),seg["file_offset"],seg["file_bytes"]
        if not low<=pa<=kernel_end-seg["bytes"] or not 0<=off<=len(blob)-count:
            raise ValueError("unmapped kernel segment in host replay")
        if count:
            cpu.mem_write(pa,blob[off:off+count])
    if any(cpu.mem_read(pool[0],pool[1]-pool[0])):
        raise ValueError("bootstrap table pool did not start clear")
    if ramdisk:
        cpu.mem_write(kernel_end,ramdisk)
    cpu.mem_write(ba,struct.pack("<HH4x4Q",2,2,VIRT,window[0],window[1]-window[0],top))
    cpu.reg_write(arm.UC_ARM64_REG_PSTATE,0x3c5)
    cpu.reg_write(arm.UC_ARM64_REG_X20,ba)
    writes,errors=set(),[]
    def observe(machine,access,where,size,value,_):
        if access==u.UC_MEM_WRITE:
            if size==8 and where%8==0 and pool[0]<=where<=pool[1]-size:
                writes.add(where)
                return
        elif (ba<=where<=ba+0x480-size or low<=where<=low+0x60-size):
            return
        errors.append((access,where,size))
        machine.emu_stop()
    cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,observe)
    # CP2 fallthrough starts by reading boot_args. Stop before evaluating CP3.
    start,stop=phys(sites[2])+60,phys(sites[3])
    try:
        cpu.emu_start(start,stop,timeout=4_000_000,count=60_000)
    except u.UcError as e:
        raise ValueError(f"host bootstrap replay stopped at {cpu.reg_read(arm.UC_ARM64_REG_PC):#x}: {e}") from e
    if errors or cpu.reg_read(arm.UC_ARM64_REG_PC)!=stop or not writes:
        raise ValueError(f"bootstrap replay did not reach CP3 inside the allowed ranges: {errors[:1]}")
    identity,id_tables=page_map(cpu.mem_read,pool[0],pool,window)
    kernel,k_tables=page_map(cpu.mem_read,pool[0]+PAGE,pool,window)
    n=(window[1]-low)//BLOCK
    start_pa=low & -BLOCK
    start_va=(VIRT+low-window[0]) & -BLOCK
    if (not n or id_tables & k_tables or identity!={((start_pa+i*BLOCK)&VA_MASK):start_pa+i*BLOCK for i in range(n)}
            or kernel!={((start_va+i*BLOCK)&VA_MASK):start_pa+i*BLOCK for i in range(n)}):
        raise ValueError("identity and virtual mappings differ from the owned bootstrap blocks")
    critical = [ba,phys(sites[5]),phys(sym["_loader_stub_slot"]),phys(sym["_ExceptionVectorsBase"]),
                phys(sym["_LowExceptionVectorBase"]),phys(sym["_intstack_top"])-8,phys(sym["_excepstack_top"])-8]
    if ramdisk:
        critical.extend(range(kernel_end,kernel_end+len(ramdisk),BLOCK))
        critical.append(kernel_end+len(ramdisk)-1)
        if cpu.mem_read(kernel_end,len(ramdisk)) != ramdisk:
            raise ValueError("page-table construction changed the RAM disk")
    for addr in critical:
        if identity.get((addr&VA_MASK)&-BLOCK)!=addr&-BLOCK or kernel.get(((VIRT+addr-window[0])&VA_MASK)&-BLOCK)!=addr&-BLOCK:
            raise ValueError("critical bootstrap address was not mapped at both aliases")
    return dict(kernel_sha256=record["kernel_sha256"],host_replay="Unicorn 2.1.4",window=hex(window[0]),
                bytes=window[1]-window[0],virt=hex(VIRT),boot_args=hex(ba),top=hex(top),
                blocks_per_alias=n,table_pages=len(id_tables|k_tables)+2,write_first=hex(min(writes)),
                write_end=hex(max(writes)+8),table_pool=[hex(x) for x in pool],hardware_tested=False)
