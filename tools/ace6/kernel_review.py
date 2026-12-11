"""Bind the two audited XNU images to their early code, symbols and RAM layout."""

import hashlib
import struct

RELEASE_KERNEL = "888ffaec30dfd490b36ea601cfe151329119d207b6dc4dc57cb2cc415718f70a"
MAC_KERNEL = "33693502a66c508f648886f718b65436a015926d24cde42913982a823dfa38c5"
# Physical boot_args and start of the 128 KiB bootstrap table pool.
LAYOUTS = {
    RELEASE_KERNEL: (0x9059fc000, 0x9031e6000),
    MAC_KERNEL: (0x905954000, 0x9031ce000),
}

# Normalize only the address immediates below, after resolving each against
# its Mach-O symbol. The register, addressing mode, and all other bytes remain.
REGIONS = {
    "_LowExceptionVectorBase": (2048, "295bab856300adb3ab163f84d159f9fbf1e00feacc537fe76fae8375ea821e80", (
        (0x79c, "address", "_loader_log"), (0x7a4, "address", "_loader_log_len"))),
    "_start_first_cpu": (1052, "a93dfb150b41fe4f2441a43bf1c8a571b1d83c3985b1adca09a1e3b510ea26d8", (
        (0xa0, "page", "_bootstrap_pagetables"), (0xb0, "address", "_excepstack_top"),
        (0xc8, "address", "_intstack_top"), (0xe0, "address", "_arm_init"),
        (0x10c, "address", "__mh_execute_header"), (0x2ec, "call", "_set_mmu_ttb"),
        (0x360, "address", "_cpu_ttep"))),
    "_set_mmu_ttb": (16, "d9c8b6d470edc74c3ef6483b693fe48cff766f82f17f3c4af6c804fbd6054b7c", ()),
}


def signed(value, bits):
    return (value ^ (1 << (bits-1))) - (1 << (bits-1))


def destination(data, offset, pc, mode):
    op, = struct.unpack_from("<I", data, offset)
    if mode == "call" and op >> 26 == 0x25:
        return pc + 4*signed(op & 0x3ffffff, 26)
    if mode not in ("page", "address") or op & 0x9f000000 != 0x90000000:
        raise ValueError("unexpected early relocation opcode")
    addr = (pc & ~4095) + (signed(((op >> 5 & 0x7ffff) << 2) | (op >> 29 & 3), 21) << 12)
    if mode == "address":
        add, = struct.unpack_from("<I", data, offset+4)
        reg = op & 31
        if add & 0xffc003ff != 0x91000000 | reg << 5 | reg:
            raise ValueError("unexpected early address register or offset")
        addr += (add >> 10) & 4095
    return addr


def region_digest(data, start, relocations, symbols):
    normalized = bytearray(data)
    def mask(at, keep):
        op, = struct.unpack_from("<I", normalized, at)
        struct.pack_into("<I", normalized, at, op & keep)
    for offset, mode, name in relocations:
        if destination(data, offset, start+offset, mode) != symbols[name]:
            raise ValueError("early instruction does not reference " + name)
        mask(offset, 0xfc000000 if mode == "call" else 0x9f00001f)
        if mode == "address":
            mask(offset+4, 0xffc003ff)
    return hashlib.sha256(normalized).hexdigest()


def expected_review(digest):
    if digest not in LAYOUTS:
        raise ValueError("unknown kernel for the reviewed early code")
    return dict(kernel_sha256=digest, regions={k: v[1] for k, v in REGIONS.items()})


def inspect_early(blob, record):
    digest = hashlib.sha256(blob).hexdigest()
    expected = expected_review(digest)
    check_early_regions(blob, record)
    return expected


def check_early_regions(blob, record):
    """Compare code and resolved symbol references, independently of boot eligibility."""
    from mmu import symbols
    if record["kernel_sha256"] != hashlib.sha256(blob).hexdigest():
        raise ValueError("Mach-O and early-code report differ")
    names = set(REGIONS) | {name for _, _, rs in REGIONS.values() for _, _, name in rs}
    syms = symbols(blob, names)
    def mapped(va, size, prot, file_backed=True):
        for seg in record["segments"]:
            offset = va - int(seg["vm"], 0)
            extent = seg["file_bytes"] if file_backed else seg["bytes"]
            if seg["protection"] & prot == prot and 0 <= offset <= extent-size:
                at = seg["file_offset"]+offset
                count = min(size, max(0, seg["file_bytes"]-offset))
                if count and not 0 <= at <= len(blob)-count:
                    break
                return blob[at:at+count]
        raise ValueError("early symbol is outside its required Mach-O segment")
    entry = int(record["entry_virtual"], 0)
    branch, = struct.unpack("<I", mapped(entry, 4, 4))
    first = syms["_start_first_cpu"]
    if branch >> 26 != 5 or entry + 4*signed(branch & 0x3ffffff, 26) != first:
        raise ValueError("Mach-O entry does not select the reviewed boot CPU")
    if destination(mapped(first+72, 8, 4), 0, first+72, "address") != syms["_LowExceptionVectorBase"]:
        raise ValueError("boot CPU installed a different early exception table")
    if (syms["_loader_log_len"]+4 != syms["_loader_log"] or
            any(mapped(syms["_loader_log_len"], 4, 2, False)) or
            any(mapped(syms["_loader_log"], 1536*1024, 2, False))):
        raise ValueError("exception log is not zero-initialized writable kernel RAM")
    regions = {}
    for name, (size, wanted, relocations) in REGIONS.items():
        va = syms[name]
        digest = region_digest(mapped(va, size, 4), va, relocations, syms)
        if digest != wanted:
            raise ValueError("early machine code differs from the reviewed baseline: " + name)
        regions[name] = digest
    return regions


def validate_mmu(digest, record):
    if digest not in LAYOUTS or not isinstance(record, dict):
        raise ValueError("the MMU checkpoint requires a matched host page-table replay")
    args, pool = LAYOUTS[digest]
    expected = dict(kernel_sha256=digest, host_replay="Unicorn 2.1.4", window="0x900000000",
                    bytes=0x40000000, virt="0xfffffff004000000", boot_args=hex(args),
                    top=hex(args+0x4000), blocks_per_alias=487, table_pages=5,
                    table_pool=[hex(pool), hex(pool+0x20000)], hardware_tested=False)
    if any(record.get(k) != v for k,v in expected.items()):
        raise ValueError("MMU replay does not match this kernel and its board memory layout")
