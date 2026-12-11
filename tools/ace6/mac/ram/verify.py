"""Inspect an ARM64 Mach-O without running it. Only checks the named driver boundaries."""

import bisect
import hashlib
from pathlib import Path
import struct

MARKER = b"PLQ110 RAM boot mounted devfs without K90 peripherals."
RET = 0xd65f03c0
NOP = 0xd503201f
BTI_C = 0xd503245f


class MachO:
    def __init__(self, path):
        path = Path(path)
        if not 32 <= path.stat().st_size <= 48_000_000:
            raise ValueError("unexpected kernel size")
        self.data = d = path.read_bytes()
        if struct.unpack_from("<IIII", d)[:2] != (0xfeedfacf,0x100000c) or struct.unpack_from("<I",d,12)[0] != 2:
            raise ValueError("expected a thin ARM64 MH_EXECUTE")
        n, size = struct.unpack_from("<II",d,16)
        if n > 512 or size > len(d)-32:
            raise ValueError("Mach-O load commands exceed file bounds")
        at, sym, funcs, text = 32, None, None, None
        self.exec_segments = []
        for _ in range(n):
            cmd, length = struct.unpack_from("<II",d,at)
            if length < 8 or at+length > 32+size:
                raise ValueError("bad Mach-O load command")
            if cmd == 0x19 and length >= 72:
                name = d[at+8:at+24].split(b"\0")[0]
                vm, _, off, count = struct.unpack_from("<QQQQ",d,at+24)
                prot, = struct.unpack_from("<I",d,at+60)
                if off+count > len(d):
                    raise ValueError("segment exceeds kernel")
                if name == b"__TEXT":
                    text = vm
                if prot & 4:
                    self.exec_segments.append((vm,vm+count,off))
            elif cmd == 2 and length == 24 and sym is None:
                sym = struct.unpack_from("<IIII",d,at+8)
            elif cmd == 0x26 and length == 16 and funcs is None:
                funcs = struct.unpack_from("<II",d,at+8)
            at += length
        if at != 32+size or sym is None or funcs is None or text is None:
            raise ValueError("kernel lacks symbol and function bounds")
        off,n,strings,ss = sym
        if off+n*16 > len(d) or strings+ss > len(d):
            raise ValueError("bad kernel symbol tables")
        self.syms, self.by_addr = {}, {}
        for idx,flags,sec,_,value in struct.iter_unpack("<IBBHQ",memoryview(d)[off:off+n*16]):
            if idx >= ss or flags & 0xe0 or flags & 0xe != 0xe or not sec:
                continue
            end = d.find(b"\0",strings+idx,min(strings+ss,strings+idx+320))
            if end < 0:
                continue
            name = d[strings+idx:end].decode("ascii","replace")
            self.syms.setdefault(name,set()).add(value)
            self.by_addr.setdefault(value,set()).add(name)
        off,count = funcs
        if off+count > len(d):
            raise ValueError("bad function starts")
        self.starts = []
        current,step,shift = text,0,0
        for byte in d[off:off+count]:
            step |= (byte & 127) << shift
            if byte & 128:
                shift += 7
                if shift >= 64:
                    raise ValueError("bad function offset")
                continue
            if not step:
                break
            current += step
            self.starts.append(current)
            step,shift = 0,0

    def body(self, name):
        values = self.syms.get(name, ())
        if len(values) != 1:
            raise ValueError("missing or ambiguous kernel function " + name)
        va, = values
        i = bisect.bisect_left(self.starts,va)
        if i+1 >= len(self.starts) or self.starts[i] != va:
            raise ValueError("unbounded kernel function " + name)
        end = self.starts[i+1]
        for lo,hi,off in self.exec_segments:
            if lo <= va < end <= hi and (end-va)%4 == 0 and end-va <= 1 << 20:
                return va, self.data[off+va-lo:off+end-lo]
        raise ValueError("function outside executable section " + name)

    def edges(self, name):
        va,body = self.body(name)
        edges = set()
        for i,(op,) in enumerate(struct.iter_unpack("<I",body)):
            if op & 0x7c000000 == 0x14000000:
                imm = op & 0x3ffffff
                imm = imm-(1<<26) if imm & (1<<25) else imm
                edges.update(self.by_addr.get(va+i*4+imm*4, ()))
            if op & 0xffe0001f == 0xd4000003:
                raise ValueError("unexpected secure-monitor call in " + name)
        return edges


def verify(path):
    m = MachO(path)
    if m.data.count(MARKER) != 1 or b"xnu-12377.121.6" not in m.data:
        raise ValueError("missing RAM-only build marker or XNU version")
    leaf = ("_annibale_ufs_init","_loader_panic_sync_ufs","_hv_wdt_pet_NOW")
    for name in leaf:
        _,body = m.body(name)
        ops = [v for v, in struct.iter_unpack("<I",body)]
        while ops and ops[0] in (NOP,BTI_C):
            ops.pop(0)
        if not ops or ops[0] != RET:
            raise ValueError("hardware entry does not return immediately: " + name)
    routes = {}
    for name in ("_bsd_init","_halt_all_cpus","_loader_return","_loader_return_timer","_loader_stop_poll"):
        for part in (name, *sorted(s for s in m.syms if s.startswith(name+".cold."))):
            edges = m.edges(part)
            forbidden = {s for s in edges if s.startswith(("_annibale_","_adreno8_","_MiniIOMobileFramebuffer",
                            "_hv_wdt_pet","_psci_smp_stop_others","_PEHaltRestart","_mhi_pcie"))}
            if forbidden:
                raise ValueError(part+" still calls "+", ".join(sorted(forbidden)))
            routes[part] = len(edges)
    if "_devfs_kernel_mount" not in m.edges("_bsd_init") or m.edges("_halt_all_cpus") != {"_loader_return"}:
        raise ValueError("expected devfs mount and RAM return missing")
    jump_parts={"_loader_jump",*(name for name in m.syms if name.startswith("_loader_jump.cold."))}
    end=set().union(*(m.edges(name) for name in jump_parts))-jump_parts
    if "_loader_jump" not in m.edges("_loader_return"):
        raise ValueError("RAM halt path does not reach the loader jump")
    unreviewed = end - {"_gic_v3_irq_quiesce"}
    if unreviewed:
        raise ValueError("unreviewed loader jump target: " + ", ".join(sorted(unreviewed)))
    return dict(kernel_sha256=hashlib.sha256(m.data).hexdigest(), checked_disabled_entries=list(leaf),
                checked_call_sites=routes, loader_jump_direct_targets=sorted(end), device_boot=False)
