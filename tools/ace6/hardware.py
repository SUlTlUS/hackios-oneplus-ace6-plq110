"""Decode the PLQ110 runtime FDT and check its RAM reservations offline."""

from pathlib import Path
import re
import struct


BOARD_ID = (0x50008, 0)
PAYLOAD = (0xC0000000, 0x04000000)
HIGH_WINDOW = (0x900000000, 0x40000000)  # ABI v2 checkpoint window
AFFINITY = [0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x10000, 0x10100]


def read_bounded(path, limit):
    path = Path(path)
    if not 0 < path.stat().st_size <= limit:
        raise ValueError(f"{path.name}: input size outside expected limits")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name}: input grew during read")
    return data


def parse_fdt(blob):
    if len(blob) < 40:
        raise ValueError("truncated FDT")
    magic, size, tree, names, res, version, compat, _, ns, ts = struct.unpack_from(">10I", blob)
    if (magic != 0xD00DFEED or size != len(blob) or version < 17 or compat > 17
            or tree % 4 or res % 8 or min(tree, names, res) < 40
            or tree + ts > size or names + ns > size or res + 16 > size):
        raise ValueError("invalid FDT header or block offsets")
    reservations = []
    at = res
    while at + 16 <= size:
        base, count = struct.unpack_from(">QQ", blob, at)
        at += 16
        if (base, count) == (0, 0):
            break
        reservations.append((base, count))
    else:
        raise ValueError("unterminated FDT reservation table")
    blocks = sorted(((res, at), (tree, tree + ts), (names, names + ns)))
    if any(a[1] > b[0] for a, b in zip(blocks, blocks[1:])):
        raise ValueError("overlapping FDT blocks")
    at, end = tree, tree + ts
    nodes, stack = {}, []
    while at + 4 <= end:
        tag, = struct.unpack_from(">I", blob, at)
        at += 4
        if tag == 1:
            nul = blob.find(b"\0", at, end)
            if nul < 0:
                raise ValueError("unterminated FDT node")
            name = blob[at:nul].decode("ascii")
            if "/" in name or (not stack and name) or (stack and not name):
                raise ValueError("invalid FDT node name")
            path = stack[-1] + "/" + name if stack else ""
            if path in nodes:
                raise ValueError("duplicate FDT node")
            stack.append(path)
            nodes[path] = {}
            at = (nul + 4) & ~3
        elif tag == 2 and stack:
            stack.pop()
        elif tag == 3 and stack and at + 8 <= end:
            length, idx = struct.unpack_from(">II", blob, at)
            at += 8
            nul = blob.find(b"\0", names + idx, names + ns)
            if nul < 0 or at + length > end:
                raise ValueError("invalid FDT property")
            name = blob[names + idx:nul].decode("ascii")
            if name in nodes[stack[-1]]:
                raise ValueError("duplicate FDT property")
            nodes[stack[-1]][name] = blob[at:at + length]
            at = (at + length + 3) & ~3
        elif tag == 4:
            continue
        elif tag == 9 and not stack and "" in nodes:
            return nodes, reservations
        else:
            raise ValueError("invalid FDT structure")
    raise ValueError("missing FDT end token")


def regs(nodes, path):
    parent = nodes[path.rsplit("/", 1)[0]]
    ac = int.from_bytes(parent.get("#address-cells", b"\0\0\0\2"), "big")
    sc = int.from_bytes(parent.get("#size-cells", b"\0\0\0\1"), "big")
    data = nodes[path].get("reg", b"")
    step = 4 * (ac + sc)
    if ac not in (1, 2) or sc not in (0, 1, 2) or len(data) % step:
        raise ValueError("invalid FDT reg geometry")
    return [(int.from_bytes(data[i:i+4*ac], "big"), int.from_bytes(data[i+4*ac:i+step], "big"))
            for i in range(0, len(data), step)]


def check_dtb(blob):
    nodes, reservations = parse_fdt(blob)
    root = nodes[""]
    if b"qcom,sun" not in root.get("compatible", b"").split(b"\0") or root.get("qcom,board-id") != struct.pack(">II", *BOARD_ID):
        raise ValueError("device tree differs from the reference SM8750 board ID")
    cpus, banks = [], []
    for path, props in nodes.items():
        if props.get("status", b"okay\0").rstrip(b"\0") not in (b"okay", b"ok"):
            continue
        kind = props.get("device_type", b"").rstrip(b"\0")
        if path.startswith("/cpus/cpu@") and kind == b"cpu":
            values = regs(nodes, path)
            if len(values) != 1:
                raise ValueError("invalid CPU reg")
            cpus.append(values[0][0])
        elif kind == b"memory" and path.count("/") == 1:
            banks.extend(regs(nodes, path))
        elif path.startswith("/reserved-memory/") and path.count("/") == 2:
            reservations.extend(regs(nodes, path))
    if sorted(cpus) != AFFINITY or not banks:
        raise ValueError("CPU topology or physical memory differs from the Ace 6 profile")
    return banks, reservations


def check_iomem(data):
    banks = []
    for line in data.decode("ascii").splitlines():
        m = re.fullmatch(r"\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:\s*System RAM\s*", line)
        if m:
            lo, hi = [int(v, 16) for v in m.groups()]
            if hi > lo:
                banks.append((lo, hi - lo + 1))
    if not banks:
        raise ValueError("no visible System RAM ranges in /proc/iomem; check root access")
    return banks


def allocation_windows(fdt,iomem,heap,heap_bytes):
    """Exclude Linux child resources even when a System RAM parent covers them."""
    banks, reserved = check_dtb(fdt)
    linux = check_iomem(iomem)
    occupied = list(reserved)
    for row in iomem.decode("ascii").splitlines():
        if not row.strip():
            continue
        m = re.fullmatch(r"\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:\s*(.+?)\s*",row)
        if not m or int(m[2],16)<int(m[1],16):
            raise ValueError("unrecognized physical resource in iomem")
        if m[3]!="System RAM":
            start,end = int(m[1],16), int(m[2],16)+1
            occupied.append((start,end-start))
    def clear(start,size):
        return (size>0 and all(covered(view,start,size) for view in (banks,linux)) and
                not any(n and lo<start+size and start<lo+n for lo,n in occupied))
    end=min([heap+heap_bytes]+[max(heap,lo) for lo,n in occupied if n and lo<heap+heap_bytes and heap<lo+n])
    if (end%4096 or end-heap<128<<20 or not clear(heap,end-heap) or
            not heap<=0xc0000000<0xc4000000<=end or not clear(0x900000000,6<<30)):
        raise ValueError("allocation heap or high range overlaps an unavailable resource")
    return dict(heap_start=heap,heap_end=end,payload_base=0xc0000000,payload_bytes=64<<20,
                high_base=0x900000000,high_bytes=6<<30)


def check_elf(data, require_fd=True):
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("expected a little-endian ELF64 firmware image")
    off, = struct.unpack_from("<Q", data, 32)
    step, count = struct.unpack_from("<HH", data, 54)
    if not count or step < 56 or off + step * count > len(data):
        raise ValueError("invalid firmware program headers")
    ranges = []
    for i in range(count):
        kind, _, pos, va, pa, fs, ms, _ = struct.unpack_from("<II6Q", data, off + i * step)
        if kind == 1 and ms:
            if fs > ms or pos + fs > len(data):
                raise ValueError("invalid firmware segment")
            ranges.append((pa or va, ms))
    if not ranges or (require_fd and not any(lo <= 0xA7000000 < lo+n for lo, n in ranges)):
        raise ValueError("original firmware differs from the PLQ110 FD geometry")
    return ranges


def covered(intervals, start, size):
    end = start + size
    for lo, n in sorted(intervals):
        if lo > start:
            break
        start = max(start, lo + n)
        if start >= end:
            return True
    return False


def inspect_memory(fdt, iomem):
    banks, reserved = check_dtb(fdt)
    linux_ram = check_iomem(iomem)
    result = {}
    for label, (base, size) in (("payload", PAYLOAD), ("kernel", HIGH_WINDOW)):
        if not covered(banks, base, size) or not covered(linux_ram, base, size):
            raise ValueError(f"{label} window lacks full RAM coverage in the FDT or iomem")
        if any(n and lo < base + size and base < lo + n for lo, n in reserved):
            raise ValueError(f"{label} window overlaps a firmware reservation")
        result[label] = {"start": hex(base), "bytes": hex(size), "end_exclusive": hex(base + size)}
    return {**result, "allocation_hardware_tested": False}
