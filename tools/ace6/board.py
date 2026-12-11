#!/usr/bin/env python3
"""Validate private PLQ110 inputs and extract the XBL native memory table."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

from hardware import check_elf, inspect_memory, parse_fdt, read_bounded


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "devices/ace6/reference"
DEVICE_REV = "31c961e43d9cef6e04c7d0930211f7b999531fd8"
COMMON_REV = "63fc2b4633bac3af8e57dadab9f5a8d4cb940438"
MU_REV = "8471e47f5248ebbffc2e6196b683204163efe155"


def load_module(path):
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def native_layout(blob):
    check_elf(blob, require_fd=False)
    candidates = []
    start = 0
    fields = ("reg", "mem-label", "resource-attribute", "build-hob", "resource-type",
              "memory-type", "cache-attributes")
    while (at := blob.find(bytes.fromhex("d00dfeed"), start)) >= 0:
        start = at + 4
        if at + 40 > len(blob):
            continue
        size, = struct.unpack_from(">I", blob, at + 4)
        if not 40 <= size <= len(blob) - at:
            continue
        try:
            nodes, _ = parse_fdt(blob[at:at + size])
        except ValueError:
            continue
        entries = []
        for path, node in nodes.items():
            label = node.get("mem-label")
            if not label or not all(k in node for k in fields):
                continue
            props = {k: {"hex": node[k].hex()} for k in fields}
            props["mem-label"]["ascii"] = label.rstrip(b"\0").decode("ascii")
            entries.append({"path": path, "properties": props})
        labels = [e["properties"]["mem-label"]["ascii"] for e in entries]
        if all(labels.count(k) == 1 for k in ("UEFI_FD", "DXE_Heap", "Display_Reserved", "Kernel")):
            candidates.append({"offset": at, "memory_nodes": entries})
    if len(candidates) != 1:
        raise ValueError("expected exactly one XBL FDT with the complete PLQ110 memory layout")
    return candidates[0]


def report(directory):
    dtb = read_bounded(directory / "runtime.dtb", 16 << 20)
    iomem = read_bounded(directory / "iomem.txt", 4 << 20)
    layout = inspect_memory(dtb, iomem)
    uefi = read_bounded(directory / "uefi.img", 48_000_000)
    xbl = read_bounded(directory / "xbl_config.img", 48_000_000)
    check_elf(uefi)
    native = native_layout(xbl)
    nodes, _ = parse_fdt(dtb)
    stage = load_module(REFERENCE / "stage-uefi.py")
    regions = stage.memory_regions(native, nodes)
    by_name = {r["name"]: (r["address"], r["bytes"]) for r in regions}
    if by_name["UEFI_FD"] != (0xa7000000, 0x400000) or by_name["Display_Reserved"][0] != 0xfc800000:
        raise ValueError("original FD or framebuffer differs from the reference")
    # The EFI v2 launcher claims its payload from the clipped DXE heap. The
    # upper window is exposed separately and must overlap no native descriptor.
    base, size = (int(layout["payload"][key], 0) for key in ("start", "bytes"))
    heap, length = by_name["DXE_Heap"]
    if not heap <= base < base + size <= heap + length:
        raise ValueError("payload is outside the clipped DXE heap")
    stage.add_ram_map_probe(regions, nodes, iomem.decode("ascii"))
    return native, dict(model="PLQ110", layout=layout, native_memory_descriptors=len(regions),
                        sha256={k: hashlib.sha256(v).hexdigest() for k, v in
                                (("runtime.dtb", dtb), ("iomem.txt", iomem), ("uefi.img", uefi), ("xbl_config.img", xbl))},
                        uefi_boot_tested=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs", type=Path, default=ROOT / "out/ace6/private")
    p.add_argument("--out", type=Path, required=True, help="new private output directory")
    a = p.parse_args()
    try:
        native, facts = report(a.inputs)
        a.out.mkdir(parents=True, exist_ok=False)
        for name, data in (("native-layout.json", native), ("board.json", facts)):
            (a.out / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except (OSError, KeyError, ValueError, StopIteration) as e:
        p.exit(1, f"board: {e}\n")
    print("PLQ110 static memory checks passed; DXE allocation has not been tested")


if __name__ == "__main__":
    main()
