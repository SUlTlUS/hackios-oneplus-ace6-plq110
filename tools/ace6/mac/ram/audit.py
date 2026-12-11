#!/usr/bin/env python3
"""Audit a RAM kernel on the Mac using the captured board layout and host CPU replay."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from verify import verify

TOOLS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TOOLS))
from board import ROOT, REFERENCE, load_module, report
from checkpoint import check_entry
from hardware import allocation_windows, parse_fdt, read_bounded
from kernel_review import check_early_regions
from loader import inspect_kernel
from mmu import replay_tables
from stage0_volume import ROOT_SHA


def replay_stage0(blob, sites, disk, inputs, native, layout):
    data = read_bounded(disk, 4 << 20)
    if len(data) != 4 << 20 or hashlib.sha256(data).hexdigest() != ROOT_SHA:
        raise ValueError("expected the pinned 4 MiB stage0 volume")
    nodes, reserved = parse_fdt(read_bounded(inputs/"runtime.dtb", 16 << 20))
    iomem = read_bounded(inputs/"iomem.txt", 4 << 20).decode("ascii")
    base, size = 0x900000000, 6 << 30
    if any(n and lo < base+size and base < lo+n for lo, n in reserved):
        raise ValueError("expanded window overlaps an FDT header reservation")
    stage = load_module(REFERENCE/"stage-uefi.py")
    native_regions = stage.memory_regions(native, nodes)
    heap, = [r for r in native_regions if r["name"]=="DXE_Heap"]
    qualified=allocation_windows(read_bounded(inputs/"runtime.dtb",16<<20),iomem.encode("ascii"),heap["address"],heap["bytes"])
    region = stage.add_ram_map_probe(native_regions, nodes, iomem, size)[-1]
    if (region["address"], region["bytes"], region["hob"], region["memory_type"],
            region["resource_type"]) != (base, size, "NoHob", 0, 5):
        raise ValueError("expanded window differs from the PLQ110 RAM profile")
    expanded = dict(layout, kernel=dict(start=hex(base), bytes=hex(size), end_exclusive=hex(base+size)))
    inspect = load_module(REFERENCE/"inspect-kernel.py")
    kernel = inspect.inspect(blob, expanded, allow_unqualified=True)
    md0 = int(kernel["loaded_end_physical"], 0)
    return {
        "qualified_dxe_heap_end": hex(qualified["heap_end"]),
        "root_sha256": ROOT_SHA, "root_bytes": len(data), "md0_start": hex(md0),
        "device_tree_start": hex(md0+len(data)), "first_program_implementation": "project stage0",
        "bootstrap_mmu": replay_tables(blob, kernel, sites, data),
        "efi_allocation_verified_on_device": False, "first_process_observed": False,
    }


def audit(kernel, inputs, stage0=None):
    native, board = report(inputs)
    drivers = verify(kernel)
    layout = inspect_kernel(kernel, board["layout"], 1)
    if drivers["kernel_sha256"] != layout["kernel_sha256"]:
        raise ValueError("kernel changed during the RAM driver and layout review")
    blob = read_bounded(kernel, 48_000_000)
    regions = check_early_regions(blob, layout)
    slot = blob.index(b"XNULDRST" + bytes(24))
    sites = check_entry(blob, layout, slot, 5)
    tables = replay_tables(blob, layout, sites)
    result = {
        "kernel_sha256": layout["kernel_sha256"],
        "board": board["model"],
        "entry_physical": layout["entry_physical"],
        "entry_virtual": layout["entry_virtual"],
        "normalized_early_sha256": regions,
        "checkpoint_sites_virtual": {str(n): hex(va) for n, va in sites.items()},
        "ram_driver_review": drivers,
        "bootstrap_mmu": tables,
        "device_boot": False,
        "cleared_for_boot": False,
    }
    if stage0 is not None:
        result["stage0_replay"] = replay_stage0(blob, sites, stage0, inputs, native, board["layout"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--inputs", type=Path, default=ROOT/"out/ace6/private")
    parser.add_argument("--stage0", type=Path, help="also replay with the pinned RAM root in the 6 GiB window")
    args = parser.parse_args()
    print(json.dumps(audit(args.kernel, args.inputs, args.stage0), indent=2))
