#!/usr/bin/env python3
"""Build a PLQ110 EFI and an XNUP carrying a trusted local XNU 12377 kernel."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

from board import ROOT, REFERENCE, COMMON_REV, DEVICE_REV, load_module, report
from checkpoint import TARGETS, root_contract, check_entry, target_number
from kernel_review import inspect_early, validate_mmu
from hardware import read_bounded
from sources import common_file, copy_reference, digest, replace_once, tool, verify_reference


LOCAL = ROOT / "hackios-xnu-kernel/xnuloader"
PORT = ROOT / "devices/ace6"
CMDLINE = "cpus=1 bootcpu=0"


def inspect_kernel(path, layout, target=1, ramdisk=b""):
    target_number(target)
    if ramdisk:
        from ram_root_contract import HIGH_BASE, HIGH_BYTES
        if target not in (10,31): raise ValueError("RAM disk requires a separately bounded C profile")
        layout={**layout,"kernel":dict(start=hex(HIGH_BASE),bytes=hex(HIGH_BYTES),end_exclusive=hex(HIGH_BASE+HIGH_BYTES))}
    blob = read_bounded(path, 48_000_000)
    check = load_module(REFERENCE / "inspect-kernel.py")
    # The Android capture establishes fit. The EFI still requires DXE page
    # ownership before writing any kernel segment.
    result = check.inspect(blob, layout, allow_unqualified=True)
    magic = b"XNULDRST" + bytes(24)
    off = blob.find(magic)
    if off < 0 or off % 8 or blob.count(b"XNULDRST") != 1:
        raise ValueError("missing, unaligned or non-pristine loader return slot")
    if not any(s["file_offset"] <= off and off + len(magic) <= s["file_offset"] + s["file_bytes"]
               and s["protection"] & 4 for s in result["segments"]):
        raise ValueError("return slot is outside a mapped executable segment")
    if not re.search(rb"Darwin Kernel Version [^\0\n]{1,250}xnu-12377\.121\.6\b", blob):
        raise ValueError("kernel does not advertise the workspace XNU 12377.121.6 version")
    if target==16:
        from cache_checkpoint import qualify as cache_qualify
        cache_qualify(path,blob,result,check_entry(blob,result,off,5))
        return result
    if target in (10,11,31):
        from c_checkpoint import qualify
        qualify(path,blob,layout,result,check_entry(blob,result,off,5),ramdisk)
        return result
    if target != 1:
        result["early_review"] = inspect_early(blob, result)
    sites = check_entry(blob, result, off, target)
    if target == 5:
        from mmu import replay
        result["bootstrap_mmu"] = replay(blob, result, sites)
    return result


def prepare(tmp, common, payload, target, mmu=None, kernel_digest=None, ram_root=False):
    target_number(target)
    src = tmp / "xnuloader"
    board = tmp / "devices/ace6"
    for name in ("efi.h", "loader.c"):
        common_file(common, "xnuloader/" + name, src / name)
    subprocess.run(["git", "apply", "--whitespace=nowarn", "--include=xnuloader/loader.c",
                    "--include=xnuloader/efi.h", str(REFERENCE / "patches/kernel-common.patch")],
                   cwd=tmp, check=True,env={**os.environ,"GIT_CEILING_DIRECTORIES":str(tmp.resolve().parent)})
    if (src/"loader.c").read_bytes().count(b'#include "../devices/ace6/early-loader-contract.h"')!=1:
        raise ValueError("pinned Ace 6 reference patch did not reach the private loader")
    copy_reference(board, ["early-loader-entry.h", "early-loader-contract.h", "smp/Topology.h"])
    shutil.copyfile(REFERENCE / "patches/kernel-files/xnuloader/return-path.h", src / "return-path.h")
    shutil.copyfile(PORT / "cpu-topology.h", src / "cpu-topology.h")
    shutil.copyfile(PORT / "identity26.h", src / "identity.h")
    shutil.copyfile(LOCAL / "identity_v57.h", src / "identity_v57.h")
    abi = (LOCAL / "loader_01_base_log_dt.inc").read_text(encoding="utf-8")
    if not re.search(r"^#define BOOT_LINE_LENGTH 1024$", abi, re.M):
        raise ValueError("workspace boot_args ABI changed")
    loader = src / "loader.c"
    replace_once(loader, "#define BOOT_LINE_LENGTH 608", "#define BOOT_LINE_LENGTH 1024")
    if target in (5,10,11,16,31):
        if target==16:
            from cache_checkpoint import mmu as validate_cache_mmu
            validate_cache_mmu(kernel_digest,mmu)
        elif target in (10,11,31):
            from c_checkpoint import validate_mmu as validate_c_mmu
            validate_c_mmu(kernel_digest,mmu,ram_root)
        else:
            validate_mmu(kernel_digest,mmu)
        anchor="\tba->deviceTreeLength = dt_len;"
        # Bind what the release assembly reads to the same values used in
        # replay. Do this while still in EFI, before changing CPU registers.
        guard=f"""
    _Static_assert(__builtin_offsetof(struct boot_args, virtBase) == 8 &&
        __builtin_offsetof(struct boot_args, physBase) == 16 &&
        __builtin_offsetof(struct boot_args, memSize) == 24 &&
        __builtin_offsetof(struct boot_args, bootFlags) == 0x470 &&
        __builtin_offsetof(struct boot_args, memSizeActual) == 0x478, "XNU 26 boot_args ABI");
    if (ba->revision != 2 || ba->version != 2 || ba->virtBase != {mmu['virt']}ULL ||
        ba->physBase != {mmu['window']}ULL || ba->memSize != {mmu['bytes']}ULL ||
        ba->memSizeActual != ba->memSize || ba->bootFlags != 0 ||
        ba_pa != {mmu['boot_args']}ULL || ba->topOfKernelData != {mmu['top']}ULL ||
        ba->deviceTreeP != dt_pa-slide || dt_len == 0 || dt_len > dt_max ||
        (READ_SYSREG(ID_AA64MMFR0_EL1) & 15) < 2) {{
        print("PLQ110 MMU boot arguments differ; XNU skipped.\\n"); return 0;
    }}
    const volatile uint64_t *tables = (const volatile uint64_t *)(uintptr_t){mmu['table_pool'][0]}ULL;
    for (unsigned i = 0; i < {(int(mmu['table_pool'][1],0)-int(mmu['table_pool'][0],0))//8}; i++)
        if (tables[i] != 0) {{ print("PLQ110 bootstrap table pool is not clear.\\n"); return 0; }}
    print("PLQ110 MMU boot arguments match the host page-table replay.\\n");
"""
        replace_once(loader,anchor,anchor+guard)
    # The hardware type in /arm-io is independent of the iOS firmware identity.
    replace_once(loader, '"platform-name", "t8015"', '"platform-name", "t8150"')
    replace_once(loader, '"chip-id", 0x8015', '"chip-id", 0x8150')
    replace_once(loader, '"board-id", 0x06', '"board-id", 0x08')
    early = board / "early-loader-entry.h"
    if target in (10,11,16,31):
        if target==11:
            from platform_checkpoint import MARKER
        elif target in (16,31):
            from c_checkpoint import BOUNDED_MARKER as MARKER
            replace_once(board/"early-loader-contract.h","o->checkpoint == 21 || o->checkpoint == 11",
                         f"o->checkpoint == {target} || o->checkpoint == 21 || o->checkpoint == 11")
        else:
            from c_checkpoint import MARKER
            replace_once(board/"early-loader-contract.h","o->checkpoint == 21 || o->checkpoint == 11",
                     "o->checkpoint == 10 || o->checkpoint == 21 || o->checkpoint == 11")
        anchor='if (loader_ctx[CTX_REASON] == 2 && loader_ctx[CTX_ESR] == options.checkpoint) {'
        replace_once(early,anchor,anchor+'\n        print("'+MARKER+'\\n");')
        # The same-CPU return tables map only one 2 MiB block. The stub turns
        # translation off within its first 32 bytes. Reject a crossing in EFI.
        anchor='/* Give the kernel the address of our return stub and the checkpoint to stop at. */'
        replace_once(loader,anchor,'unsigned plq110_return_slot = 0;\n    '+anchor)
        anchor='/* --- boot_args ------------------------------------------------------ */'
        replace_once(loader,anchor,'if (!plq110_return_slot) { print("PLQ110 missing C return slot.\\n"); return 0; }\n    '+anchor)
        anchor='q[3] = slide;'
        replace_once(loader,anchor,anchor+"""
            if (q[1] < 0xbe360000ULL || q[1] >= 0xc8400000ULL ||
                (q[1] & 0x1fffffULL) > 0x1fffc0ULL || kernel_mpidr != this_mpidr ||
                ((volatile uint64_t *)q)[2] != PLQ110_C_TARGET || ((volatile uint64_t *)q)[3] != slide) {
                print("PLQ110 C return stub outside the reviewed heap.\\n"); return 0;
            }
            plq110_return_slot = 1;
""".replace("PLQ110_C_TARGET",str(target)))
    shutil.copyfile(PORT / "payload-integrity.h", board / "payload-integrity.h")
    early.write_bytes(b'#include "payload-integrity.h"\n' + early.read_bytes())
    replace_once(early, "if (!ace6_launch_options_valid(&options))",
                 f"if (!ace6_launch_options_valid(&options) || (options.checkpoint != {target} && options.checkpoint != 999))")
    if target in (11,16,31):
        replace_once(early,f"(options.checkpoint != {target} && options.checkpoint != 999)",f"options.checkpoint != {target}")
    # Refuse a payload from a different pack before entering the reference
    # parser. CRC detects transport mistakes; it does not authenticate code.
    anchor = "    if (!ace6_payload_allows_checkpoint("
    check = f"""    if (options.payload_bytes != {len(payload)}ULL) {{
        print("PLQ110 payload length differs: %d bytes\\n", options.payload_bytes);
        return invalid;
    }}
    uint32_t crc = plq110_payload_crc32((const uint8_t *)(uintptr_t)ACE6_PAYLOAD_BASE, options.payload_bytes);
    if (crc != 0x{zlib.crc32(payload):08x}u) {{
        print("PLQ110 payload CRC32 mismatch: %x expected %x\\n", (uint64_t)crc, (uint64_t)0x{zlib.crc32(payload):08x}u);
        return invalid;
    }}
    print("PLQ110 payload CRC32 verified: %x\\n", (uint64_t)crc);
"""
    replace_once(early, anchor, check + anchor)
    if ram_root and target!=31:
        from ram_root_contract import inspect_payload,prepare_loader_headers,prepare_loader_source
        if target!=10: raise ValueError("wrong RAM disk checkpoint")
        inspect_payload(payload)
        prepare_loader_headers(board)
        prepare_loader_source(src/"loader.c")
    return src


def build(common, kernel, inputs, output, target=1, root_disk=None):
    verify_reference()
    _, facts = report(inputs)
    from ram_root_contract import ROOT_BYTES,ROOT_SHA256,CMDLINE as ROOT_CMD,WINDOW_STAMP,verify_component
    if root_disk and (target not in (10,31) or digest(root_disk)!=ROOT_SHA256 or root_disk.stat().st_size!=ROOT_BYTES):
        raise ValueError("the PLQ110 root carrier requires the fixed 4 MiB root and a reviewed C profile")
    disk=read_bounded(root_disk,ROOT_BYTES) if root_disk else b""
    inspection = inspect_kernel(kernel, facts["layout"], target, disk)
    clang, linker = tool("clang"), tool("lld-link")
    if output.exists():
        raise ValueError("output directory exists; select a new directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as work, tempfile.TemporaryDirectory() as source:
        tmp, dest = Path(source), Path(work) / "publish"
        dest.mkdir()
        xnup = dest / "ace6-xnu26.xnup"
        # The XNUP fallback is always CP1. The checked EFI explicitly passes
        # the one enabled target to run_kernel(1, target) via its DXE options.
        cmdline=ROOT_CMD if root_disk else CMDLINE
        subprocess.run([sys.executable, str(LOCAL / "mkpayload.py"), "-o", str(xnup), "--cmdline", cmdline,
                        "--exact-cmd", cmdline, "--checkpoint", "1", "--require",
                        "kernel=" + inspection["kernel_sha256"], *(["--require","ramdisk="+ROOT_SHA256] if root_disk else []),
                        "kernel=" + str(kernel), *(["ramdisk="+str(root_disk)] if root_disk else [])], check=True)
        if not root_disk:
            subprocess.run([sys.executable, str(REFERENCE / "validate-early-payload.py"), str(xnup),
                            "--launch-checkpoint", str(target)], stdout=subprocess.DEVNULL, check=True)
        src = prepare(tmp, common, read_bounded(xnup, 49_000_000), target,
                      inspection.get("bootstrap_mmu"), inspection["kernel_sha256"], bool(root_disk))
        if target==11:
            from platform_checkpoint import build_guards
            build_guards(src,kernel,inspection,inputs/"runtime.dtb")
        elif target==16:
            from cache_checkpoint import build_guards
            build_guards(src,kernel,inspection,inputs/"runtime.dtb")
        elif target==31:
            from clock_checkpoint import build_guards
            if root_disk:
                build_guards(src,kernel,inspection,inputs/"runtime.dtb",target,root_disk=root_disk)
                contract=root_contract(target)
                contract.prepare_loader_headers(tmp/"devices/ace6",xnup)
                contract.prepare_loader_source(src/"loader.c")
            else:
                build_guards(src,kernel,inspection,inputs/"runtime.dtb",target)
        obj, efi = tmp / "loader.obj", dest / "ace6-xnu26.efi"
        subprocess.run([clang, "--target=aarch64-unknown-windows", "-DHAKIOS_ACE6_EARLY=1",
                        "-DHAKIOS_ACE6_HIGH_RAM=1", *(["-DHAKIOS_ACE6_EXPANDED_RAM=1","-DHAKIOS_ACE6_RAM_ROOT=1"] if root_disk else []),
                        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                        "-fshort-wchar", "-mgeneral-regs-only", "-O1", "-Wall", "-Wextra", "-Werror",
                        "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-unused-const-variable",
                        "-c", str(src / "loader.c"), "-o", str(obj)], check=True)
        subprocess.run([linker, "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
                        "/base:0", "/dynamicbase", "/timestamp:0", "/out:" + str(efi), str(obj)], check=True)
        data = efi.read_bytes()
        pe, = struct.unpack_from("<I", data, 60)
        stamp = struct.pack("<5Q", 0x314e495736454341, 0x900000000, 0x940000000, 0x3248434e554c3641, 2)
        if root_disk:
            stamp=WINDOW_STAMP
            root_contract(target).verify_component(data)
        if (data[pe:pe + 6] != b"PE\0\0\x64\xaa" or struct.unpack_from("<H", data, pe + 92)[0] != 10
                or data.count(stamp) != 1):
            raise ValueError("invalid AArch64 EFI or ABI v2 RAM window")
        record = dict(device="PLQ110", reference=DEVICE_REV, common_loader=COMMON_REV,
                      boot_line_bytes=1024, identity="v57", checkpoints=[999, target], launch_checkpoint=target,
                      kernel=inspection, inputs=facts, sha256={p.name: digest(p) for p in (efi, xnup)},
                      hardware_boot_tested=False)
        if target==11: record.update(checkpoints=[11],diagnostic="platform-cp11")
        if target==16: record.update(checkpoints=[16],diagnostic="cache-return-cp16")
        if target==31: record.update(checkpoints=[31],diagnostic="clock-config-cp31")
        if root_disk:
            record.update(checkpoints=[target],diagnostic=f"ram-root-cp{target}")
        (dest / "manifest.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        dest.rename(output)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--common", required=True, type=Path)
    p.add_argument("--kernel", required=True, type=Path)
    p.add_argument("--inputs", type=Path, default=ROOT / "out/ace6/private")
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--launch-checkpoint", type=int, choices=TARGETS, default=1)
    p.add_argument("--ram-root",type=Path,help="fixed PLQ110 APFS image for a qualified root profile")
    a = p.parse_args()
    try:
        build(a.common.resolve(), a.kernel.resolve(), a.inputs.resolve(), a.out.resolve(), a.launch_checkpoint, a.ram_root.resolve() if a.ram_root else None)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        p.exit(1, f"loader: {e}\n")
    print("Built the matched EFI and XNUP. Neither file is an Android boot image.")


if __name__ == "__main__":
    main()
