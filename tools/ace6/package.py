#!/usr/bin/env python3
"""Build and independently inspect a private PLQ110 checkpoint boot image."""

import argparse
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

from board import ROOT, REFERENCE, load_module, report
from hardware import check_dtb, read_bounded
from sources import digest, tool, verify_reference
from profiles import names
from checkpoint import ROOT_PROFILES, bundle_target, root_contract, target_number


PAGE = 4096
FD_SIZE = 0x400000
MAILBOX = FD_SIZE - PAGE
FD_BASE = 0xa7000000
MAX_IMAGE = 64 << 20
TAG = b"AC6TAIL1"


def fail_if(bad, message):
    if bad:
        raise ValueError(message)


def verify_fd(fd, efi, result_screen=False, require_timer=True, usb_id=None, checkpoint=1, irq_observe=None, ram_root=False, virtual_timer=None):
    target_number(checkpoint)
    fail_if(len(fd) != FD_SIZE or fd[MAILBOX:MAILBOX+8] != TAG or
            fd[MAILBOX+8:] != b"\xff" * (PAGE-8), "invalid or non-pristine FD mailbox")
    size, = struct.unpack_from("<H", fd, 48)
    fail_if(not 64 <= size <= PAGE or size % 2 or sum(struct.unpack_from(f"<{size//2}H", fd)) & 0xffff,
            "invalid firmware volume header checksum")
    branch, = struct.unpack_from("<I", fd)
    fail_if(branch >> 26 != 5 or not size <= (branch & 0x3ffffff)*4 < MAILBOX, "invalid SEC entry branch")
    v = load_module(REFERENCE / "verify-stage1-dispatch.py")
    outer = v.files(fd[:MAILBOX])
    if checkpoint in (10,11,16,31):
        if checkpoint==11:
            from platform_checkpoint import MARKER,TREE_MARKER
            from cp11_replay import efi_pairs
            efi_pairs(efi)
            fail_if(TREE_MARKER.encode() not in efi or ram_root,"wrong CP11 platform validation")
        elif checkpoint==16:
            from c_checkpoint import BOUNDED_MARKER as MARKER
            from cache_checkpoint import ENTRY,RETURN,bp
            bp.efi_context(efi)
            fail_if(ram_root or any(s.encode() not in efi for s in (ENTRY,RETURN)) or
                    b"PLQ110 CP16 cache L1D=%x L1I=%x" not in efi,"missing typed CP16 return")
        elif checkpoint==31:
            from clock_checkpoint import CP31_ENTRY,CP31_RETURN
            from c_checkpoint import BOUNDED_MARKER as MARKER
            from cp11_replay import efi_pairs
            efi_pairs(efi)
            fail_if(any(s.encode() not in efi for s in (CP31_ENTRY,CP31_RETURN)),
                    "missing CP31 clock configuration or returned boot-CPU readback")
        else:
            from c_checkpoint import MARKER
        sec=v.only_section(outer[v.SEC][1],0x12)
        records=(struct.pack("<32s2Q",b"DXE_Heap",0xbe360000,0xc8400000-0xbe360000),
                 struct.pack("<32s2Q",b"HighRam_MapOnly",0x900000000,(6 if ram_root else 1)<<30))
        fail_if(any(sec.count(r)!=1 for r in records) or any(s not in efi for s in
                (MARKER.encode(),b"PLQ110 missing C return slot.",b"PLQ110 C return stub outside the reviewed heap.")),
                "standalone C checkpoint has different address ranges or return guards")
    containers = [data for kind, data in outer.values() if kind == 0x0b]
    fail_if(len(outer) != 2 or v.SEC not in outer or len(containers) != 1, "unexpected outer FV inventory")
    wrappers = [raw for typ, _, raw in v.sections(containers[0]) if typ == 2]
    fail_if(len(wrappers) != 1 or v.guid(wrappers[0][4:20]) != v.LZMA, "unexpected FV decoder")
    wrapper = wrappers[0]
    off, attr = struct.unpack_from("<HH", wrapper, 20)
    fail_if(not 24 <= off < len(wrapper) or attr != 1, "invalid guided section")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
    decoded = decoder.decompress(wrapper[off:], max_length=FD_SIZE+1)
    fail_if(len(decoded) > FD_SIZE or not decoder.eof or decoder.unused_data, "invalid nested FV stream")
    inner = v.files(v.only_section(decoded, 0x17))
    fail_if(set(inner) != {v.CORE, v.PCD, v.CPU, v.FB, v.DIAG, v.APRIORI, v.EARLY_LOADER},
            "unexpected inner FV inventory")
    fail_if(inner[v.EARLY_LOADER][0] != 2 or v.only_section(inner[v.EARLY_LOADER][1], 0x19) != efi,
            "the EFI in the compiled FD differs from the paired loader")
    driver = v.only_section(inner[v.DIAG][1], 0x10)
    if irq_observe is not None:
        names=(b"PLQ110 GIC %a D ctl=",b"PLQ110 GIC %a PPI27",b"PLQ110 GIC %a CPU sre=")
        fail_if(any((s in driver)!=irq_observe for s in names),"wrong read-only GIC observation firmware")
    if checkpoint==16:
        from cache_checkpoint import CPU_GUARD
        fail_if(not result_screen or not usb_id or b"PLQ110 VT guard hz=" in driver or
                CPU_GUARD.encode() not in driver or b"PLQ110 GIC %a PPI27" not in driver,
                "CP16 missing isolated physical CPU survey")
    if checkpoint==31:
        required=(b"PLQ110 VT wait target=",b"PLQ110 VT deadline cycle and restore %a",
                  b"PLQ110 CPU cache selector restored %a",b"PLQ110 GIC %a PPI27")
        if ram_root:
            fail_if(any(s in driver for s in required[:3]),"active timer probe in root-only CP31 firmware")
            required=required[3:]
        fail_if(not result_screen or not usb_id or any(s not in driver for s in required),
                "CP31 missing the qualification and return observers")
    if virtual_timer is not None:
        markers=(b"PLQ110 VT guard hz=",b"PLQ110 VT %a count=",b"PLQ110 VT deadline cycle and restore %a")
        fail_if(any((name in driver)!=virtual_timer for name in markers),"incorrect boot CPU virtual timer profile")
    fail_if((b"getvar:ace6-log" in driver) != (usb_id is not None), "unexpected USB log profile")
    if usb_id is not None:
        fail_if(not result_screen or ("AC6L"+usb_id).encode()+bytes(1) not in driver or
                b"FAILread-only diagnostic" not in driver, "wrong USB log descriptor or service")
    fail_if(require_timer and b"PLQ110 display hold uses the Arm counter." not in driver, "older diagnostic has no Arm timer hold")
    v.verify_launch_stamp(driver, checkpoint)
    legacy=f"PLQ110 CP{checkpoint} result stays on screen for 30 seconds.".encode() in driver
    checked=f"PLQ110 CP{checkpoint} display hold requested for 30 seconds.".encode() in driver
    fail_if(int(legacy)+int(checked)!=int(result_screen) or
            (checked and b"PLQ110 framebuffer check %a" not in driver),"unexpected result display in DXE")
    if ram_root:
        root_contract(checkpoint).verify_pair(efi,driver)
    fail_if(v.verify_window_stamp(driver,ram_root,ram_root) != v.verify_window_stamp(efi,ram_root,ram_root),
            "unmatched memory-window ABI")
    fail_if(v.only_section(inner[v.APRIORI][1], 0x19) != v.PCD.bytes_le, "unexpected DXE bootstrap")
    provided = set(v.PROVIDES[v.PCD])
    order = [v.PCD]
    pending = {guid: v.only_section(inner[guid][1], 0x13) for guid in v.PROVIDES if guid != v.PCD}
    while pending:
        ready = next((guid for guid, expr in pending.items() if v.ready(expr, provided)), None)
        fail_if(ready is None, "DXE dependencies cannot be satisfied")
        order.append(ready)
        provided.update(v.PROVIDES[ready])
        del pending[ready]
    fail_if(order[-1] != v.DIAG, "diagnostic driver does not run last")
    return [str(guid) for guid in order]


def build_shim(length):
    with tempfile.TemporaryDirectory() as tmp:
        obj, raw = Path(tmp) / "shim.o", Path(tmp) / "shim.bin"
        subprocess.run([tool("clang"), "--target=aarch64-linux-gnu", "-c", f"-DXNUP_BYTES={length}",
                        str(ROOT / "devices/ace6/boot-tail.S"), "-o", str(obj)], check=True)
        subprocess.run([tool("llvm-objcopy"), "-j", ".text", "-O", "binary", str(obj), str(raw)], check=True)
        return raw.read_bytes()


def assemble(body, dtb):
    kernel = gzip.compress(body, compresslevel=9, mtime=0) + dtb
    hdr = bytearray(PAGE)
    hdr[:8] = b"ANDROID!"
    struct.pack_into("<4I", hdr, 8, len(kernel), 0, 0, 1584)
    struct.pack_into("<I", hdr, 40, 4)
    return bytes(hdr) + kernel + bytes(-len(kernel) % PAGE)


def verify_image(image, shim, fd, xnup, dtb):
    fail_if(not PAGE < len(image) <= MAX_IMAGE or image[:8] != b"ANDROID!", "invalid Android boot image")
    size, rd, osver, header = struct.unpack_from("<4I", image, 8)
    hdr = bytearray(PAGE)
    hdr[:8] = b"ANDROID!"
    struct.pack_into("<4I", hdr, 8, size, 0, 0, 1584)
    struct.pack_into("<I", hdr, 40, 4)
    fail_if((rd, osver, header) != (0, 0, 1584) or image[:PAGE] != hdr, "unexpected Android v4 header")
    fail_if(len(image) != PAGE+size+(-size % PAGE) or any(image[PAGE+size:]), "invalid Android v4 padding")
    total = len(shim)+len(fd)+len(xnup)
    fail_if(not 8 < len(xnup) <= (49 << 20) or xnup[:4] != b"XNUP" or
            struct.unpack_from("<I", xnup, 4)[0]+8 != len(xnup), "invalid XNUP length")
    fail_if(not 64 <= len(shim) <= PAGE or len(shim) % 16 or shim[56:60] != b"ARM\x64" or
            struct.unpack_from("<QQ", shim, 8) != (FD_BASE, total), "invalid arm64 Image header")
    fail_if(len(fd) != FD_SIZE or total >= MAX_IMAGE, "unexpected kernel carrier size")
    dec = zlib.decompressobj(31)
    body = dec.decompress(image[PAGE:PAGE+size], total+1)
    fail_if(not dec.eof or dec.unused_data != dtb or len(body) != total, "invalid gzip member or appended DTB")
    view = memoryview(body)
    fail_if(view[:len(shim)] != shim or view[len(shim):len(shim)+FD_SIZE] != fd or
            view[len(shim)+FD_SIZE:] != xnup, "decompressed Image differs from the matched components")
    check_dtb(dtb)


def package(mu, inputs, bundle, out, result_screen=False, usb_log=False, build_tag=""):
    verify_reference()
    result_screen = result_screen or usb_log
    _, facts = report(inputs)
    vendor, build_name = names(True,result_screen,usb_log,build_tag)
    pkg = mu / "Platforms" / vendor / "ace6Pkg"
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    checkpoint = bundle_target(manifest)
    fail_if(checkpoint != 1 and not (usb_log and build_tag), "this checkpoint requires a tagged USB log image")
    fail_if(json.loads((pkg / "board-inputs.json").read_text(encoding="utf-8")) != facts or
            manifest["inputs"] != facts or (pkg / "bundle-sha256.txt").read_text().strip() != digest(bundle / "manifest.json"),
            "the staged board, captures or loader bundle differ")
    efi = read_bounded(bundle / "ace6-xnu26.efi", 2 << 20)
    xnup = read_bounded(bundle / "ace6-xnu26.xnup", 49_000_000)
    for name, data in (("ace6-xnu26.efi", efi), ("ace6-xnu26.xnup", xnup)):
        fail_if(hashlib.sha256(data).hexdigest() != manifest["sha256"][name], "loader bundle changed")
    descriptor = json.loads((pkg/"usb-log.json").read_text()) if usb_log else None
    fd = read_bounded(mu / "Build" / build_name /
                      "DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd", FD_SIZE)
    ram_root=manifest.get("diagnostic") in ROOT_PROFILES
    if ram_root:
        root_evidence=root_contract(checkpoint).inspect_payload(xnup)
    order = verify_fd(fd, efi, result_screen, usb_id=descriptor["id"] if usb_log else None,
                      checkpoint=checkpoint,ram_root=ram_root)
    shim = build_shim(len(xnup))
    dtb = read_bounded(inputs / "runtime.dtb", 16 << 20)
    fail_if(hashlib.sha256(dtb).hexdigest() != facts["sha256"]["runtime.dtb"], "runtime DTB changed while packaging")
    image = assemble(shim+fd+xnup, dtb)
    verify_image(image, shim, fd, xnup, dtb)
    record = dict(model="PLQ110", checkpoint=checkpoint, includes_userland=False, hardware_tested=False,
                  android_header=4, fd_bytes=len(fd), image_bytes=len(image), dispatch_order=order,
                  result_display_seconds=30 if result_screen else 8,
                  sha256={k: hashlib.sha256(v).hexdigest() for k,v in
                          (("image",image), ("shim",shim), ("firmware",fd), ("xnup",xnup), ("runtime_dtb",dtb))})
    if checkpoint==11: record.update(diagnostic="platform-cp11")
    if checkpoint==16: record.update(diagnostic="cache-return-cp16")
    if checkpoint==31: record.update(diagnostic="clock-config-cp31")
    if ram_root:
        record.update(diagnostic=f"ram-root-cp{checkpoint}",includes_userland=True,userland_execution_enabled=False,
                      root_sha256=root_evidence["root_sha256"])
    if usb_log:
        record["usb_log"] = descriptor
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        raise ValueError("output exists; select a new directory")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        dest = Path(tmp) / "private"
        dest.mkdir()
        target = dest / f"ace6-xnu26-checkpoint{checkpoint}.img"
        target.write_bytes(image)
        fail_if(digest(target) != record["sha256"]["image"], "disk read-back mismatch")
        (dest / "manifest.json").write_text(json.dumps(record, indent=2)+"\n", encoding="utf-8")
        dest.rename(out)
    return record


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mu", required=True, type=Path)
    p.add_argument("--bundle", required=True, type=Path)
    p.add_argument("--inputs", type=Path, default=ROOT / "out/ace6/private")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--result-screen", action="store_true")
    p.add_argument("--usb-log", action="store_true")
    p.add_argument("--build-tag", default="")
    a = p.parse_args()
    try:
        result = package(a.mu.resolve(), a.inputs.resolve(), a.bundle.resolve(), a.out.resolve(), a.result_screen, a.usb_log, a.build_tag)
    except (OSError, KeyError, ValueError, struct.error, zlib.error, lzma.LZMAError, subprocess.SubprocessError) as e:
        p.exit(1, f"package: {e}\n")
    print(f"PLQ110 v4 image verified, {result['image_bytes']} bytes, SHA-256 {result['sha256']['image']}")


if __name__ == "__main__":
    main()
