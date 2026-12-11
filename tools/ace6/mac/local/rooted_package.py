"""Build and verify the isolated CP20 RAM package from the reviewed child and CP31 parent."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from uuid import UUID
from collections import Counter

import host
from board import REFERENCE, load_module
from fw_survey import unpack
from hardware import read_bounded
from layout import ACE, require, sha
import package
from profiles import names
from ram_root_contract import ROOT_BYTES, ROOT_FNV1A64, ROOT_SHA256, WINDOW_STAMP


BASE = host.ROOT / ACE
MU = BASE / "mu"
PARENT_BOARD = MU / "Platforms/PLQ110UsbLog_rootconfig/ace6Pkg"
PARENT_FV = MU / "Build/ace6UsbLog_rootconfig/DEBUG_CLANGPDB/FV"
PARENT_FD = "cfa95125424e11331820f0053efb9f7cd96fc0ad8ca99adf4f6e7e41f9ffb8b5"
PARENT_IMAGE = "f1ccf344c5f60d13698f07292b50e739186766ac92baefa1c7791bfa88e6ddf0"
PARENT_INPUTS = "72416b9d84878923f86722e6ddff8d1c0e6a9544ccbd21109d3bbfd27d53220a"
RUNTIME_DTB = "64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3"
PAIR = BASE / "mac-build/rooted-cp20-lMF82VCj/pair-cpUOgXTF"
PAYLOAD = BASE / "mac-build/clock-kernel-z9aeb6yj/stage0-host.xnup"
EFI_SHA = "bc6f47a20f901a552755b9d23ce4c540f037257353b34e4448574b0ab59a621e"
PAYLOAD_SHA = "f7f8c1abe94328bccd1560d7b2e5ce961e4e564ce48426a768d1009eb354459c"
KERNEL_SHA = "2ee8225a21a24b5f3a4cbd485c8a70480d1db560f7697c030f4fc330af73ae91"
HEADERS = {"early-loader-contract.h": "228e5b95475ededb7115bb3fe441cac61fd31c527ccbd5553ea9a1716098ce3e",
           "ram-root-profile.h": "66469271871f24d3f7226ae08a0c7483c95117ce3dfc8557da3700602c137a29"}
IMAGE = "ace6-xnu26-checkpoint20.img"
FD = "rooted-cp20.fd"
CONTAINER = UUID("4a722f69-090c-4a2d-a29d-3ac2b37e8d7e")

BOARD_FILES = (
    "ace6.dsc", "ace6.fdf", "board-inputs.json", "stage1-layout.json", "usb-log.json",
    "bundle-sha256.txt", "Assets/loader.efi", "Include/Silicium-stage1.dsc.inc",
    "Library/MemoryMapLib/MemoryMapLib.c", "Library/MemoryMapLib/MemoryMapLib.inf",
    "Library/PlatformSecLib/PlatformEntry.S", "Library/PlatformSecLib/PlatformSecLib.c",
    "Library/PlatformSecLib/PlatformSecLib.inf",
) + tuple("Diagnostic/" + name for name in (
    "Diagnostic.c", "Diagnostic.inf", "Dwc3Core.c", "Dwc3Endpoint.c", "ExpandedRamProbe.inc",
    "LaunchConfig.h", "LogDescriptors.inc", "LogDma.h", "LogId.h", "LogUsb.c", "LogUsb.h",
    "PlatformUsbfnLib.c", "RamMapProbe.h", "TouchStateProbe.h", "TouchStateProbe.inc",
    "UsbContext.h", "UsbCoreReset.h", "UsbGate.h", "UsbReport.h", "UsbWrapper.h",
    "UsbfnDwc3Dxe.c", "UsbfnDwc3Dxe.h", "early-loader-contract.h", "ram-root-profile.h",
    "return-path.h", "trace.h", "Device/Dwc3.h", "Library/PlatformUsbfnLib.h",
))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def paths(tag):
    require(bool(tag), "choose a new tagged CP20 build")
    vendor, build = names(True, True, True, tag)
    return MU / "Platforms" / vendor / "ace6Pkg", MU / "Build" / build / "DEBUG_CLANGPDB/FV", BASE / ("usb-log-" + tag)


def parent_files():
    found = {}
    h = hashlib.sha256()
    for name in sorted(BOARD_FILES):
        data = read_bounded(PARENT_BOARD / name, 256 << 10)
        h.update(name.encode("ascii") + b"\0" + hashlib.sha256(data).digest())
        found[name] = data
    require(h.hexdigest() == PARENT_INPUTS, "rootconfig staged source differs from the reviewed board")
    return found


def inspect_payload(raw):
    p = memoryview(raw)
    require(len(p) == 24892464 and struct.unpack_from("<4sI", p) == (b"XNUP", len(p) - 8), "wrong CP20 XNUP header")
    at = 8
    for name, size, expected in ((b"kernel", 20697976, KERNEL_SHA), (b"ramdisk", ROOT_BYTES, ROOT_SHA256),
                                 (b"cmdline", 20, b"cpus=1 bootcpu=0 -v\0"), (b"checkpoint", 2, b"1\0")):
        require(struct.unpack_from("<16sII", p, at) == (name.ljust(16, b"\0"), size, 0), "wrong XNUP member")
        start = at + 24
        member = p[start:start+size]
        at = start + ((size + 15) & ~15)
        require(not any(p[start+size:at]), "nonzero XNUP padding")
        if isinstance(expected, str):
            require(digest(member) == expected, "wrong " + name.decode() + " digest")
        else:
            require(member == expected, "wrong XNUP boot setting")
        if name == b"ramdisk":
            require(struct.unpack_from("<4sIQ", member, 32) == (b"NXSB", 4096, 1024), "wrong APFS geometry")
    require(p[at:] == bytes(24) and digest(raw) == PAYLOAD_SHA, "wrong end or digest of CP20 carrier")


def pair_inputs():
    efi = read_bounded(PAIR / "rooted-cp20.efi", 256 << 10)
    require(len(efi) == 95232 and digest(efi) == EFI_SHA, "different CP20 child")
    headers = {name: read_bounded(PAIR / "source/devices/ace6" / name, 16384) for name in HEADERS}
    require(all(digest(data) == HEADERS[name] for name, data in headers.items()), "different paired contract headers")
    pair = json.loads(read_bounded(PAIR / "pair.json", 4096))
    require((pair["checkpoint"], pair["bytes"], pair["efi_sha256"], pair["carrier_sha256"],
             pair["kernel_sha256"], pair["apfs_sha256"]) ==
            (20, len(efi), EFI_SHA, PAYLOAD_SHA, KERNEL_SHA, ROOT_SHA256), "incorrect paired manifest")
    carrier = read_bounded(PAYLOAD, 26 << 20)
    inspect_payload(carrier)
    return efi, headers, carrier


def substitute(data, old, new):
    require(data.count(old) == 1, "unexpected original staged source")
    return data.replace(old, new)


def guarded_diagnostic(data):
    data = substitute(data, b"#define PLQ110_XNUP_BYTES 24892224ULL",
                       b"#define PLQ110_XNUP_BYTES 24892464ULL")
    start = data.index(b"STATIC BOOLEAN GicIdentityMapped (UINT64 Pa)")
    end = data.index(b"STATIC BOOLEAN GicObserve (", start)
    fun = data[start:end]
    fun = substitute(fun, b"UINT64 Saved, Result;", b"UINT64 Saved, Result, After;")
    fun = substitute(fun, b': "=r"(Result)', b': "=&r"(Result)')
    restore = b'__asm__ volatile ("msr par_el1, %0\\n isb" : : "r"(Saved) : "memory");'
    fun = substitute(fun, restore, b'__asm__ volatile ("msr par_el1, %1\\n isb\\n mrs %0, par_el1" : "=&r"(After) : "r"(Saved) : "memory");')
    fun = substitute(fun, b"return !(Result & 1)", b"return After == Saved && !(Result & 1)")
    return data[:start] + fun + data[end:]


def staged_inputs(tag):
    files = parent_files()
    efi, headers, _ = pair_inputs()
    files["Diagnostic/Diagnostic.c"] = guarded_diagnostic(files["Diagnostic/Diagnostic.c"])
    for name, data in headers.items():
        files["Diagnostic/" + name] = data
    files["Assets/loader.efi"] = efi
    files["Diagnostic/LaunchConfig.h"] = substitute(files["Diagnostic/LaunchConfig.h"],
        b"#define ACE6_LAUNCH_CHECKPOINT 31", b"#define ACE6_LAUNCH_CHECKPOINT 20")
    files["ace6.dsc"] = substitute(files["ace6.dsc"], b"Build/ace6UsbLog_rootconfig", ("Build/" + names(True, True, True, tag)[1]).encode())
    material = "\n".join((tag, PARENT_FD, EFI_SHA, PAYLOAD_SHA, *HEADERS.values(),
                           digest(files["Diagnostic/Diagnostic.c"]), RUNTIME_DTB))
    token = digest(material.encode("ascii"))[:16].upper()
    usb = json.loads(files["usb-log.json"])
    usb.update(id=token, serial="AC6L" + token)
    files["usb-log.json"] = (json.dumps(usb, indent=2) + "\n").encode()
    files["Diagnostic/LogId.h"] = (f'#define PLQ110_LOG_ID "{token}"\n#define PLQ110_LOG_SERIAL "AC6L{token}"\n').encode()
    layout = json.loads(files["stage1-layout.json"])
    layout["post_checkpoint_usb_log"] = usb
    files["stage1-layout.json"] = (json.dumps(layout, indent=2) + "\n").encode()
    files["bundle-sha256.txt"] = (sha(PAIR / "pair.json") + "\n").encode()
    return files, usb


def stage(tag):
    board, fv, out = paths(tag)
    require(not any(x.exists() for x in (board.parent, fv.parent.parent, out)), "use an unused private build tag")
    require(sha(PARENT_FV / "SILICIUM_UEFI.fd") == PARENT_FD and
            sha(BASE / "usb-log-rootconfig/ace6-xnu26-checkpoint31.img") == PARENT_IMAGE
            and sha(BASE / "private/runtime.dtb") == RUNTIME_DTB, "different parent FD, container or board")
    files, _ = staged_inputs(tag)
    board.mkdir(parents=True, mode=0o700)
    for name, data in files.items():
        dest = board / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as f:
            f.write(data)
    out.mkdir(mode=0o700)
    with host.firmware_tools() as (tools, run):
        run("build-fd.py", "--checkpoint", "--usb-log", "--build-tag", tag, "--mu", MU,
            "--basetools-bin", host.SOURCE / "bin", "--make-dir", tools)


def outer_container(fd):
    """Find the last compressed FFS using PI file sizes. The mailbox is outside the FV."""
    limit = package.MAILBOX
    require(len(fd) == package.FD_SIZE and fd[limit:] == package.TAG + b"\xff" * (package.PAGE - 8)
            and struct.unpack_from("<Q", fd, 32)[0] == limit, "wrong FD length, FV or AC6TAIL1 mailbox")
    at = (struct.unpack_from("<H", fd, 48)[0] + 7) & ~7
    while at + 24 <= limit:
        header = fd[at:at+24]
        require(header != b"\xff" * 24 and not (header[19] & 1), "missing or unexpected outer FFS")
        size = int.from_bytes(header[20:23], "little")
        require(24 <= size <= limit-at, "bad outer FFS extent")
        if header[:16] == CONTAINER.bytes_le:
            require(header[18] == 0x0b and header[23] == 0xf8
                    and not fd[at+size:limit].strip(b"\xff"), "unexpected data after outer container")
            return at
        at = (at + size + 7) & ~7
    raise ValueError("outer container missing")


def replace_container(parent, standalone):
    at = outer_container(parent)
    require(len(standalone) >= 24 and standalone[:16] == CONTAINER.bytes_le
            and standalone[18] == 0x0b and standalone[23] == 7 and not (standalone[19] & 1)
            and int.from_bytes(standalone[20:23], "little") == len(standalone)
            and at + len(standalone) <= package.MAILBOX, "invalid replacement container FFS")
    header = bytearray(standalone[:24])
    header[23] ^= 0xff
    return (parent[:at] + bytes(header) + standalone[24:] + b"\xff" * (package.MAILBOX-at-len(standalone))
            + parent[package.MAILBOX:])


def assemble_fd(fv, work):
    """Keep the returned FD shell, SEC and five unchanged inner files. Replace driver and raw child only."""
    parent = read_bounded(PARENT_FV / "SILICIUM_UEFI.fd", package.FD_SIZE)
    require(digest(parent) == PARENT_FD, "unreviewed rootconfig parent FD")
    v = load_module(REFERENCE / "verify-stage1-dispatch.py")
    spec = read_bounded(PARENT_FV / "FVMAIN.inf", 8192).decode("ascii").splitlines()
    names_seen = set()
    for i, line in enumerate(spec):
        if not line.startswith("EFI_FILE_NAME = "):
            continue
        src = Path(line.partition(" = ")[2])
        rel = src.relative_to(PARENT_FV)
        require(len(rel.parts) == 3 and rel.parts[0] == "Ffs", "unexpected parent FFS path")
        guid = UUID(rel.parts[1][:36])
        require(guid not in names_seen, "duplicate parent FFS")
        names_seen.add(guid)
        if guid in (v.DIAG, v.EARLY_LOADER):
            spec[i] = "EFI_FILE_NAME = " + str(fv / rel)
    require(names_seen == {v.PCD, v.CORE, v.CPU, v.FB, v.DIAG, v.APRIORI, v.EARLY_LOADER},
            "unexpected parent module set")
    work.mkdir(mode=0o700)
    (work / "inner.inf").write_text("\n".join(spec) + "\n")
    def run(tool, *args):
        subprocess.run([str(host.SOURCE / "bin" / tool), *args], cwd=work, check=True)
    run("GenFv", "-i", "inner.inf", "-o", "inner.fv")
    run("GenSec", "-s", "EFI_SECTION_FIRMWARE_VOLUME_IMAGE", "-o", "fv.sec", "inner.fv")
    run("GenSec", "--sectionalign", "8", "-o", "aligned.sec", "fv.sec")
    run("LzmaCompress", "-e", "-o", "inner.lzma", "aligned.sec")
    run("GenSec", "-s", "EFI_SECTION_GUID_DEFINED", "-g", str(v.LZMA), "-r", "PROCESSING_REQUIRED",
        "-o", "compressed.sec", "inner.lzma")
    run("GenFfs", "-t", "EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE", "-g", str(CONTAINER), "-o", "container.ffs", "-i", "compressed.sec")
    return replace_container(parent, read_bounded(work / "container.ffs", 2 << 20))


def verify_fd(fd, parent, efi, token):
    v = load_module(REFERENCE / "verify-stage1-dispatch.py")
    require(digest(parent) == PARENT_FD, "wrong reference FD")
    at = outer_container(parent)
    require(outer_container(fd) == at and fd[:at] == parent[:at]
            and fd[package.MAILBOX:] == parent[package.MAILBOX:], "original SEC or FD shell differs")
    sec, modules = unpack(v, fd[:package.MAILBOX])
    old_sec, old = unpack(v, parent[:package.MAILBOX])
    require(sec == old_sec and set(modules) == set(old) ==
            {v.CORE, v.CPU, v.PCD, v.FB, v.APRIORI, v.DIAG, v.EARLY_LOADER}, "different firmware module set")
    require({k for k in old if modules[k] != old[k]} == {v.DIAG, v.EARLY_LOADER}, "unexpected firmware change")
    require(v.only_section(modules[v.EARLY_LOADER][1], 0x19) == efi and digest(efi) == EFI_SHA,
            "FD contains a different EFI child")
    driver = v.only_section(modules[v.DIAG][1], 0x10)
    ref = v.only_section(old[v.DIAG][1], 0x10)
    require(v.only_section(modules[v.DIAG][1], 0x13) == v.only_section(old[v.DIAG][1], 0x13),
            "changed DXE diagnostic dependencies")
    require(v.verify_launch_stamp(driver, 20) == 20
            and v.verify_window_stamp(driver, True, True) == v.verify_window_stamp(efi, True, True),
            "wrong physical allocation or launch ABI")
    stamp = (struct.pack("<8s8Q", b"PLQ1R20A", 20, 0xc0000000, 0x04000000, 0x900000000, 6 << 30,
                         ROOT_BYTES, ROOT_FNV1A64, 24892464)
             + bytes.fromhex(PAYLOAD_SHA + KERNEL_SHA + ROOT_SHA256))
    for blob in (efi, driver):
        require(blob.count(stamp) == blob.count(stamp[:8]) == 1 and blob.count(WINDOW_STAMP) == 1
                and blob.count(b"AC6RDT20") == 1 and b"PLQ1R31A" not in blob, "missing paired CP20 root contract")
    for record in (struct.pack("<32s2Q", b"DXE_Heap", 0xbe360000, 0xc8400000 - 0xbe360000),
                   struct.pack("<32s2Q", b"HighRam_MapOnly", 0x900000000, 6 << 30)):
        require(sec.count(record) == 1, "wrong native SEC memory scope")
    required = (b"getvar:ace6-log", b"FAILread-only diagnostic", b"PLQ110 GIC %a PPI27",
                b"PLQ110 GIC %a D ctl=", b"PLQ110 GIC %a CPU sre=", b"PLQ110 framebuffer check %a",
                b"PLQ110 display hold uses the Arm counter.", b"StartImage returned=%r",
                b"RESERVE payload=", b"HIGH WINDOW add=", b"LoadImage=%r", b"LoadedImage protocol=%r")
    require(all(s in driver and s in ref for s in required)
            and b"PLQ110 VT guard" not in driver and b"PLQ110 CP20 RESULT %a" in driver
            and b"PLQ110 CP31 RESULT %a" not in driver
            and ("AC6L" + token).encode() + b"\0" in driver,
            "wrong USB, GIC or display diagnostic")
    return driver


def driver_ops(binary, start=None, stop=None):
    args = ["/usr/bin/xcrun", "llvm-objdump", "-d", "--no-show-raw-insn"]
    if start is not None:
        args += [f"--start-address={start}", f"--stop-address={stop}"]
    require(0 < binary.stat().st_size <= 256 << 10, "unexpected driver size")
    text = subprocess.check_output([*args, str(binary)], text=True)
    return [(int(m[1], 16), m[2], m[3].split("//")[0].strip())
            for line in text.splitlines() if (m := re.match(r"^\s*([0-9a-f]+):\s+([a-z][a-z.0-9]*)\s*(.*)$", line))]


def audit_driver(fv, actual_driver, actual_parent):
    relative = "AARCH64/ace6Pkg/Diagnostic/Diagnostic/OUTPUT"
    dst = fv.parent / relative
    pe = dst / "Ace6Diagnostic.efi"
    prior = PARENT_FV.parent / relative / "Ace6Diagnostic.efi"
    require(read_bounded(pe, 256 << 10) == actual_driver and read_bounded(prior, 256 << 10) == actual_parent,
            "disassembly input differs from the packed diagnostic")
    maps = read_bounded(dst / "Ace6Diagnostic.map", 256 << 10).decode().splitlines()
    symbols = {m[2]:int(m[1],16) for line in maps if
               (m := re.fullmatch(r"([a-fA-F0-9]{8}) +0{8} +0 +([A-Za-z_][A-Za-z_.0-9$]*)", line))}
    ops = driver_ops(pe)
    def body(name):
        start = symbols[name]; end = min(n for n in symbols.values() if n > start)
        block = [item for item in ops if start <= item[0] < end]
        require([a for a, _, _ in block] == list(range(start, end, 4)), "incomplete machine-code check: " + name)
        return block
    gic = body("GicObserve")
    leaf = body("GicIdentityMapped")
    system = [(op, arg) for _, op, arg in leaf if op in ("mrs", "msr", "at", "isb")]
    require([op for op, _ in system] == ["mrs", "at", "isb", "mrs", "msr", "isb", "mrs"]
            and system[1][1].startswith("s1e1r, ")
            and all(system[i][1].endswith(", PAR_EL1") for i in (0, 3, 6))
            and system[4][1] == "PAR_EL1, " + system[0][1].split(",")[0],
            "GIC AT did not restore and sample the saved PAR")
    saved = system[0][1].split(",")[0]; after = system[6][1].split(",")[0]
    require(any({saved, after} <= set(re.findall(r"\bx\d+\b", arg)) for _, op, arg in leaf if op in ("cmp","eor","ccmp")),
            "GIC observer omitted the post-restore comparison")
    require(not any(op in ("msr", "at", "dc", "tlbi", "smc") or "ICC_IAR" in arg for _, op, arg in gic)
            and not any(op.startswith("st") or op in ("smc","dc","tlbi") for _, op, _ in leaf),
            "unexpected sensitive operation in passive GIC observer")
    def writes(instructions):
        return Counter(arg.split(",")[0] for _, op, arg in instructions if op == "msr")
    now, old = writes(ops), writes(driver_ops(prior))
    require(now == old, "diagnostic introduced a different system-register write")
    recipe = audit_diagnostic_source(dst / "Diagnostic.obj")
    require(recipe == audit_diagnostic_source(prior.with_name("Diagnostic.obj")),
            "live diagnostic service or sensitive-instruction inventory changed")
    known_services = {320:1, 56:1, 40:2, 200:1, 152:1, 72:2, 208:1}
    require(dict(recipe[0]) == known_services and set(recipe[1]) == {
        ("Ace6DiagnosticEntry","smc","#0"), ("GicIdentityMapped","at","s1e1r"),
        ("GicIdentityMapped","msr","par_el1")}, "unexpected live diagnostic firmware operation")
    disk_guids = ("964e5b21-6459-11d2-8e39-00a0c969723b", "ce345171-ba0b-11d2-8e4f-00a0c969723b",
                  "964e5b22-6459-11d2-8e39-00a0c969723b", "95a9a93e-a86e-4926-aaef-9918e772d987",
                  "8cf2f62c-bc9b-4821-808d-ec9ec421a1a0")
    require(not any(UUID(g).bytes_le in actual_driver for g in disk_guids), "unexpected storage protocol GUID")
    return {"packed_driver_matches_disassembly":True, "all_system_writes_vs_parent":dict(now),
            "passive_gic_read_translation":True, "saved_par_restored_and_compared":True,
            "active_diagnostic_register_writes":["PAR_EL1"], "storage_protocol_guids_present":False,
            "diagnostic_boot_service_offsets":sorted(known_services)}


def audit_diagnostic_source(obj):
    require(0 < obj.stat().st_size <= 256 << 10, "unexpected Diagnostic.obj")
    ir = subprocess.check_output(["/usr/bin/xcrun","clang","--target=aarch64-pc-windows-msvc",
                                  "-Wno-override-module","-x","ir","-S","-emit-llvm",str(obj),"-o","-"], text=True)
    lines = ir.splitlines(); calls = set(); sensitive = []; slots = Counter()
    for i, line in enumerate(lines):
        if line.startswith("define "):
            function = re.search(r"@([^ (]+)\(", line)[1]
        if 'asm sideeffect "' in line:
            asm = line.split('asm sideeffect "',1)[1].split('"',1)[0]
            for op, argument in re.findall(r"\b(msr|at|tlbi|dc|ic|sys|hvc|smc)\s+([a-zA-Z_0-9#]+)", asm,re.I):
                sensitive.append((function,op.lower(),argument.lower()))
        if "load ptr, ptr @gBS" in line:
            match = re.search(r"getelementptr inbounds(?: nuw)? i8, ptr %\d+, i64 (\d+)", lines[i+1])
            require(match, "unrecognized firmware call")
            slots[int(match[1])] += 1
        if re.search(r"\bcall\b", line) and (m := re.search(r"@([A-Za-z_][\w.]*)\(", line)) and not m[1].startswith("llvm."):
            calls.add(m[1])
    return slots, sorted(sensitive), sorted(calls)


def verified_shim():
    # Both literal changes describe the new carrier. Recompile the parent as well
    # to compare the actual shim used on hardware, including the executed code.
    original = package.build_shim(24892224)
    require(len(original) == 288 and digest(original) ==
            "6153af2924087618b79f9612ff993a41a4abaf008039355171e1585eddad6c87", "different parent boot shim")
    expected = bytearray(original)
    for offset, old, new in ((16, 288 + package.FD_SIZE + 24892224, 288 + package.FD_SIZE + 24892464),
                             (256, 24892224, 24892464)):
        require(struct.unpack_from("<Q", expected, offset)[0] == old, "parent shim literal differs")
        struct.pack_into("<Q", expected, offset, new)
    new = package.build_shim(24892464)
    require(new == expected, "changed boot shim outside the two length fields")
    return new


def inspect(tag):
    require(sha(BASE / "usb-log-rootconfig/ace6-xnu26-checkpoint31.img") == PARENT_IMAGE,
            "different returned parent Android image")
    board, fv, out = paths(tag)
    expected, usb = staged_inputs(tag)
    require(all(read_bounded(board / name, 256 << 10) == content for name, content in expected.items()),
            "staged source or one of the two paired headers changed")
    efi, _, carrier = pair_inputs()
    fd = read_bounded(out / FD, package.FD_SIZE)
    parent = read_bounded(PARENT_FV / "SILICIUM_UEFI.fd", package.FD_SIZE)
    driver = verify_fd(fd, parent, efi, usb["id"])
    v = load_module(REFERENCE / "verify-stage1-dispatch.py")
    _, old = unpack(v, parent[:package.MAILBOX])
    old_driver = v.only_section(old[v.DIAG][1], 0x10)
    code = audit_driver(fv, driver, old_driver)
    markers = (b"PLQ110 pinned stage0 carrier verified before CP20.",
               b"PLQ110 copied 4 MiB APFS and /chosen/memory-map/RAMDisk verified before CP20.",
               b"ROOT CPUs %s on=%x off=%x", b"ROOT CP20 saved EFI frame and PAR verified.",
               b"PLQ110 CP20 SecureDT globals match the EFI Apple DT after return.",
               b"ROOT CP20 kernel VM globals and EFI PAR verified.",
               b"PLQ110 bounded C checkpoint returned on the boot CPU.")
    require(all(m in efi for m in markers), "missing paired child proof")
    dtb = read_bounded(BASE / "private/runtime.dtb", 16 << 20)
    require(digest(dtb) == RUNTIME_DTB, "different board")
    shim = verified_shim()
    image = read_bounded(out / IMAGE, 16 << 20)
    package.verify_image(image, shim, fd, carrier, dtb)
    layout = json.loads(expected["stage1-layout.json"])
    require(layout["no_storage_bds_variable_drivers"] and layout["no_vendor_binaries"]
            and layout["ram_root_boot"] and layout["expanded_ram_launch"] and layout["high_ram_launch"]
            and not any(layout[k] for k in ("ram_alloc_probe", "ram_map_probe", "touch_state_probe", "bounded_userspace_timer"))
            and layout["included_modules"] == ["SEC", "DXE core", "PCD", "Arm CPU", "SimpleFb", "Ace6Diagnostic"]
            and layout["irq_observe"]["mmio_writes"] == 0, "different DXE scope")
    return {"diagnostic":"rooted-cp20","model":"PLQ110","checkpoint":20,"image":IMAGE,"image_bytes":len(image),
            "usb_log":usb,"sha256":{"image":digest(image),"fd":digest(fd),"driver":digest(driver),
            "shim":digest(shim),"child":EFI_SHA,"carrier":PAYLOAD_SHA,"kernel":KERNEL_SHA,
            "apfs":ROOT_SHA256,"runtime_dtb":RUNTIME_DTB},"paired_header_sha256":HEADERS,
            "parent_fd_sha256":PARENT_FD,"parent_image_sha256":PARENT_IMAGE,
            "parent_driver_sha256":digest(old_driver),"unchanged_inner_modules":["DXE core","PCD","Arm CPU","SimpleFb","APRIORI"],
            "sec_and_mailbox_byte_identical":True,"allocation_geometry":layout["allocation_geometry"],
            "root_bytes":ROOT_BYTES,"carrier_fallback_checkpoint":1,"driver_only_enables_checkpoint":20,
            "contains_userland_files":True,"userspace_execution_verified":False,"phone_submissions":0,
            "mutates_storage":False,"audit":code}


def finish(tag):
    _, fv, out = paths(tag)
    fd = assemble_fd(fv, out / "assembly")
    with (out / FD).open("xb") as f:
        f.write(fd)
    _, _, carrier = pair_inputs()
    dtb = read_bounded(BASE / "private/runtime.dtb", 16 << 20)
    require(digest(dtb) == RUNTIME_DTB, "different runtime DTB")
    shim = verified_shim()
    image = package.assemble(shim + fd + carrier, dtb)
    package.verify_image(image, shim, fd, carrier, dtb)
    with (out / IMAGE).open("xb") as f:
        f.write(image)
    report = inspect(tag)
    with (out / "manifest.json").open("x") as f:
        json.dump(report, f, indent=2); f.write("\n")
    return report


if __name__ == "__main__":
    os.umask(0o077)
    os.environ["PATH"] = str(BASE / "mac-tools/bin") + os.pathsep + os.environ.get("PATH", "")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("build", "inspect"))
    cli.add_argument("--tag", required=True)
    args = cli.parse_args()
    if args.action == "build":
        stage(args.tag)
        result = finish(args.tag)
    else:
        result = inspect(args.tag)
        require(result == json.loads(read_bounded(paths(args.tag)[2] / "manifest.json", 65536)),
                "packaged manifest differs from independently verified image")
    print(json.dumps({"image":str(paths(args.tag)[2] / IMAGE),"sha256":result["sha256"]}, indent=2))
