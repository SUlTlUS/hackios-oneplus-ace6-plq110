"""Private PLQ110 root-carrier working copies for the first arm_init checkpoint.

No device operations. install only in disposable build directories. The
reference v4 persistent-root mode remains unchanged and is incompatible.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import tempfile

from board import ROOT, REFERENCE, DEVICE_REV
from sources import git


CHECKPOINT = 10
FALLBACK = 1
CMDLINE = "cpus=1 bootcpu=0 -v"
LOW_BASE, LOW_BYTES = 0xc0000000, 0x04000000
HIGH_BASE, HIGH_BYTES = 0x900000000, 0x180000000
KERNEL_BYTES, ROOT_BYTES, XNUP_BYTES = 20697736, 4194304, 24892224
KERNEL_SHA256 = "91eabd953488ccf174c4e640b05163e6af8b52eb0c16ed71d1a805b476e24c18"
ROOT_SHA256 = "83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb"
XNUP_SHA256 = "ba8632eb5586bb27908d7d6bb3b60aa6260afa11bce249f5fec68dcf467b9c9e"
ROOT_FNV1A64 = 0x9ccd90aeae8d77fc
STAMP_MAGIC = b"PLQ1R10A"
WINDOW_STAMP = struct.pack("<5Q", 0x314e495736454341, HIGH_BASE, HIGH_BASE+HIGH_BYTES, 0x3448434e554c3641, 4)
STAMP = (struct.pack("<8s8Q", STAMP_MAGIC, CHECKPOINT, LOW_BASE, LOW_BYTES, HIGH_BASE, HIGH_BYTES,
                     ROOT_BYTES, ROOT_FNV1A64, XNUP_BYTES)
         + bytes.fromhex(XNUP_SHA256 + KERNEL_SHA256 + ROOT_SHA256))
ENTRY_MARKER = "PLQ110 pinned stage0 carrier verified before CP10."
SINGLE_CORE_MARKER = "PLQ110 CP10 boot_args and single boot CPU 0 verified."
FINAL_CMDLINE = "debug=0x8 rd=md0 cpus=1 bootcpu=0 -v"
HEADER = ROOT / "devices/ace6/ram-root-checkpoint.h"


def _blob(value, max_bytes, exact=None):
    if isinstance(value, (str, os.PathLike)):
        with Path(value).open("rb") as f:
            s = os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_size > max_bytes or (exact is not None and s.st_size != exact):
                raise ValueError("invalid artifact file type or size")
            data = f.read(max_bytes + 1)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        if len(value) > max_bytes:
            raise ValueError("artifact exceeds size limit")
        data = bytes(value)
    else:
        raise TypeError("expected artifact bytes or path")
    if len(data) > max_bytes or (exact is not None and len(data) != exact):
        raise ValueError("invalid artifact size")
    return data


def _fnv1a64(data):
    result = 0xcbf29ce484222325
    for byte in data:
        result = (result ^ byte) * 0x100000001b3 & 0xffffffffffffffff
    return result


def inspect_payload(path_or_bytes):
    """Validate an exact XNUP independently of the staged Python and C validators."""
    raw = _blob(path_or_bytes, XNUP_BYTES, XNUP_BYTES)
    p = memoryview(raw)
    if struct.unpack_from("<4sI", p) != (b"XNUP", len(p)-8):
        raise ValueError("invalid XNUP header")
    at = 8
    members = {}
    for name, size in ((b"kernel", KERNEL_BYTES), (b"ramdisk", ROOT_BYTES),
                       (b"cmdline", len(CMDLINE)+1), (b"checkpoint", 2)):
        if at+24 > len(p) or struct.unpack_from("<16sII", p, at) != (name.ljust(16,b"\0"),size,0):
            raise ValueError(f"invalid XNUP {name.decode()} record")
        start = at+24
        at = start + ((size+15) & ~15)
        if at > len(p) or any(p[start+size:at]):
            raise ValueError("invalid XNUP member padding or bounds")
        members[name] = p[start:start+size]
    if p[at:] != bytes(24):
        raise ValueError("invalid XNUP terminator")
    k, root = members[b"kernel"], members[b"ramdisk"]
    magic,cpu,_,kind = struct.unpack_from("<4I", k)
    if (magic,cpu,kind) != (0xfeedfacf,0x0100000c,2) or hashlib.sha256(k).hexdigest() != KERNEL_SHA256:
        raise ValueError("wrong ARM64 Mach-O kernel")
    if struct.unpack_from("<4sIQ", root, 32) != (b"NXSB",4096,1024) or hashlib.sha256(root).hexdigest() != ROOT_SHA256:
        raise ValueError("wrong APFS root or superblock")
    if members[b"cmdline"] != CMDLINE.encode()+b"\0" or members[b"checkpoint"] != b"1\0":
        raise ValueError("wrong command line or fallback checkpoint")
    if _fnv1a64(root) != ROOT_FNV1A64 or hashlib.sha256(p).hexdigest() != XNUP_SHA256:
        raise ValueError("wrong root FNV-1a or full XNUP SHA-256")
    return dict(device="PLQ110", launch_checkpoint=CHECKPOINT, fallback_checkpoint=FALLBACK, cmdline=CMDLINE,
                payload_bytes=XNUP_BYTES, payload_sha256=XNUP_SHA256, kernel_bytes=KERNEL_BYTES,
                kernel_sha256=KERNEL_SHA256, root_bytes=ROOT_BYTES, root_sha256=ROOT_SHA256,
                root_fnv1a64=hex(ROOT_FNV1A64), low_base=hex(LOW_BASE), low_bytes=LOW_BYTES,
                window_start=hex(HIGH_BASE), window_bytes=HIGH_BYTES, contract_valid=True,
                hardware_tested=False, root_mount_verified=False)


def verify_component(image):
    """Check both stamps once, including rejection of extra/stale variants."""
    raw = _blob(image, 32<<20)
    if raw.count(STAMP_MAGIC) != 1 or raw.count(STAMP) != 1:
        raise ValueError("missing, duplicated or stale PLQ110 CP10 root profile")
    if raw.count(WINDOW_STAMP[:8]) != 1 or raw.count(WINDOW_STAMP) != 1:
        raise ValueError("missing, duplicated or stale expanded v4 window profile")
    return True


def verify_pair(efi, driver):
    """Package verification supplies the EFI application and the extracted DXE PE."""
    loader, dxe = _blob(efi, 32<<20), _blob(driver, 32<<20)
    verify_component(loader)
    verify_component(dxe)
    for image in (loader,dxe):
        if len(image) < 64 or image[:2] != b"MZ":
            raise ValueError("root component is not a PE")
        pe, = struct.unpack_from("<I", image, 60)
        if pe+94 > len(image) or image[pe:pe+6] != b"PE\0\0\x64\xaa" or struct.unpack_from("<H", image, pe+24)[0] != 0x20b:
            raise ValueError("root component is not an AArch64 PE32+")
    target_stamp = struct.pack("<2Q", 0x3154475436454341, CHECKPOINT)
    if (struct.unpack_from("<H",loader,struct.unpack_from("<I",loader,60)[0]+92)[0] != 10
            or dxe.count(target_stamp[:8]) != 1 or dxe.count(target_stamp) != 1
            or ENTRY_MARKER.encode() not in loader or RUNTIME_MARKER.encode() not in loader
            or SINGLE_CORE_MARKER.encode() not in loader or FINAL_CMDLINE.encode()+bytes(1) not in loader):
        raise ValueError("the EFI application or compiled DXE target differs")
    return True


def _pinned(name):
    # Read the named object even if a caller's working tree has changed.
    return git(REFERENCE,"show",f"{DEVICE_REV}:{name}").decode("utf-8").replace("\r\n","\n")


def _private_board(board):
    board = Path(board).resolve(strict=True)
    allowed = (Path(tempfile.gettempdir()).resolve(), Path("/tmp").resolve(), (ROOT/"out").resolve())
    if not board.is_dir() or not any(x in board.parents for x in allowed) or (ROOT in board.parents and (ROOT/"out").resolve() not in board.parents):
        raise ValueError("a disposable build directory under TMPDIR or project out/ is required")
    return board


def _file(board, name):
    path = board/name
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_size > (1<<20))):
        raise ValueError(f"unsafe private board file {name}")
    return path


def _atomic(path, value):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(value.encode("utf-8"))
            if path.exists() and path.stat().st_mode & stat.S_IXUSR:
                os.fchmod(f.fileno(),0o700)
        os.replace(name,path)
    finally:
        Path(name).unlink(missing_ok=True)


def _replace(source, before, after):
    if source.count(before) != 1:
        raise ValueError("unexpected reference/overlay text; re-audit the private working copy")
    return source.replace(before,after)


def _body(s, start, end, replacement):
    if s.count(start) != 1 or s.count(end) != 1:
        raise ValueError("unexpected function boundaries in the private working copy")
    lo, hi = s.index(start), s.index(end)
    if lo >= hi:
        raise ValueError("reversed function boundaries")
    return s[:lo]+replacement+s[hi:]


def _contract(board):
    path = _file(board,"early-loader-contract.h")
    pinned = _pinned(path.name)
    cp = "o->checkpoint == 21 || o->checkpoint == 11"
    if path.read_text() not in (pinned, _replace(pinned,cp,"o->checkpoint == 10 || "+cp)):
        raise ValueError("unsupported local modification to early-loader-contract.h")
    s = pinned
    s = _replace(s, "#ifdef HAKIOS_ACE6_RAM_ROOT\n#ifndef HAKIOS_ACE6_EXPANDED_RAM",
                 "#if !defined(HAKIOS_ACE6_RAM_ROOT) || !defined(HAKIOS_ACE6_EXPANDED_RAM) || !defined(HAKIOS_ACE6_HIGH_RAM)\n"
                 "#error PLQ110 CP10 root carrier requires all three launch profile macros\n#endif\n"
                 "#if HAKIOS_ACE6_RAM_ROOT != 1 || HAKIOS_ACE6_EXPANDED_RAM != 1 || HAKIOS_ACE6_HIGH_RAM != 1\n"
                 "#error PLQ110 requires three enabled launch profile macros\n#endif\n"
                 + "#if " + " || ".join("defined(HAKIOS_ACE6_"+part+")" for part in (
                     "ADSP_FIRMWARE", "BUTTONS", "FULL_USERLAND", "GPU_CLOCK", "GPU_INPUTS", "GPU_IRQ",
                     "GPU_NATIVE_CLIENT", "GPU_NATIVE_MEMORY", "GPU_POWER_SURVEY", "GPU_RPMH", "GPU_S0",
                     "S3910", "SMP_CHECKPOINT", "SMP_CORES", "SMP_PROBE", "USB")) + "\n"
                 "#error unreviewed PLQ110 companion profile\n#endif\n"
                 "#ifdef HAKIOS_ACE6_RAM_ROOT\n#ifndef HAKIOS_ACE6_EXPANDED_RAM")
    s = _body(s,"static inline int ace6_launch_options_valid(","static inline int ace6_kernel_claim_valid(", """
_Static_assert(ACE6_LAUNCH_VERSION == 4 && ACE6_LAUNCH_MAGIC == 0x3448434e554c3641ULL &&
    ACE6_PAYLOAD_BASE == 0xc0000000ULL && ACE6_PAYLOAD_RESERVATION == 0x04000000ULL &&
    ACE6_KERNEL_BASE == 0x900000000ULL && ACE6_KERNEL_END == 0xa80000000ULL, "PLQ110 root geometry");

static inline int plq110_root_target_valid(uint64_t bytes, uint64_t checkpoint)
{
    return checkpoint == PLQ110_ROOT_CP && checkpoint == plq110_root_profile.checkpoint &&
        bytes == PLQ110_ROOT_XNUP_BYTES && bytes == plq110_root_profile.xnup_bytes &&
        plq110_root_profile.magic == 0x4130315231514c50ULL &&
        plq110_root_profile.low == ACE6_PAYLOAD_BASE &&
        plq110_root_profile.low_bytes == ACE6_PAYLOAD_RESERVATION &&
        plq110_root_profile.high == ACE6_KERNEL_BASE &&
        plq110_root_profile.high_bytes == ACE6_KERNEL_END - ACE6_KERNEL_BASE &&
        plq110_root_profile.root_bytes == ACE6_APFS_ROOT_BYTES &&
        plq110_root_profile.root_fnv == ACE6_APFS_ROOT_FNV1A64;
}

static inline int ace6_launch_options_valid(const struct ace6_launch_options *o)
{
    return o && o->magic == ACE6_LAUNCH_MAGIC && o->version == ACE6_LAUNCH_VERSION &&
        o->bytes == sizeof(*o) && o->payload_base == ACE6_PAYLOAD_BASE &&
        o->reservation_bytes == ACE6_PAYLOAD_RESERVATION && o->console_putc && !o->reserved &&
        plq110_root_target_valid(o->payload_bytes, o->checkpoint);
}

""")
    s = _replace(s,"if (bytes != ACE6_APFS_ROOT_BYTES ||","if (!p || bytes != ACE6_APFS_ROOT_BYTES ||")
    s = _replace(s,"if (bytes < 8 || bytes > ACE6_PAYLOAD_RESERVATION - 0x100000 ||",
                 "if (!p || bytes != PLQ110_ROOT_XNUP_BYTES ||")
    s = _replace(s,"&& ramdisks == 1\n#endif",
                 "&& ramdisks == 1 && plq110_sha256_matches(p, bytes, plq110_root_profile.xnup_sha)\n#endif")
    s = _body(s,"static inline int ace6_payload_allows_checkpoint(","static inline int ace6_log_contains(", """
static inline int ace6_payload_allows_checkpoint(const uint8_t *p, uint64_t bytes, uint64_t checkpoint)
{
    return plq110_root_target_valid(bytes, checkpoint) && ace6_payload_valid(p, bytes);
}

""")
    header = HEADER.read_text(encoding="utf-8")
    hp = _file(board,"ram-root-profile.h")
    if hp.exists() and hp.read_text() not in (_pinned(hp.name),header):
        raise ValueError("unknown candidate root profile in board copy")
    return {path:s,hp:header}


def prepare_loader_headers(board):
    """Run after loader.prepare(... target=10 ...), before clang compiles loader.c."""
    board = _private_board(board)
    changes = _contract(board)
    entry = _file(board,"early-loader-entry.h")
    s = entry.read_text()
    ref = _pinned(entry.name)
    # The generic CP10 marker and the existing return-stub and CRC guards survive.
    start, end = "    struct payload_info test_payload;", "    // No platform auto-detection"
    s = _replace(s,ref[ref.index(start):ref.index(end)],"")
    start, end = "#ifdef HAKIOS_ACE6_RAM_ROOT\n    print(\"ACE6 RAM ROOT RETURNED", '    print("RETURN SUMMARY'
    s = _replace(s,ref[ref.index(start):ref.index(end)],"")
    start = "    if (options.checkpoint == 75) {"
    end = "    if (loader_ctx[CTX_REASON] == 2 && loader_ctx[CTX_ESR] == options.checkpoint) {"
    s = _replace(s,ref[ref.index(start):ref.index(end)],"")
    # Preserve the generic CP10 marker in the success branch if it was installed.
    s = _replace(s,end,"    if (options.checkpoint == PLQ110_ROOT_CP && loader_ctx[CTX_REASON] == 2 "
                      "&& loader_ctx[CTX_ESR] == PLQ110_ROOT_CP) {")
    anchor = '    print("Payload owned at %x;'
    s = _replace(s,anchor,'    print("'+ENTRY_MARKER+'\\n");\n'+anchor)
    changes[entry] = s
    for p, new in changes.items():
        _atomic(p,new)


def prepare_stage_files(board):
    """Run immediately before the generated stage-uefi.py, with all three root flags."""
    board = _private_board(board)
    changes = _contract(board)
    sp = _file(board,"stage-uefi.py")
    s = sp.read_text()
    ref = _pinned(sp.name)
    arg = next(line for line in ref.splitlines() if "ap.add_argument('--checkpoint'" in line)
    cp10arg = arg.replace("choices=(0,999,1,2,3,4,5,11,", "choices=(10,")
    staged_arg = arg if s.count(arg) == 1 else cp10arg
    s = _replace(s,staged_arg,"    ap.add_argument('--checkpoint',type=int,choices=(10,),required=True)")
    begin, end = "    if args.ram_root_boot and", "    high_bytes ="
    s = _replace(s,ref[ref.index(begin):ref.index(end)],"""    if not (args.ram_root_boot and args.expanded_ram_launch and args.high_ram_launch and
            args.checkpoint == 10 and args.early_loader and args.early_payload and args.iomem):
        raise SystemExit('PLQ110 root carrier requires the expanded high window, both assets, iomem and CP10')
    if (args.high_ram_timer_probe or args.framebuffer_probe or args.touch_state_probe or
            args.ram_map_probe or args.ram_alloc_probe or args.ram_pattern_probe):
        raise SystemExit('PLQ110 root carrier excludes other launch or RAM probe modes')
""")
    s = _replace(s,"Isolated ABI-v4 exact APFS root and persistent init; native text console",
                 "Isolated PLQ110 ABI-v4 stage0 carrier, stop at CP10 before root mount")
    mark = "        check=HERE/'validate-early-payload.py'"
    s = _replace(s,mark,
                 f"        root_stamp=bytes.fromhex('{STAMP.hex()}')\n"
                 "        if loader.count(root_stamp[:8])!=1 or loader.count(root_stamp)!=1:\n"
                 "            raise ValueError('Loader lacks the exact PLQ110 CP10 root profile')\n"+mark)
    changes[sp] = s
    vp = _file(board,"validate-early-payload.py")
    v = _pinned(vp.name)
    if vp.read_text() != v:
        raise ValueError("unsupported stage validator overlay")
    v = _replace(v,"    if a.ram_root and a.launch_checkpoint!=0: raise SystemExit('RAM root requires target 0')",
                 f"    if not a.ram_root or a.launch_checkpoint!={CHECKPOINT}: raise SystemExit('PLQ110 root carrier requires explicit CP10')\n"
                 f"    if a.payload.stat().st_size!={XNUP_BYTES}: raise SystemExit('wrong root carrier size')")
    v = _replace(v,"    if len(data) > MAX or len(data) < 8:",f"    if len(data)!={XNUP_BYTES} or hashlib.sha256(data).hexdigest()!='{XNUP_SHA256}':")
    v = _replace(v,"    if a.launch_checkpoint == 0 and ramdisk is None:",
                 f"    if ramdisk is None or hashlib.sha256(kernel).hexdigest()!='{KERNEL_SHA256}' or expected_cmdline!={CMDLINE.encode()+bytes(1)!r}:")
    v = _replace(v,"Non-checkpoint kernel entry requires the bounded hello RAM disk","Wrong PLQ110 kernel, root carrier or command line")
    changes[vp] = v
    jp = _file(board,"ram-root-profile.json")
    old = _pinned(jp.name)
    if jp.exists() and jp.read_text() != old:
        raise ValueError("unknown stage root profile JSON")
    profile = json.loads(old)
    if (profile["version"],profile["root_bytes"],profile["cmdline"],int(profile["window_start"],0),profile["window_bytes"]) != (4,ROOT_BYTES,CMDLINE,HIGH_BASE,HIGH_BYTES):
        raise ValueError("unexpected reference root geometry")
    profile.update(root_sha256=ROOT_SHA256,root_fnv1a64=hex(ROOT_FNV1A64),kernel_sha256=KERNEL_SHA256,
                   xnup_sha256=XNUP_SHA256,launch_checkpoint=CHECKPOINT,fallback_checkpoint=FALLBACK,
                   root_mount_verified=False)
    changes[jp] = json.dumps(profile,indent=2)+"\n"
    for p, new in changes.items():
        _atomic(p,new)


RUNTIME_MARKER = "PLQ110 copied 4 MiB APFS and /chosen/memory-map/RAMDisk verified before CP10."


def prepare_loader_source(loader_source):
    """Add copy and flattened Apple DT readback to an already prepared private loader.c."""
    supplied = Path(loader_source)
    board = _private_board(supplied.parent)
    path = _file(board,supplied.name)
    if path.name != "loader.c":
        raise ValueError("expected the private loader.c")
    s = path.read_text()
    if '#include "../devices/ace6/early-loader-contract.h"' not in s:
        raise ValueError("missing pinned Ace 6 early loader contract")
    # pi.ramdisk must point to the exact already authenticated XNUP entry,
    # in the low reservation. Refuse fallback dispatch and secondary roots
    # before any resident-image or kernel-copy code runs.
    marker = "\tconst uint8_t *kernel = pi.kernel;"
    root_off = 8+24+((KERNEL_BYTES+15)&~15)+24
    gate = f"""
    if (!have_checkpoint || checkpoint != PLQ110_ROOT_CP || pi.checkpoint != 1 ||
        (uint64_t)(uintptr_t)pi.kernel != ACE6_PAYLOAD_BASE + 32ULL || pi.kernel_size != {KERNEL_BYTES}U ||
        (uint64_t)(uintptr_t)pi.ramdisk != ACE6_PAYLOAD_BASE + {root_off}ULL ||
        pi.ramdisk_size != ACE6_APFS_ROOT_BYTES || pi.resident_rd || pi.resident || pi.resident_size ||
        resident_rd_size || pi.forced_base || pi.usb_mode || pi.kernel_version ||
        !pi.cmdline || !str_eq(pi.cmdline, ACE6_EARLY_CMDLINE)) {{
        print("PLQ110 root carrier source or CP10 target differs.\\n"); return 0;
    }}
"""
    s = _replace(s,marker,gate+marker)
    marker = "\tuint64_t dt_max = 0x10000;"
    geometry = """
    if (win_base != ACE6_KERNEL_BASE || win_size != ACE6_KERNEL_END-ACE6_KERNEL_BASE ||
        rd_resident || rd1_pa || rd1_size || rd_pa != kern_hi || (rd_pa & 0x3fffULL) ||
        rd_size != ACE6_APFS_ROOT_BYTES || rd_pa < win_base || rd_pa > ACE6_KERNEL_END-rd_size ||
        dt_pa != rd_pa+rd_size) {
        print("PLQ110 root copy bounds differ.\\n"); return 0;
    }
"""
    s = _replace(s,marker,geometry+marker)
    switch = '\t\tmore_cores |= (starts_with(c, "cpus=") || starts_with(c, "cpumask=")) && (c == pi.cmdline || c[-1] == \' \');'
    s = _replace(s,switch,"\t\t/* The verified cpus=1 does not request a secondary CPU. */")
    s = _replace(s,"int more_cores = 0, battery_requested = 0, ufs_requested = 0;",
                 "const int more_cores = 0; int battery_requested = 0, ufs_requested = 0;")
    # The general boot-argument builder would add another cpus=1 and optional
    # hardware arguments. This mode has no optional argument sources.
    s = _body(s,"\tint own_serial = 0;","\t/* --- device tree", """
    static const char root_prefix[] = "debug=0x8 rd=md0 ";
    _Static_assert(sizeof(root_prefix)+sizeof(ACE6_EARLY_CMDLINE)-1 <= BOOT_LINE_LENGTH, "PLQ110 boot line bounds");
    if (PLAT->uart || block_enabled || wdt_armed || pi.kernel_version ||
        !str_eq(pi.cmdline, ACE6_EARLY_CMDLINE)) {
        print("PLQ110 unexpected boot argument source.\\n"); return 0;
    }
    memcpy(ba->commandLine, root_prefix, sizeof(root_prefix)-1);
    memcpy(ba->commandLine+sizeof(root_prefix)-1, pi.cmdline, sizeof(ACE6_EARLY_CMDLINE));

""")
    # Erase both pre-entry secondary affinity discovery and the corresponding
    # post-return queries. Validate the count/identity before publishing /cpus.
    s = _body(s,"\tif (more_cores) {\n\t\tfor (int distance = 1; distance < plat->cores;",
              '\tdt_begin(&w, "cpus");', """
    if (more_cores || boot_core != 0 || cpu_count != 1 || cpu_mpidr[0] != 0 ||
        kernel_mpidr != this_mpidr || this_mpidr != 0) {
        print("PLQ110 single CPU topology differs.\\n"); return 0;
    }
""")
    s = _body(s,"\t/* ... and its other cores should all be off again:","\trecording_data = NULL;",
              "\t/* No secondary CPU was queried, launched or passed to XNU. */\n")
    # Inspect actual flattened bytes after dt_end and boot_args publication,
    # before the context save, MMU transition, or transfer of control.
    marker = '\tprint("device tree %x len %x, boot_args %x, top %x\\n", dt_pa, (uint64_t)dt_len, ba_pa, top);'
    gate = """
    if (checkpoint != PLQ110_ROOT_CP || more_cores || cpu_count != 1 || boot_core != 0 ||
        cpu_mpidr[0] != 0 || kernel_mpidr != 0 || this_mpidr != 0 ||
        !str_eq(ba->commandLine, "PLQ110_FINAL_COMMAND_LINE") ||
        ba->deviceTreeLength != dt_len || ba->deviceTreeP != dt_pa-slide || w.depth ||
        !plq110_dt_root_valid((const uint8_t *)(uintptr_t)dt_pa, dt_len, rd_pa, rd_size) ||
        !plq110_root_copy_equal((const volatile uint8_t *)(uintptr_t)rd_pa, pi.ramdisk, rd_size) ||
        !plq110_sha256_matches((const uint8_t *)(uintptr_t)rd_pa, rd_size, plq110_root_profile.root_sha)) {
        print("PLQ110 root copy or Apple DT readback failed.\\n"); return 0;
    }
"""
    gate = gate.replace("PLQ110_FINAL_COMMAND_LINE",FINAL_CMDLINE)
    gate += '    print("'+SINGLE_CORE_MARKER+'\\n");\n'
    s = _replace(s,marker,gate+'    print("'+RUNTIME_MARKER+'\\n");\n'+marker)
    _atomic(path,s)
