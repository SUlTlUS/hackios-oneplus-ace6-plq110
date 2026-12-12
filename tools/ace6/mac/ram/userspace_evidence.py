#!/usr/bin/env python3
"""Read the fixed PLQ110 root through the port's APFS code and inspect its first program.

This host check opens ordinary files. It never starts a device, mounts an image,
executes the extracted program, assigns a PID or changes a signing decision.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import stage0_replay as stage0
from clock_vm_replay import PIN, CARRIER, paired_payload
from irq_replay import segments
from verify import MachO

ROOT = stage0.ROOT
BUILD = ROOT / "out/ace6/mac-build"
KERNEL = BUILD / "clock-kernel-z9aeb6yj/mach.plq110.clock.bin"
PAYLOAD = KERNEL.with_name("stage0-host.xnup")
DISK = BUILD / "stage0-mac/ace6-stage0.apfs"
PORT = ROOT / "hackios-xnu-kernel"
USERLAND = ROOT / "hackios-xnu-userland"
APFS = Path("bsd/miscfs/apfs")
PORT_SOURCE = PORT / "xnu/files" / APFS
def _find_kernel_src() -> Path:
    env = os.environ.get("ACE6_KERNEL_SRC")
    if env:
        return Path(env).expanduser()
    rel = Path("out/ace6/kernel-src/xnu-src/xnu-12377.121.6")
    for base in (ROOT, ROOT.parent / "ace6-work", ROOT.parent / "ace6-mac/ace6-work"):
        cand = base / rel
        if cand.is_dir():
            return cand
    return ROOT / rel


BUILD_SOURCE = _find_kernel_src() / APFS
BUILDER = USERLAND / "tools/apfs/build-tool.sh"
CHECKSUM_FUNCTION = "5918806b4b8857a0e56045e4af0e791a63b498347e9068deede39bcb59feea81"
CD = "1bb19abc5bdca82ba3c74477c6fb8f1cbcb30ea8c8e24e3a1cede34361374d34"
PORT_REV = "d6ad68b5ccc018ff95178a6fac2816ddcb197224"
USERLAND_REV = "fb18bbd02e3a69e68b809cfb4825e0946d8e47b7"
READER_SOURCES = {
    "apfs_lib.c": "241e4aceb0ddae4511e0ab0675f3c918d0fa5e376e5cd58e7df58e235fbb968b",
    "apfs_lib.h": "5e4f78fc44d4e4da39a5f3a3fb10b97c82b4f1afa52817397174cfc66b5d1664",
    "apfs_format.h": "b6133e8d6b022e167f2acc431d565d0a811c7cdf11c5d9e503bfd43d40d64dfb",
    "apfs_vfsops_mount.inc": "61cf9810260c7af5f452535c8a3ab7afbcf48c22e46b84efaeeb739a0ad4315e",
    "apfs_deflate.c": "c3f11fc28c1247aa1b3d74b0666d3497ddc59dbf277e969e45624f3c3a6e860d",
    "apfs_zbitmap.c": "5fec945dcee3cef59fa581ad36e18672f5718b920852df75084b1125ecb8914d",
}


def require(ok, error):
    if not ok:
        raise ValueError(error)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit):
    with path.open("rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= limit, "unexpected input file")
        b = f.read(s.st_size + 1)
        require(len(b) == s.st_size, "file changed during read")
        return b


def sym(m, name):
    values = m.syms.get(name, ())
    require(len(values) == 1, "missing or ambiguous symbol " + name)
    return next(iter(values))


def data_at(m, addr, n):
    for vm, _, off, size in segments(m):
        if vm <= addr and addr + n <= vm + size:
            return m.data[off + addr - vm:off + addr - vm + n]
    raise ValueError("missing file-backed kernel data")


def vfs_table(raw, apfs_ops, apfs_mount, mock_ops, mock_mount):
    require(len(raw) == 8 * 96, "incorrect vfstable geometry")
    names = []
    for i in range(8):
        ops, name, typ = struct.unpack_from("<Q16sI", raw, 96 * i)
        target, = struct.unpack_from("<Q", raw, 96 * i + 40)
        name = name.rstrip(b"\0").decode("ascii")
        if i in (3, 4):
            expected = ((apfs_ops, "apfs", 0x61706673, apfs_mount),
                        (mock_ops, "mockfs", 0x6d6f636b, mock_mount))[i - 3]
            require((ops, name, typ, target) == expected, "wrong root filesystem registration")
        else:
            require(target == 0, "unreviewed root filesystem callback")
        names.append(name)
    require(names == ["devfs", "bindfs", "ramfs", "apfs", "mockfs", "routefs",
                      "<unassigned>", "<unassigned>"], "changed vfstable order")
    return names


def kernel_route(m):
    require(sha(m.data) == PIN, "unreviewed kernel")
    addr = sym(m, "_vfstbllist")
    require(data_at(m, sym(m, "_vfsconf"), 8) == struct.pack("<Q", addr)
            and data_at(m, sym(m, "_maxvfsslots"), 4) == struct.pack("<I", 8),
            "vfstable pointer or bound mismatch")
    pointers = tuple(sym(m, n) for n in ("_apfs_vfsops", "_apfs_mountroot", "_mockfs_vfsops", "_mockfs_mountroot"))
    names = vfs_table(data_at(m, addr, 8 * 96), *pointers)
    # Every listed edge is a direct branch in this Mach-O. VFS dispatch uses the
    # function pointers above. The scheduler and exception return are not replayed.
    edges = {
        "_IOFindBSDRoot": ["_mdevadd", "_mdevlookup"],
        "_apfs_mountroot": ["_apfs_mount_common"],
        "_apfs_mount_common": ["_apfs_volume_open"],
        "_bsd_init": ["_IOFindBSDRoot", "_vfs_mountroot", "_VFS_ROOT", "_bsd_rooted_ramdisk",
                      "_devfs_kernel_mount", "_bsd_utaskbootstrap"],
        "_bsd_utaskbootstrap": ["_cloneproc", "_proc_find", "_act_set_astbsd", "_task_clear_return_wait"],
        "_bsd_ast": ["_bsdinit_task"],
        "_bsdinit_task": ["_load_init_program"],
        "_load_init_program": ["_load_init_program_at_path"],
        "_load_init_program_at_path": ["___mac_execve"],
        "___mac_execve": ["_exec_activate_image"],
        "_exec_activate_image": ["_exec_mach_imgact"],
        "_exec_mach_imgact": ["_load_machfile"],
        "_load_machfile": ["_parse_machfile"],
        "_parse_machfile": ["_load_code_signature"],
        "_load_code_signature": ["_ubc_cs_blob_add"],
        "_ubc_cs_blob_add": ["_cs_blob_init_validated", "_mac_vnode_check_signature"],
        "_kernel_bootstrap_thread": ["_minimac_policy_init"],
        "_minimac_policy_init": ["_mac_policy_register"],
        "_miniamfi_init": ["_amfi_interface_register"],
        "_sleh_synchronous": ["_unix_syscall"],
    }
    for name, expected in edges.items():
        require(set(expected) <= m.edges(name), "missing linked call from " + name)
    policy = sym(m, "_miniamfi_ops")
    callback = sym(m, "_miniamfi_vnode_check_signature")
    require(data_at(m, sym(m, "_miniamfi_conf") + 32, 8) == struct.pack("<Q", policy) and
            data_at(m, policy + 2432, 8) == struct.pack("<Q", callback) and
            sha(m.body("_miniamfi_vnode_check_signature")[1]) ==
            "d5dfde34410a602be97208a817443dcceb710b682a698fbc71eccc03df65e1be", "unexpected signature policy")
    return dict(vfs_entries=names, apfs_mountroot=hex(pointers[1]), mockfs_mountroot=hex(pointers[3]),
                linked_direct_branches=edges, signature_policy="port MiniAMFI stand-in",
                vnode_signature_callback=hex(callback), trusted_issuer_authorization_demonstrated=False)


def checksum_leaf(m, block):
    """Run just the linked APFS checksum checker, including its natural RET."""
    import unicorn as u
    from unicorn import arm64_const as a

    require(len(block) == 4096 and u.__version__ == "2.1.4", "unsupported block or emulator")
    pc, code = m.body("_apfs_checksum_ok")
    require(len(code) == 204 and sha(code) == CHECKSUM_FUNCTION, "unreviewed checksum code")
    # The Mach-O VA is retained. Guest data is one read-only page. The sentinel
    # is the emulation stop address and has no executable mapping.
    data, end = 0x200000, 0x400000
    cpu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    cpu.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    cpu.mem_map(pc & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    cpu.mem_write(pc, code)
    cpu.mem_map(data, 4096, u.UC_PROT_READ)
    cpu.mem_write(data, bytes(block))
    for reg, value in ((a.UC_ARM64_REG_PSTATE, 0x3c5), (a.UC_ARM64_REG_X0, data),
                       (a.UC_ARM64_REG_X1, len(block)), (a.UC_ARM64_REG_LR, end)):
        cpu.reg_write(reg, value)
    seen = bytearray(4096)
    steps = []

    def on_code(uc, address, size, _):
        require(pc <= address < pc + len(code) and size == 4, "instruction left checksum function")
        steps.append(address)

    def on_mem(uc, access, address, size, value, _):
        require(access == u.UC_MEM_READ and data <= address and address + size <= data + 4096,
                "non-disk memory access in checksum function")
        offset = address - data
        seen[offset:offset + size] = b"\x01" * size

    cpu.hook_add(u.UC_HOOK_CODE, on_code)
    cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, on_mem)
    cpu.emu_start(pc, end, count=25_000)
    require(cpu.reg_read(a.UC_ARM64_REG_PC) == end and len(steps) >= 1022 and all(seen)
            and code[steps[-1]-pc:steps[-1]-pc+4] == bytes.fromhex("c0035fd6"), "incomplete checksum return")
    value = cpu.reg_read(a.UC_ARM64_REG_X0)
    require(value in (0, 1), "invalid checksum result")
    return dict(function="_apfs_checksum_ok", va=hex(pc), code_sha256=CHECKSUM_FUNCTION,
                accepted=bool(value), instructions=len(steps), different_disk_bytes_read=sum(seen),
                guest_writes=0)


def signature(raw):
    # Check all 16 KiB slots, including the partial last page, against the original
    # embedded CodeDirectory. The general Mach-O parser also pins the full image.
    require(len(raw) == 34912, "incorrect stage0 length")
    offset, size = 0x86f0, 368
    sig = raw[offset:]
    require(len(sig) == size and struct.unpack_from(">3I", sig) == (0xfade0cc0, 313, 3)
            and struct.unpack_from(">6I", sig, 12) == (0, 36, 2, 293, 65536, 305),
            "incorrect embedded signature")
    cd = sig[36:293]
    require(sha(cd) == CD and struct.unpack_from(">9I4B", cd) ==
            (0xfade0c02, 257, 0x20100, 2, 161, 48, 2, 3, offset, 32, 2, 0, 14), "incorrect CodeDirectory")
    for i in range(3):
        page = raw[i * 16384:min((i + 1) * 16384, offset)]
        require(hashlib.sha256(page).digest() == cd[161+32*i:193+32*i], "invalid signed code page")
    _, entry, symbols = stage0.parse(raw)
    svc = symbols["_mini_syscall"] + 7 * 4
    require(struct.unpack_from("<I", raw, svc - stage0.BASE)[0] == stage0.SVC,
            "unexpected stage0 syscall site")
    fmt = b"stage0: cannot mount /dev/md1 on /annibale: %s\n"
    require(raw.count(fmt + b"\0") == 1, "missing original stage0 output format")
    return dict(sha256=sha(raw), cdhash_sha256_truncated=CD[:40], code_directory_sha256=CD,
                signed_pages=3, signing="ad hoc", user_entry_unslid=hex(entry),
                syscall_instruction_unslid=hex(svc), saved_pc_after_svc_unslid=hex(svc + 4),
                original_mount_error_format=fmt.decode(), next_executable_if_aux_mounts="/annibale/sbin/init")


def source_identity():
    for tree, rev in ((PORT, PORT_REV), (USERLAND, USERLAND_REV)):
        actual = subprocess.check_output(["/usr/bin/git", "-C", str(tree), "rev-parse", "HEAD"], timeout=5)
        require(actual.decode().strip() == rev, "unexpected source revision")
    for file, expected in READER_SOURCES.items():
        require(sha(read(PORT_SOURCE / file, 300_000)) == expected == sha(read(BUILD_SOURCE / file, 300_000)),
                "reader and kernel build sources differ: " + file)
    for name, expected in {
        "bsd/kern/kern_minimac.c": "ffdeda58f1272e5368d1aecc769c436731b1d72f1c410eb4f10b31f9f45fb7ec",
        "libkern/amfi/miniamfi.c": "a8aec2a0f537b6ebcbc2b2232ac49255116c23bf2dfb6ddadbbc33325ff3686e",
    }.items():
        require(sha(read(PORT / "xnu/files" / name, 32_000)) ==
                expected == sha(read(BUILD_SOURCE.parents[2] / name, 32_000)), "different policy sources")
    require(sha(read(BUILDER, 4096)) == "5e5cb4dd92dca55650693bd129ff2e269a2875b17fe7c4e94f4529c51cee242a",
            "unreviewed host build recipe")
    # Check the named command implementations in the pinned tool checkout as
    # well as its independent kernel-library hash comparison above.
    names = ("build-tool.sh", "apfs-tool.c", "img.c", "apfs_tool.h", "cmd_basic.c", "cmd_annfs.c",
             "cmd_census.c", "cmd_cfrace.c", "cmd_names.c", "cmd_store.c", "cmd_wfs.c")
    for name in names:
        require((USERLAND / "tools/apfs" / name).stat().st_size < 500_000, "unexpected host tool source")
    subprocess.run(["/usr/bin/git", "-C", str(USERLAND), "diff", "--quiet", "--no-ext-diff",
                    "HEAD", "--", *("tools/apfs/" + name for name in names)], check=True, timeout=10)


def inspect():
    source_identity()
    m = MachO(KERNEL)
    route = kernel_route(m)
    root = paired_payload(m, PAYLOAD)
    require(root == read(DISK, 4 << 20), "different standalone and paired roots")
    good = checksum_leaf(m, root[:4096])
    changed = bytearray(root[:4096])
    changed[64] ^= 1
    bad = checksum_leaf(m, changed)
    require(good["accepted"] and not bad["accepted"], "checksum controls failed")
    other = stage0.executable(DISK)
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="userspace-reader-") as d:
        tmp = Path(d)
        copy, reader, program = tmp / "disk.apfs", tmp / "apfs-tool", tmp / "stage0.macho"
        copy.write_bytes(root)
        copy.chmod(0o400)
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": str(tmp), "LC_ALL": "C"}

        def run(args, timeout=15):
            return subprocess.run(args, check=True, cwd=tmp, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=timeout)

        run(["/bin/bash", str(BUILDER), str(reader)], 150)
        info = run([reader, "info", copy]).stdout.decode()
        listing = run([reader, "ls", copy, "/"]).stdout.decode()
        meta = run([reader, "stat", copy, "/sbin/launchd"]).stdout.decode()
        result = run([reader, "cat", copy, "/sbin/launchd"]).stdout
        require("APFS container, block size 4096, 1024 blocks" in info and "newest checkpoint xid 1" in info and
                "[0] PLQ110Boot  role 0x0000" in info and "files 1  dirs 3  symlinks 0" in info,
                "unexpected APFS container or volume")
        require(sorted(line.split()[-1] for line in listing.splitlines()) == ["annibale", "dev", "sbin"] and
                re.search(r"^inode\s+19\s+parent 18\s+private 19$", meta, re.M) and
                re.search(r"^mode\s+100755\s+uid 0\s+gid 0$", meta, re.M) and
                re.search(r"^size\s+34912\s+allocated 36864$", meta, re.M),
                "unexpected stage0 inode or directory")
        require(read(copy, 4 << 20) == root and result == other, "APFS changed or extractors disagree")
        program.write_bytes(result)
        signed = signature(result)
        run(["/usr/bin/codesign", "--verify", "--strict", str(program)])
    return dict(scope="host-only, ordinary files", kernel_sha256=PIN, xnup_sha256=CARRIER,
                fallback_checkpoint=1, ramdisk_sha256=sha(root), ramdisk_bytes=len(root),
                linked_kernel=route, real_kernel_checksum=good, corrupt_block_control=bad,
                apfs_reader=dict(port_revision=PORT_REV, reader_revision=USERLAND_REV,
                                 matching_sources=READER_SOURCES, volume="PLQ110Boot", block_size=4096,
                                 blocks=1024, checkpoint_xid=1, root_directories=["annibale", "dev", "sbin"],
                                 launchd_inode=19, uid=0, gid=0, mode="100755", bytes_read=34912,
                                 seven_zip_bytes_matched=True),
                stage0=dict(**signed, macos_codesign_strict=True), has_aux_ramdisk=False,
                device_access=False, xnu_vfs_mounted=False, xnu_exec_authorized=False,
                actual_pid1_observed=False, actual_el0_observed=False, console_output_observed=False)


if __name__ == "__main__":
    os.umask(0o077)
    print(json.dumps(inspect(), indent=2))
