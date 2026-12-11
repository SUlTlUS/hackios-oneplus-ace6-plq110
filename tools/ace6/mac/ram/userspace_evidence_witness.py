"""Compile a passive, opt-in first-syscall witness as a private XNU object on the Mac.

There is no link, package, loader, device, policy callback, privilege change or
synthetic recorder input. No capture or hardware transport is supplied here.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import userspace_evidence as e

SOURCE = e.BUILD_SOURCE.parents[2]
SYSTEMCALLS = SOURCE / "bsd/dev/arm/systemcalls.c"
SOURCE_HASH = "0f54ff2be0a07c501f203224e64b338dc80c93d792f09f953aca91b6079346ef"
DB = SOURCE / "BUILD/obj/DEVELOPMENT_ARM64_BCM2837/compile_commands.json"
DB_HASH = "e9e1458e8c835ea85b77ea677e48f6aa525ffcf211bfe8c4c538ea84e5730015"
DECLARE = "#include <sys/attr.h>\n"
CALL = "\tcode = arm_get_syscall_number(state);\n"
ENABLED = "PLQ110_STAGE0_READONLY_WITNESS"

BODY = r'''
#if defined(PLQ110_STAGE0_READONLY_WITNESS)
#include <os/atomic_private.h>
#include <sys/codesign.h>
#include <sys/fcntl.h>
#include <sys/mount.h>
#include <sys/proc_private.h>
#include <sys/vnode.h>

extern dev_t mdevlookup(int devid);

/* Only this boot's BSS is written. 0 = no observation, 1 = first call taken
 * but unqualified (or still filling), 2 = complete. A reader must bind the
 * exact newly linked image and the live, fresh run before interpreting it. */
static struct {
    uint32_t state, pid, syscall_number, saved_cpsr;
    uint64_t saved_pc, esr;
    uint32_t svc_word, md0_device;
    uint64_t mount_flags, fileid, executable_size;
    uint8_t cdhash[20];
} plq110_stage0_first_svc __attribute__((used));

static __attribute__((noinline)) void
plq110_stage0_observe_first_svc(arm_saved_state_t *s, thread_t th, proc_t p, unsigned code)
{
    static const uint8_t hash[20] = {
        0x1b,0xb1,0x9a,0xbc,0x5b,0xdc,0xa8,0x2b,0xa3,0xc7,
        0x44,0x77,0xc6,0xfb,0x8f,0x1c,0xbc,0xb3,0x0e,0xa8
    };
    uint32_t word = 0, cpsr;
    uint64_t pc, flags, esr;
    const uint8_t *actual;
    char console[sizeof("/dev/console")];
    char execpath[32];
    int execpathlen = sizeof(execpath);
    dev_t md0;
    vnode_t root = NULLVP, dev = NULLVP, text = NULLVP;
    mount_t mp;
    struct cs_blob *cs;
    struct vnode_attr va;

    if (p == PROC_NULL || p != initproc || p != current_proc() ||
        th != current_thread() || proc_pid(p) != 1 ||
        !os_atomic_cmpxchg(&plq110_stage0_first_svc.state, 0, 1, acq_rel)) {
        return;
    }
    /* Consume the first syscall even when it fails qualification. Later calls
     * can never impersonate it. The syscall's control flow is unchanged. */
    if (!is_saved_state64(s)) {
        return;
    }
    cpsr = get_saved_state_cpsr(s);
    pc = get_saved_state_pc(s);
    esr = get_saved_state_esr(s);
    if ((cpsr & 0x1f) != 0 || ((esr >> 26) & 0x3f) != 0x15 || !(esr & (1U << 25)) ||
        (esr & 0xffff) != 0x80 || pc != 0x1000016ecULL ||
        code != SYS_open || get_saved_state_reg(s, 16) != SYS_open ||
        get_saved_state_reg(s, 1) != O_RDWR || get_saved_state_reg(s, 2) != 0) {
        return;
    }
    cs = csproc_get_blob(p);
    if (cs == NULL || (actual = csblob_get_cdhash(cs)) == NULL ||
        memcmp(actual, hash, sizeof(hash)) != 0 ||
        copyin((user_addr_t)(pc - 4), &word, sizeof(word)) != 0 || word != 0xd4001001 ||
        copyin((user_addr_t)get_saved_state_reg(s, 0), console, sizeof(console)) != 0 ||
        memcmp(console, "/dev/console", sizeof(console)) != 0) {
        return;
    }

    root = vfs_rootvnode();
    text = proc_getexecutablevnode(p);
    md0 = mdevlookup(0);
    if (root == NULLVP || text == NULLVP || md0 == NODEV || rootdev != md0 ||
        (mp = vnode_mount(root)) == NULL || mp != vnode_mount(text) ||
        (dev = vfs_devvp(mp)) == NULLVP || vnode_specrdev(dev) != md0 ||
        strcmp(vfs_statfs(mp)->f_fstypename, "apfs") != 0 ||
        vn_getpath(text, execpath, &execpathlen) != 0 || strcmp(execpath, "/sbin/launchd") != 0) {
        goto out;
    }
    flags = vfs_flags(mp);
    if ((flags & (MNT_ROOTFS | MNT_RDONLY)) != (MNT_ROOTFS | MNT_RDONLY)) {
        goto out;
    }
    VATTR_INIT(&va);
    VATTR_WANTED(&va, va_fileid);
    VATTR_WANTED(&va, va_data_size);
    if (vnode_getattr(text, &va, vfs_context_current()) ||
        !VATTR_IS_SUPPORTED(&va, va_fileid) || !VATTR_IS_SUPPORTED(&va, va_data_size) ||
        va.va_fileid != 19 || va.va_data_size != 34912) {
        goto out;
    }
    /* Save values from the live trap and mount. No user or kernel pointers. */
    plq110_stage0_first_svc.pid = (uint32_t)proc_pid(p);
    plq110_stage0_first_svc.syscall_number = code;
    plq110_stage0_first_svc.saved_cpsr = cpsr;
    plq110_stage0_first_svc.saved_pc = pc;
    plq110_stage0_first_svc.esr = esr;
    plq110_stage0_first_svc.svc_word = word;
    plq110_stage0_first_svc.md0_device = (uint32_t)md0;
    plq110_stage0_first_svc.mount_flags = flags;
    plq110_stage0_first_svc.fileid = va.va_fileid;
    plq110_stage0_first_svc.executable_size = va.va_data_size;
    memcpy(plq110_stage0_first_svc.cdhash, actual, sizeof(hash));
    os_atomic_store(&plq110_stage0_first_svc.state, 2, release);
out:
    if (dev != NULLVP) { vnode_put(dev); }
    if (text != NULLVP) { vnode_put(text); }
    if (root != NULLVP) { vnode_put(root); }
}
#endif
'''


def transform(raw):
    e.require(hashlib.sha256(raw).hexdigest() == SOURCE_HASH, "unreviewed syscall translation unit")
    s = raw.decode("utf-8")
    e.require(s.count(DECLARE) == s.count(CALL) == 1, "ambiguous observation point")
    # XNU assertion and sanitizer sites embed original line numbers even into
    # instruction immediates. Restore the logical source on both sides.
    quoted = json.dumps(str(SYSTEMCALLS))
    def resume(anchor):
        return "#line " + str(s[:s.index(anchor)+len(anchor)].count("\n")+1) + " " + quoted + "\n"
    return ("#line 1 " + quoted + "\n" + s.replace(DECLARE, DECLARE + BODY + "\n" + resume(DECLARE))
            .replace(CALL, CALL + "#if defined(" + ENABLED + ")\n"
                     "\tplq110_stage0_observe_first_svc(state, thread_act, proc, code);\n#endif\n" + resume(CALL)))


def object_text(path):
    raw = e.read(path, 2 << 20)
    magic, cpu, _, kind, ncmd, size = struct.unpack_from("<6I", raw)
    e.require((magic, cpu, kind) == (0xfeedfacf, 0x100000c, 1) and ncmd < 32 and
              size <= len(raw) - 32, "unexpected object format")
    p, data = 32, []
    for _ in range(ncmd):
        cmd, n = struct.unpack_from("<II", raw, p)
        e.require(n >= 8 and p+n <= 32+size, "bad object command")
        if cmd == 0x19:
            sections, = struct.unpack_from("<I", raw, p+64)
            e.require(n == 72 + sections * 80, "bad object section table")
            for q in range(p+72, p+n, 80):
                name, seg, _, length, off = struct.unpack_from("<16s16sQQI", raw, q)
                if name.rstrip(b"\0") == b"__text" and seg.rstrip(b"\0") == b"__TEXT":
                    e.require(0 < length <= len(raw)-off, "bad object text")
                    data.append(raw[off:off+length])
        p += n
    e.require(p == 32+size and len(data) == 1, "missing object text")
    return data[0]


def build(parent=None):
    original = e.read(SYSTEMCALLS, 32768)
    db = e.read(DB, 16 << 20)
    e.require(e.sha(db) == DB_HASH, "unreviewed compile database")
    items = [r for r in json.loads(db) if r["file"] == str(SYSTEMCALLS)]
    e.require(len(items) == 1, "ambiguous compile recipe")
    record = items[0]
    cc = subprocess.check_output(["/usr/bin/xcrun", "--find", "clang"], text=True).strip()
    args = list(record["arguments"])
    expected_cwd = DB.parent / "bsd/DEVELOPMENT"
    e.require(record["directory"] == str(expected_cwd) and args[0] == cc and
              args.count(str(SYSTEMCALLS)) == args.count("-c") == args.count("-o") == 1 and
              args[args.index("-o")+1] == "systemcalls.o" and
              not any(v.startswith(("-MF", "-MJ", "-MD", "-MMD", "-save-temps", "-fprofile",
                                    "-serialize-diagnostics", "@")) for v in args), "unsafe compilation recipe")
    parent = e.BUILD if parent is None else Path(parent).resolve(strict=True)
    e.require(parent == e.BUILD or parent.parent == e.BUILD, "requires private Mac build directory")
    out = Path(tempfile.mkdtemp(prefix="userspace-witness-", dir=parent))
    src, obj = out / "systemcalls.c", out / "systemcalls.witness.o"
    src.write_text(transform(original))
    env = dict(os.environ, ZERO_AR_DATE="1", TMPDIR=str(out))
    def compile_one(source, target, enabled):
        a = list(args)
        a[a.index(str(SYSTEMCALLS))] = str(source)
        a[a.index("-o") + 1] = str(target)
        a.append("-fdebug-prefix-map=" + str(out) + "=/PLQ110-WITNESS")
        if enabled:
            a.append("-D" + ENABLED + "=1")
        logpath = target.with_suffix(".log")
        with logpath.open("wb") as log:
            p = subprocess.run(a, cwd=expected_cwd, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=100)
        if p.returncode:
            raise RuntimeError("compilation failed, see " + str(logpath))
    control, baseline = out / "disabled.o", out / "baseline.o"
    compile_one(SYSTEMCALLS, baseline, False)
    compile_one(src, control, False)
    compile_one(src, obj, True)
    text = object_text(control)
    e.require(text == object_text(baseline) and text != object_text(obj), "invalid instrumented/control text")
    nm = subprocess.check_output(["/usr/bin/xcrun", "nm", str(obj)], text=True, timeout=10)
    for name in ("_plq110_stage0_observe_first_svc", "_plq110_stage0_first_svc", "_vfs_rootvnode",
                 "_proc_getexecutablevnode", "_vfs_devvp", "_mdevlookup", "_csproc_get_blob", "_csblob_get_cdhash"):
        e.require(any(line.split()[-1:] == [name] for line in nm.splitlines()), "absent witness symbol " + name)
    def disasm(name):
        return subprocess.check_output(["/usr/bin/xcrun", "llvm-objdump", "--macho", "-d", "--dis-symname",
                                        name, "--symbolize-operands", str(obj)], text=True, timeout=10)
    caller = disasm("_unix_syscall")
    e.require(len(re.findall(r"\bbl\s+_plq110_stage0_observe_first_svc$", caller, re.M)) == 1,
              "syscall lacks unique compiled witness call")
    observer = disasm("_plq110_stage0_observe_first_svc")
    callees = sorted(set(re.findall(r"\bbl\s+(_[^\s]+)$", observer, re.M)))
    expected = {"___stack_chk_fail", "_copyin", "_csblob_get_cdhash", "_csproc_get_blob", "_current_proc",
                "_current_thread", "_mdevlookup", "_memcmp", "_proc_getexecutablevnode", "_proc_pid",
                "_strcmp", "_vfs_context_current", "_vfs_devvp", "_vfs_flags", "_vfs_rootvnode",
                "_vfs_statfs", "_vn_getpath", "_vnode_getattr", "_vnode_mount", "_vnode_put", "_vnode_specrdev"}
    e.require(set(callees) == expected and not re.search(r"\bblr\b", observer), "unreviewed observer targets")
    receipt = dict(scope="compile only, no kernel linked or executed", original_sha256=e.sha(original),
                   generated_sha256=e.sha(e.read(src, 32768)), object_sha256=e.sha(e.read(obj, 2 << 20)),
                   disabled_matches_original_text=True, original_text_sha256=e.sha(text),
                   observer_direct_calls=callees, callsite_in="_unix_syscall",
                   compiled_for="arm64", normal_syscall_preserved=True, signature_callback_modified=False,
                   device_used=False, runtime_observation=False, external_transport=False)
    (out / "compile.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return out


if __name__ == "__main__":
    os.umask(0o077)
    print(build())
