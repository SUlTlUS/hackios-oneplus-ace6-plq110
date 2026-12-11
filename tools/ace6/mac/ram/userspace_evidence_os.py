"""Link the normal, post-EBS PLQ110 OS candidate. No EFI, package or device action."""
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

import userspace_evidence as e
import userspace_evidence_witness as w
import clock_kernel as ck
import run as ram
from verify import MachO
from irq_replay import VP, PA, segments

IRQ = e.BUILD / "cp21-handoff-dfp684wl"
IRQ_HASH = "4f80c598fd15452c1d857163bf76ee2227d2605d922ae3638f2de8a9510b5ec2"
LIST_HASH = "acf874a8ef813b0b6459261b54abd96d4d433f30842d88b3411c3f1373956b1d"
GIC_HASH = "30790059a09881c668e21e4e854fb37fb40298b40e04049ded78a9768f363f08"
FINAL = "0386362aa542604451416cc354d35d27a0c22febda524156757edd1f6aa0ee2a"
VIDEO = Path("osfmk/console/video_console.c")
MACHINE = Path("osfmk/arm64/machine_routines.c")
SYSCALL = Path("bsd/dev/arm/systemcalls.c")
PATCHED_MACHINE = e.KERNEL.parent / "patched" / MACHINE
VHASH = "2570367a76938049afa90bc456ac6a368528b4b2ce0362d2e54cac5ee13e8188"
MHASH = "effcd2885f832bbe6ae60b6514c318b69ef359e10e4f587946d8f9cc893d94b4"
SCREEN = r'''

/* The text console must have acquired and mapped precisely the PLQ110 GOP.
 * Paint a single line through XNU's usual glyph/shadow-buffer implementation.
 * No console switching, firmware calls, manual mappings or hardware setup. */
bool plq110_stage0_glyphs(const uint8_t token[8], unsigned failure);
__attribute__((noinline)) bool
plq110_stage0_glyphs(const uint8_t token[8], unsigned failure)
{
    char line[] = "PLQ110 0000000000000000 APFS MD0 PID1 EL0 OPEN";
    static const char hex[] = "0123456789abcdef";
    const uint64_t bytes = 14246400, base = 0xfc800000ULL;
    const unsigned int count = sizeof(line) - 1;
    bool ok = false;
    uint8_t any = 0;
    for (unsigned i = 0; i < 8; i++) {
        any |= token[i]; line[7+2*i] = hex[token[i] >> 4]; line[8+2*i] = hex[token[i] & 15];
    }
    if (failure > 20) { return false; }
    if (failure) {
        memset(line+23,' ',count-23);
        memcpy(line+23," GIC STOP R00",13);
        line[34] = (char)('0' + failure/10); line[35] = (char)('0' + failure%10);
    }
    if (!any || !vm_initialized || !gc_initialized || !gc_enabled || !gc_acquired ||
        gc_graphics_boot || console_is_serial() || !vinfo.v_baseaddr ||
        !lck_ticket_lock_try(&vcputc_lock, &vconsole_lck_grp)) {
        return false;
    }
    if (!gc_initialized || !gc_enabled || !gc_acquired || gc_graphics_boot ||
        !vc_rendered_font || gc_ops.paint_char != vc_paint_char ||
        vinfo.v_width != 1272 || vinfo.v_height != 2800 || vinfo.v_depth != 32 ||
        vinfo.v_rowbytes != 5088 || vinfo.v_rotate != 0 || vinfo.v_columns < count ||
        vinfo.v_rows < 2 || vinfo.v_baseaddr != lastVideoVirt || lastVideoMapSize != 0xd98000 ||
        (vinfo.v_physaddr && vinfo.v_physaddr != base) || PAGE_SIZE != 16384 ||
        (lastVideoVirt & 16383) || lastVideoVirt > (vm_offset_t)-1 - bytes) {
        goto out;
    }
    /* Verify each already-mapped visible page and the last visible byte. The
     * rounded tail is never used for glyphs or sampled as pixel data. */
    for (uint64_t i = 0; i < bytes; i += 16384) {
        if (kvtophys(lastVideoVirt + i) != base + i) { goto out; }
    }
    if (kvtophys(lastVideoVirt + bytes - 1) != base + bytes - 1) { goto out; }
    for (unsigned i = 0; i < count; i++) { gc_paint_char(i, 1, line[i], ATTR_NONE); }
    ok = true;
out:
    VCPUTC_LOCK_UNLOCK();
    return ok;
}
'''

REPORT = r'''
#include <pexpert/device_tree.h>
extern bool plq110_stage0_glyphs(const uint8_t token[8],unsigned failure);
void plq110_stage0_keep_screen(void);
void plq110_irq_notice(uint32_t phase, uint32_t reason);
static uint8_t plq110_stage0_run_id[8];
static uint32_t plq110_stage0_painted;
static bool
plq110_public_id(uint8_t id[8])
{
    DTEntry chosen;
    const void *prop;
    unsigned int len = 0;
    uint8_t any = 0;
    if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
        SecureDTGetProperty(chosen, "plq110-run-id", &prop, &len) != kSuccess || len != 8) { return false; }
    memcpy(id, prop, 8);
    for (unsigned i = 0; i < 8; i++) { any |= id[i]; }
    return any != 0;
}
__attribute__((noinline)) void
plq110_irq_notice(uint32_t phase, uint32_t reason)
{
    uint8_t id[8];
    if (phase == 0xff && reason >= 1 && reason <= 20 && plq110_public_id(id)) {
        (void)plq110_stage0_glyphs(id,reason);
    }
}
static void
plq110_stage0_screen(void)
{
    if (plq110_public_id(plq110_stage0_run_id) && plq110_stage0_glyphs(plq110_stage0_run_id,0)) {
        os_atomic_store(&plq110_stage0_painted, 1, release);
    }
}
__attribute__((noinline)) void
plq110_stage0_keep_screen(void)
{
    if (os_atomic_load(&plq110_stage0_first_svc.state, acquire) == 2 &&
        os_atomic_load(&plq110_stage0_painted, acquire) == 1) {
        (void)plq110_stage0_glyphs(plq110_stage0_run_id,0);
    }
}
'''

OLD_HALT = '''\t(void)reboot;
\t/* The single-CPU RAM loader performs the Android restart. */
\tloader_return();
\tfor (;;) {
\t\t__asm__ volatile ("wfe");
\t}'''
HALT = '''\t/* Show qualified evidence and enter the owned 75-second reset/fallback path. */
\textern void plq110_stage0_keep_screen(void);
\textern __attribute__((noreturn)) void plq110_os_reset_after_display(void);
\tif (!reboot) { plq110_stage0_keep_screen(); }
\tplq110_os_reset_after_display();'''


def one(text, old, new):
    e.require(text.count(old) == 1, "ambiguous normal-OS source anchor")
    return text.replace(old, new)


def os_sources():
    video, machine = e.read(w.SOURCE / VIDEO, 120_000), e.read(PATCHED_MACHINE, 120_000)
    e.require(e.sha(video) == VHASH and e.sha(machine) == MHASH, "unknown normal-OS source")
    syscall = w.transform(e.read(w.SYSTEMCALLS, 32768))
    syscall = one(syscall, "static __attribute__((noinline)) void\nplq110_stage0_observe", REPORT +
                  "\nstatic __attribute__((noinline)) void\nplq110_stage0_observe")
    syscall = one(syscall, "os_atomic_store(&plq110_stage0_first_svc.state, 2, release);",
                  "os_atomic_store(&plq110_stage0_first_svc.state, 2, release);\n    plq110_stage0_screen();")
    return {SYSCALL: syscall, VIDEO: video.decode() + SCREEN, MACHINE: one(machine.decode(), OLD_HALT, HALT)}


def screen_line(token):
    e.require(isinstance(token, bytes) and len(token) == 8 and any(token), "invalid public run ID")
    return "PLQ110 " + token.hex() + " APFS MD0 PID1 EL0 OPEN"


def classify_line(line, firmware_run_id):
    """Classify one transcription. Physical provenance must be established separately."""
    expected = screen_line(firmware_run_id)
    e.require(type(line) is str and len(line) <= len(expected), "invalid single display line")
    if line == expected:
        kind, reason = "stage0_first_bsd_syscall", None
    else:
        labels = {"PLQ110 " + firmware_run_id.hex() + f" GIC STOP R{i:02}": i for i in range(1,21)}
        trimmed = line.rstrip(" ")
        e.require(trimmed in labels and line in (trimmed, trimmed.ljust(len(expected))),
                  "different challenge or unrecognized terminal line")
        kind, reason = "gic_stop", labels[trimmed]
    return dict(kind=kind, gic_reason=reason, challenge_matches=True, physical_origin_verified=False)


def review(m):
    e.require(len(FINAL)==64 and e.sha(m.data) == FINAL, "different combined OS kernel")
    magic = b"XNULDRST" + bytes(24)
    slot = e.sym(m,"_loader_stub_slot")
    root = max(v+n for v,n,_,_ in segments(m)) - VP + PA
    e.require(e.data_at(m,slot,32) == magic and m.data.count(magic) == 1 and
              root == 0x905940000 and slot-VP+PA == 0x9035457f0, "different root or return-slot layout")
    route = {
        "_plq110_stage0_glyphs": {"___stack_chk_fail","_console_is_serial","_kvtophys",
                                  "_lck_ticket_lock_try","_lck_ticket_unlock","_vc_paint_char"},
        "_plq110_stage0_keep_screen": {"_plq110_stage0_glyphs"},
        "_plq110_stage0_screen": {"_plq110_public_id","_plq110_stage0_glyphs"},
        "_plq110_irq_notice": {"___stack_chk_fail","_plq110_public_id","_plq110_stage0_glyphs"},
        "_plq110_public_id": {"_SecureDTGetProperty","_SecureDTLookupEntry"},
        "_halt_all_cpus": {"_plq110_stage0_keep_screen","_plq110_os_reset_after_display"},
    }
    for n,expected in route.items():
        e.require(m.edges(n) == expected, "unreviewed post-EBS target in " + n)
    e.require("_plq110_stage0_screen" in m.edges("_plq110_stage0_observe_first_svc") and
              "_plq110_stage0_observe_first_svc" in m.edges("_unix_syscall"), "missing qualified caller")
    _, halt = m.body("_halt_all_cpus")
    ops = [x[0] for x in struct.iter_unpack("<I",halt)]
    e.require(0xd65f03c0 not in ops and not any(t&0xffe0001f==0xd4000003 for t in ops),
              "unexpected post-EBS halt return or direct monitor call")
    pointers = tuple(e.sym(m,n) for n in ("_apfs_vfsops","_apfs_mountroot","_mockfs_vfsops","_mockfs_mountroot"))
    slots = e.vfs_table(e.data_at(m,e.sym(m,"_vfstbllist"),768),*pointers)
    return dict(root_pa=hex(root),root_size=4<<20,dt_pa=hex(root+(4<<20)),
                loader_slot_file_offset=hex(m.data.index(magic)),loader_slot_va=hex(slot),loader_slot_pa=hex(slot-VP+PA),
                return_pointer_initially_zero=True,checked_direct_callees={k:sorted(v) for k,v in route.items()},
                root_filesystems=slots, terminal_service="_plq110_os_reset_after_display")


def build():
    os.umask(0o077)
    base = e.read(IRQ / "mach.plq110.os.bin", 32 << 20)
    listing = e.read(IRQ / "os.filelist", 240_000)
    e.require(e.sha(base) == IRQ_HASH and e.sha(listing) == LIST_HASH and
              e.sha(e.read(IRQ / "gic_v3_irq.o", 2 << 20)) == GIC_HASH, "changed interrupt handoff")
    objdir = w.DB.parent
    recipes = ck.named_recipes(objdir)
    db = json.loads(recipes["compile_commands.json"])
    lines = listing.decode().splitlines()
    e.require(len(lines) == len(set(lines)) == 1167, "unexpected OS link inputs")
    out = Path(tempfile.mkdtemp(dir=e.BUILD, prefix="userspace-os-"))
    src = out / "src"
    tmp = out / "tmp"
    tmp.mkdir()
    env = dict(os.environ, ZERO_AR_DATE="1", TMPDIR=str(tmp))
    cc = subprocess.check_output(["/usr/bin/xcrun", "--find", "clang"], text=True).strip()
    with ram.source_lock(w.SOURCE):
        for rel, content in os_sources().items():
            p = src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
            orig = str(w.SOURCE / rel)
            rows = [r for r in db if r["file"] == orig]
            e.require(len(rows) == 1, "unknown OS translation unit")
            argv = list(rows[0]["arguments"])
            cwd = Path(rows[0]["directory"])
            name = rel.with_suffix(".o").name
            e.require(argv[0] == cc and argv.count("-c") == argv.count("-o") == argv.count(orig) == 1 and
                      argv[argv.index("-o")+1] == name and cwd.parent.parent == objdir and
                      not any(t.startswith(("-MF","-MJ","-MD","-MMD","-save-temps","-fprofile",
                                            "-serialize-diagnostics","@")) for t in argv), "unsafe OS compile recipe")
            argv[argv.index(orig)] = str(p)
            argv[argv.index("-o")+1] = str(out / name)
            if rel == VIDEO:
                # Preserve the original translation unit's local quoted includes.
                argv += ["-iquote", str((w.SOURCE / rel).parent)]
            argv += ["-D"+w.ENABLED+"=1", "-D"+ck.DEFINE+"=1", "-fdebug-prefix-map="+str(src)+"=/PLQ110-OS"]
            ck.run_logged(argv, cwd, env, out / (name+".log"))
            old = e.KERNEL.parent / name if rel == MACHINE else cwd / name
            e.require(lines.count(str(old)) == 1, "missing original OS object")
            lines[lines.index(str(old))] = str(out/name)
        lst = out / "os.filelist"
        lst.write_text("\n".join(lines)+"\n")
        flags = shlex.split(recipes[".LDFLAGS"].decode().strip("\0\n"))
        libs = shlex.split(recipes[ck.ARCHIVES].decode())
        e.require(flags[-1] == "-lcc_kext" and "-o" not in flags and flags[0].endswith("/clang++") and libs,
                  "unknown normal-OS link recipe")
        def link(filelist, tag):
            a = flags[:-1] + ["-Wl,-reproducible", "-Wl,-oso_prefix,.", "-filelist", str(filelist)]
            a += [str(objdir/n) for n in ("lastkerneldataconst.o","lastkernelconstructor.o","nonlto.o","version.o")]
            a += ["-o",tag+".unstripped"] + flags[-1:] + libs
            ck.run_logged(a, out, env, out/(tag+".link.log"))
            ck.run_logged(["/usr/bin/xcrun","strip","-S",tag+".unstripped","-o",tag+".bin"],
                          out,env,out/(tag+".strip.log"))
            return e.read(out/(tag+".bin"),32<<20)
        ck.compare_relink(base, link(IRQ/"os.filelist","baseline"))
        binary = link(lst,"mach.plq110.userspace-os")
        e.require(binary == link(lst,"mach.plq110.userspace-os"), "unstable normal-OS relink")
    kernel = out/"mach.plq110.userspace-os.bin"
    m = MachO(kernel)
    symbols = {s:hex(e.sym(m,s)) for s in ("_plq110_stage0_first_svc","_plq110_stage0_run_id",
               "_plq110_stage0_painted","_plq110_irq_receipt","_halt_all_cpus","_loader_jump")}
    report = dict(kernel_sha256=e.sha(binary), kernel_file=kernel.name, baseline_irq_kernel=IRQ_HASH,
                  **review(m),
                  symbols=symbols, root_sha256=e.stage0.ROOT_SHA, public_id_property="/chosen/plq110-run-id",
                  default_first_program=e.stage0.EXEC_SHA, host_only=True, device_boot=False,
                  terminal_no_efi_calls=True, no_pixel_access_in_host_build=True,
                  displayed_on_board=False, byte_identical_relink=True)
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    return out, report


if __name__ == "__main__":
    d,r = build()
    print(json.dumps(dict(directory=str(d),**r),indent=2))
