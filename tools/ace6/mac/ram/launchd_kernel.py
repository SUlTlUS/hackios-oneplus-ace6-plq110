"""Build and statically audit the Step-2 PLQ110 kernel (RO UFS + console-to-ramoops + rootdev launchd). Host only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile

import entry_kernel as entry
import ufs_ro_kernel as ufs_ro
import userspace_evidence as e
import userspace_evidence_witness as witness
from verify import MachO

NAME = 'mach.plq110.launchd'
BASE_DIR = e.BUILD / 'ufs-ro-board-zkfwpnjj'
BASE_KERNEL_SHA = '78b354bd61026fbd7b6580deb33e3682975d9f8452295dd4f579a1f5a1477fe2'
BOARD = entry.BOARD

UFS_INC = BOARD / 'plq110-ufs-launchd.inc'
BOARD_INC = BOARD / 'plq110-launchd-board.inc'
RESET_SRC = BOARD / 'irq-handoff-reset-launchd.c'
INPUT_SRC = BOARD / 'plq110-input.c'
INPUT_HEADERS = tuple(BOARD / name for name in ('plq110-s3910-geni.h', 'plq110-s3910-runtime.inc'))
INPUT_REL = Path('bsd/dev/annibale/annibale_goodix.c')
K90_GPU = BOARD / 'k90-gpu'
K90_GPU_FILES = (
    'bsd/dev/adreno8/adreno8_bo.c',
    'bsd/dev/adreno8/adreno8_bo_private.h',
    'bsd/dev/adreno8/adreno8_hfi.c',
    'bsd/dev/adreno8/adreno8_private.h',
    'bsd/dev/adreno8/adreno8_rpmh.c',
    'bsd/dev/annibale/annibale_rpmh.c',
    'bsd/dev/annibale/annibale_cpufreq.c',
    'bsd/dev/annibale/annibale_gpu_dispatch.c',
    'bsd/sys/annibale_rpmh.h',
    'bsd/sys/annibale_input.h',
    'iokit/Kernel/AnnibaleGPU.cpp',
    'iokit/Kernel/AnnibaleGPUMemory.inc',
    'iokit/Kernel/MiniIOMobileFramebuffer.cpp',
    'iokit/Kernel/MiniFramebufferDCS.inc',
    'iokit/Kernel/MiniFramebufferDim.inc',
    'iokit/Kernel/MiniFramebufferDpuScale.inc',
    'iokit/Kernel/MiniFramebufferFlip.inc',
    'iokit/Kernel/MiniFramebufferIsland.h',
    'iokit/Kernel/MiniFramebufferRecord.inc',
    'iokit/Kernel/MiniFramebufferRows.inc',
    'iokit/Kernel/MiniFramebufferUserClient.inc',
    'iokit/Kernel/MiniIOSurface.cpp',
    'iokit/Kernel/MiniIOSurface.h',
    'iokit/Kernel/MiniIOSurfaceNotifier.inc',
    'iokit/Kernel/MiniIOSurfaceSharedEvent.inc',
    'iokit/Kernel/MiniIOSurfaceUserClient.inc',
    'iokit/Kernel/MiniM2Scaler.cpp',
)


def req(ok, message):
    e.require(ok, 'PLQ110 Step-2 kernel: ' + message)


def _ensure_token(run_file):
    if run_file is not None:
        p = Path(run_file).resolve(strict=True)
        st = p.stat()
        req(p.is_relative_to(e.BUILD) and (st.st_mode & 0o077) == 0 and st.st_size == 8,
            'requires a private 8-byte token file in mac-build')
        raw = e.read(p, 8)
    else:
        raw = secrets.token_bytes(8)
        while int.from_bytes(raw, 'little') in (0, 2**64 - 1):
            raw = secrets.token_bytes(8)
        fd, name = tempfile.mkstemp(prefix='launchd1-token-', dir=e.BUILD)
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
        p = Path(name)
        p.chmod(0o600)
    grant = int.from_bytes(raw, 'little')
    req(0 < grant < 2**64 - 1, 'bad grant token')
    return p, raw, grant


def _recipe(db, cc, rel, directory=None):
    orig = str(witness.SOURCE / rel)
    rows = [r for r in db if r['file'] == orig and
            (directory is None or Path(r['directory']).resolve() == Path(directory).resolve())]
    req(len(rows) == 1, 'ambiguous compile recipe for ' + str(rel))
    args = list(rows[0]['arguments'])
    d = Path(rows[0]['directory'])
    req(args[0] == cc and args.count('-c') == args.count('-o') == args.count(orig) == 1 and
        not any(t.startswith(('-MF', '-MJ', '-MD', '-MMD', '-save-temps', '-fprofile', '@', '-serialize-diagnostics'))
                for t in args),
        'untrusted compile recipe for ' + str(rel))
    return orig, d, args


def _rewrite_plx_defines(src_text, grant, args_pa, md1_size=0x400000):
    out, n1 = re.subn(r'^#define PLX_ENTRY_GRANT 0x[0-9a-fA-F]+$',
                      f'#define PLX_ENTRY_GRANT 0x{grant:016x}', src_text, flags=re.MULTILINE)
    out, n2 = re.subn(r'^#define PLX_ARGS_PA 0x[0-9a-fA-F]+$',
                      f'#define PLX_ARGS_PA 0x{args_pa:x}', out, flags=re.MULTILINE)
    req(n1 == 1 and n2 == 1, 'failed to update PLX_ENTRY_GRANT / PLX_ARGS_PA defines')
    if 'add x10, x20, #0x404, lsl #12' in out:
        top_pages = (md1_size + 0x4000) >> 12
        req(0 < top_pages <= 0xfff, 'out-of-range md1_size for start.s top check')
        out, n3 = re.subn(r'add x10, x20, #0x404, lsl #12',
                          f'add x10, x20, #{top_pages:#x}, lsl #12', out)
        req(n3 == 1, 'failed to update start.s topOfKernelData offset')
    return out


def build(run_file=None, md1_size=0x400000, ath12k_obj=None, *, live_usb=False):
    os.umask(0o077)
    req(md1_size in (0x400000, 0x800000, 0xf00000), 'unsupported md1_size')
    ath12k_path = Path(ath12k_obj).resolve(strict=True) if ath12k_obj is not None else None
    if ath12k_path is not None:
        req(ath12k_path.is_file(), 'missing ath12k_obj file')
    base_bin = MachO(BASE_DIR / 'mach.plq110.bsd-panel.bin')
    req(e.sha(base_bin.data) == BASE_KERNEL_SHA, 'unexpected UFS RO base kernel')
    base_list = e.read(BASE_DIR / 'os.filelist', 256 << 10).decode().splitlines()
    req(len(base_list) == len(set(base_list)) == 1167, 'unexpected base object list length')

    token_path, run_bytes, grant = _ensure_token(run_file)
    out = Path(tempfile.mkdtemp(prefix='launchd-kernel-', dir=e.BUILD))
    (out / 'tmp').mkdir()
    (out / 'headers').mkdir()
    print(out, flush=True)

    # Copy headers from BASE_DIR for video_console.c
    for hfile in (BASE_DIR / 'headers').iterdir():
        if hfile.is_file():
            shutil.copy2(hfile, out / 'headers' / hfile.name)

    env = dict(os.environ, ZERO_AR_DATE='1', TMPDIR=str(out / 'tmp'))
    with entry.ram.source_lock(witness.SOURCE):
        rr = entry.ck.named_recipes(witness.DB.parent)
        db = json.loads(rr['compile_commands.json'])
        cc = subprocess.check_output(['/usr/bin/xcrun', '--find', 'clang'], text=True).strip()
        flags = shlex.split(rr['.LDFLAGS'].decode().strip('\0\n'))
        libs = shlex.split(rr[entry.ck.ARCHIVES].decode())
        req(flags[0].endswith('/clang++') and flags[-1] == '-lcc_kext' and libs and '-o' not in flags,
            'linker recipe changed')

        def link(filelist, stem):
            argv = flags[:-1] + ['-Wl,-reproducible', '-Wl,-oso_prefix,.', '-filelist', str(filelist)]
            argv += [str(witness.DB.parent / n) for n in
                     ('lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o', 'version.o')]
            entry.ck.run_logged(argv + ['-o', stem + '.unstripped'] + flags[-1:] + libs,
                                out, env, out / (stem + '.link.log'))
            entry.ck.run_logged(['/usr/bin/xcrun', 'strip', '-S', stem + '.unstripped', '-o', stem + '.bin'],
                                out, env, out / (stem + '.strip.log'))
            return MachO(out / (stem + '.bin'))

        # Stage sources for annibale_ufs.c
        ufs_rel = ufs_ro.REL
        orig_ufs_bytes = e.read(witness.SOURCE / ufs_rel, 64 << 10)
        req(e.sha(orig_ufs_bytes) == ufs_ro.OLD_SRC, 'unexpected annibale_ufs.c')
        ufs_idx = orig_ufs_bytes.index(ufs_ro.SLICE_MARKER)
        ufs_c = out / 'src' / ufs_rel
        ufs_c.parent.mkdir(parents=True, exist_ok=True)
        ufs_c.write_bytes(orig_ufs_bytes[:ufs_idx] + b'#include "plq110-ufs-launchd.inc"\n')
        impl_bytes = e.read(UFS_INC, 64 << 10)
        ufs_c.with_name(UFS_INC.name).write_bytes(impl_bytes)

        # Stage sources for gic_v3_irq.c (upstream GICv3 with SMP SGIs/SPIs + irq-handoff-reset-launchd.c)
        gic_rel = Path('osfmk/arm64/gic_v3_irq.c')
        gic_dir = out / 'src' / gic_rel.parent
        gic_dir.mkdir(parents=True, exist_ok=True)
        gic_src_txt = e.read(witness.SOURCE / gic_rel, 128 << 10).decode()
        req(gic_src_txt.endswith('#endif /* GENERIC_GIC_V3_IRQ */\n'), 'unexpected upstream gic_v3_irq.c tail')
        (gic_dir / 'gic_v3_irq.c').write_text(gic_src_txt + '\n#include "irq-handoff-reset.c"\n')
        reset_bytes = e.read(RESET_SRC, 32 << 10)
        (gic_dir / 'irq-handoff-reset.c').write_bytes(reset_bytes)

        # Stage sources for GenericARMPE.cpp (upstream GenericARMCPU + PLQ110 SMP board start/haltRestart)
        pe_rel = Path('iokit/Kernel/GenericARMPE.cpp')
        pe_dir = out / 'src' / pe_rel.parent
        pe_dir.mkdir(parents=True, exist_ok=True)
        pe_txt = e.read(witness.SOURCE / pe_rel, 128 << 10).decode()
        probe_sig = 'IOService *\nGenericARMPE::probe(IOService * provider, SInt32 * score)\n'
        probe_end = '\treturn this;\n}\n'
        p_idx = pe_txt.index(probe_sig)
        p_end_idx = pe_txt.index(probe_end, p_idx) + len(probe_end)
        pe_txt = pe_txt[:p_idx] + pe_txt[p_end_idx:]
        start_sig = 'bool\nGenericARMPE::start(IOService * provider)\n'
        start_end = '\tMiniIONetworkStackStart();\n\treturn true;\n}\n'
        s_idx = pe_txt.index(start_sig)
        s_end_idx = pe_txt.index(start_end, s_idx) + len(start_end)
        pe_txt = pe_txt[:s_idx] + '#include "plq110-board-platform.inc"\n' + pe_txt[s_end_idx:]
        excl_old = 'return "(\'chosen\', \'memory\', \'options\', \'aliases\', \'defaults\', \'pram\', \'cpus\')";'
        excl_new = 'return "(\'chosen\', \'memory\', \'options\', \'aliases\', \'defaults\', \'pram\', \'cpus\', \'arm-io\')";'
        req(pe_txt.count(excl_old) == 1, 'unexpected excludeList in GenericARMPE.cpp')
        pe_txt = pe_txt.replace(excl_old, excl_new, 1)
        halt_sig = 'int\nGenericARMPE::haltRestart(unsigned int type)\n'
        h_idx = pe_txt.index(halt_sig)
        pe_txt = pe_txt[:h_idx] + '''int
GenericARMPE::haltRestart(unsigned int type)
{
\tswitch (type) {
\tcase kPEHaltCPU:
\tcase kPEUPSDelayHaltCPU:
\t\tplq110_stage0_keep_screen();
\t\tplq110_os_reset_after_display();
\tcase kPERestartCPU:
\t\tplq110_os_reset_after_display();
\tcase kPEPanicSync: case kPEPanicBegin:
\tcase kPEPanicDiagnosticsDone: case kPEPanicDiagnosticsInProgress:
\t\tplq110_ramoops_flush_console();
\t\treturn 0;
\tcase kPEPanicEnd:
\t\tplq110_ramoops_flush_console();
\t\tplq110_os_reset_after_display();
\tcase kPEPagingOff:
\t\treturn 0;
\tdefault:
\t\treturn kIOReturnUnsupported;
\t}
}
'''
        (pe_dir / 'GenericARMPE.cpp').write_text(pe_txt)
        board_bytes = e.read(BOARD_INC, 32 << 10)
        (pe_dir / 'plq110-board-platform.inc').write_bytes(board_bytes)

        # Stage K90 GPU/Display/Power sources (ahead of witness.SOURCE includes)
        k90_gpu_hashes = {}
        for rel in K90_GPU_FILES:
            src_bytes = e.read(K90_GPU / rel, 256 << 10)
            k90_gpu_hashes[rel] = e.sha(src_bytes)
            dst_path = out / 'src' / rel
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            dst_path.write_bytes(src_bytes)

        # Stage sources for annibale_gpu_dispatch.c and AnnibaleGPU.cpp (allow PLQ110 board profile)
        gdisp_rel = Path('bsd/dev/annibale/annibale_gpu_dispatch.c')
        gdisp_dir = out / 'src' / gdisp_rel.parent
        gdisp_dir.mkdir(parents=True, exist_ok=True)
        gdisp_txt = (gdisp_dir / 'annibale_gpu_dispatch.c').read_text()
        gdisp_anchor = 'extern bool AnnibaleGPUStart(void);'
        req(gdisp_txt.count(gdisp_anchor) == 1 and gdisp_txt.count('annibale_platform_is_annibale()') >= 1,
            'unexpected annibale_gpu_dispatch.c')
        gdisp_txt = gdisp_txt.replace('annibale_platform_is_annibale()', 'plq110_adreno830_platform()')
        gdisp_txt = gdisp_txt.replace(
            gdisp_anchor,
            gdisp_anchor + '\nextern bool plq110_board_profile(void);\n'
            'static inline bool plq110_adreno830_platform(void) {\n'
            '\treturn annibale_platform_is_annibale() || plq110_board_profile();\n'
            '}',
            1,
        )
        (gdisp_dir / 'annibale_gpu_dispatch.c').write_text(gdisp_txt)

        agpu_rel = Path('iokit/Kernel/AnnibaleGPU.cpp')
        agpu_txt = (pe_dir / 'AnnibaleGPU.cpp').read_text()
        agpu_sub_txt = e.read(witness.SOURCE / 'iokit/Kernel/AnnibaleGPUSubmit.inc', 64 << 10).decode()
        agpu_anchor = 'bool annibale_platform_is_annibale(void);'
        req(agpu_txt.count(agpu_anchor) == 1 and agpu_txt.count('annibale_platform_is_annibale()') >= 1 and
            agpu_sub_txt.count('annibale_platform_is_annibale()') >= 1,
            'unexpected AnnibaleGPU.cpp / AnnibaleGPUSubmit.inc')
        agpu_txt = agpu_txt.replace('annibale_platform_is_annibale()', 'plq110_adreno830_platform()')
        agpu_sub_txt = agpu_sub_txt.replace('annibale_platform_is_annibale()', 'plq110_adreno830_platform()')
        agpu_txt = agpu_txt.replace(
            agpu_anchor,
            agpu_anchor + '\nbool plq110_board_profile(void);\n'
            'static inline bool plq110_adreno830_platform(void) {\n'
            '\treturn annibale_platform_is_annibale() || plq110_board_profile();\n'
            '}',
            1,
        )
        (pe_dir / 'AnnibaleGPU.cpp').write_text(agpu_txt)
        (pe_dir / 'AnnibaleGPUSubmit.inc').write_text(agpu_sub_txt)

        # Stage sources for annibale_goodix.c (PLQ110 Synaptics S3910 touch + buttons)
        input_c = out / 'src' / INPUT_REL
        input_c.parent.mkdir(parents=True, exist_ok=True)
        input_bytes = e.read(INPUT_SRC, 128 << 10)
        input_c.write_bytes(input_bytes)
        input_headers = {path.name: e.read(path, 32 << 10) for path in INPUT_HEADERS}
        for name, content in input_headers.items():
            input_c.with_name(name).write_bytes(content)

        # Stage sources for annibale_battery.c (PLQ110 TI SN28Z729 read-only gauge on GPIO 66/67)
        bat_rel = Path('bsd/dev/annibale/annibale_battery.c')
        bat_trace_rel = Path('bsd/dev/annibale/annibale_battery_trace.inc')
        bat_dir = out / 'src' / bat_rel.parent
        bat_dir.mkdir(parents=True, exist_ok=True)
        bat_txt = e.read(witness.SOURCE / bat_rel, 128 << 10).decode()
        bat_trace_txt = e.read(witness.SOURCE / bat_trace_rel, 64 << 10).decode()
        (bat_dir / 'annibale_battery_trace.inc').write_text(bat_trace_txt)
        bat_ext_old = 'extern vm_offset_t ml_io_map(vm_offset_t, vm_size_t);'
        req(bat_txt.count(bat_ext_old) == 1, 'unexpected extern anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_ext_old, bat_ext_old + '\nextern bool plq110_board_profile(void);', 1)
        bat_gpio_old = '\tprintf("battery: BQ27Z561 on GPIO52/53, address %#x; reading standard commands\\n", GAUGE_ADDRESS);\n\tpins = ml_io_map(0x0f134000UL, 0x2000);'
        bat_gpio_new = '\tprintf("battery: SN28Z729 on GPIO66/67, address %#x; reading standard commands\\n", GAUGE_ADDRESS);\n\tpins = ml_io_map(0x0f142000UL, 0x2000);'
        req(bat_txt.count(bat_gpio_old) == 1, 'unexpected GPIO base anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_gpio_old, bat_gpio_new, 1)
        bat_glink_old = 'pmic_glink_poll_and_control(const struct charge_limits *limits)\n{\n\tstatic uint32_t poll_tick = 0;\n\tbool voltage = false, changed = false;\n\n\tlck_mtx_lock(&pmic_glink_lock);'
        bat_glink_new = 'pmic_glink_poll_and_control(const struct charge_limits *limits)\n{\n\tstatic uint32_t poll_tick = 0;\n\tbool voltage = false, changed = false;\n\tif (plq110_board_profile()) {\n\t\t(void)limits;\n\t\treturn;\n\t}\n\n\tlck_mtx_lock(&pmic_glink_lock);'
        req(bat_txt.count(bat_glink_old) == 1, 'unexpected pmic_glink anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_glink_old, bat_glink_new, 1)
        bat_init_old = '''\tDTEntry entry;
\tconst void *property;
\tunsigned size;
\tif (pe_arm_get_soc_base_phys() != 0x400000 ||
\t    SecureDTLookupEntry(NULL, "/arm-io/gic", &entry) != kSuccess ||
\t    SecureDTGetProperty(entry, "reg", &property, &size) != kSuccess || size != 4 * sizeof(uint64_t)) { return; }
\tconst uint64_t *reg = property;
\tif (reg[0] != 0x15c00000 || reg[2] != 0x15c80000 || reg[3] != 0x200000) { return; }
\tannibale_ipa_init();
\tannibale_modem_init();'''
        bat_init_new = '\tif (!plq110_board_profile()) { return; }'
        req(bat_txt.count(bat_init_old) == 1, 'unexpected init anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_init_old, bat_init_new, 1)
        bat_vmax_old = '\tif (values[0] > 100 || values[1] < 2500 || values[1] > 5000 ||'
        bat_vmax_new = '\tif (values[0] > 100 || values[1] < 2500 || values[1] > 9600 ||'
        req(bat_txt.count(bat_vmax_old) == 1, 'unexpected voltage range anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_vmax_old, bat_vmax_new, 1)
        bat_mv_old = '\tstate.voltage_uv = values[1] * 1000;'
        bat_mv_new = '\tuint32_t cell_mv = values[1] > 5000 ? (values[1] / 2) : values[1];\n\tstate.voltage_uv = cell_mv * 1000;'
        req(bat_txt.count(bat_mv_old) == 1, 'unexpected state.voltage_uv anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_mv_old, bat_mv_new, 1)
        bat_lim_old = '\tcharge_limits_for(state.temperature_hundredths, (int32_t)values[1], type, pdo_ma, &latch, &limits);'
        bat_lim_new = '\tcharge_limits_for(state.temperature_hundredths, (int32_t)cell_mv, type, pdo_ma, &latch, &limits);'
        req(bat_txt.count(bat_lim_old) == 1, 'unexpected charge_limits_for anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_lim_old, bat_lim_new, 1)
        bat_chgr_old = '\tif (!chgr_now && !mca_recent(MCA_CHG_STATUS, &chgr)) {\n\t\tchgr = -1;\n\t}'
        bat_chgr_new = '''\tif (!chgr_now && !mca_recent(MCA_CHG_STATUS, &chgr)) {
\t\tchgr = -1;
\t}
\tif (plq110_board_profile() && chgr_mod.found) {
\t\tuint8_t st1 = 0;
\t\tif (spmi_read_reg(&chgr_mod, CHGR_STATUS_1, &st1)) {
\t\t\tchgr = (int32_t)(st1 & CHGR_STATE_MASK);
\t\t\tchgr_now = true;
\t\t\tif ((st1 & 0x80u) != 0 || (chgr >= CHGR_TRICKLE && chgr <= CHGR_TAPER)) {
\t\t\t\tvbus_now = vbus_known = true;
\t\t\t\tvbus_uv = 5000000;
\t\t\t}
\t\t}
\t}'''
        req(bat_txt.count(bat_chgr_old) == 1, 'unexpected chgr_now anchor in annibale_battery.c')
        bat_txt = bat_txt.replace(bat_chgr_old, bat_chgr_new, 1)
        (bat_dir / 'annibale_battery.c').write_text(bat_txt)

        # Stage start.s and video_console.c
        asm_rel = entry.ASM
        vid_rel = entry.VIDEO
        (out / 'src' / asm_rel).parent.mkdir(parents=True, exist_ok=True)
        (out / 'src' / vid_rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(BASE_DIR / 'src' / vid_rel.parent / 'plq110-progress-screen.inc',
                     out / 'src' / vid_rel.parent / 'plq110-progress-screen.inc')
        asm_base_txt = (BASE_DIR / 'src' / asm_rel).read_text()
        if live_usb:
            asm_base_txt = asm_base_txt.replace(
                'mov x10, #0x80000000\n    cmp x9, x10',
                'mov x10, #0x80000000\n    movk x10, #1, lsl #16\n    movk x10, #0x100\n    cmp x9, x10',
                1,
            )
            req('movk x10, #0x100' in asm_base_txt, 'live boot MPIDR check was not installed')
        vid_base_txt = (BASE_DIR / 'src' / vid_rel).read_text()
        # Suppress framebuffer text drawing once iOS renders its first frame while keeping loader_live log intact.
        vid_marker = 'struct vc_info vinfo;'
        req(vid_base_txt.count(vid_marker) == 1, 'unexpected vinfo marker in video_console.c')
        vid_base_txt = vid_base_txt.replace(
            vid_marker,
            vid_marker + '\nextern uint32_t annibale_frames_shown;',
            1,
        )
        for vc_fn in ('vc_clear_screen', 'vc_paint_char', 'vc_reverse_cursor', 'vc_scroll_down', 'vc_scroll_up'):
            m_fn = re.search(rf'(static void\s+{vc_fn}\s*\([^)]*\)\s*\{{.*?\n)(\tif \(!vinfo\.v_depth\) \{{|\tuint32_t \*where;)', vid_base_txt, re.DOTALL)
            if vc_fn == 'vc_reverse_cursor':
                old_cur = '\tuint32_t *where;\n\tint line, col;\n\n\tif (!vinfo.v_depth) {'
                req(vid_base_txt.count(old_cur) == 1, 'unexpected vc_reverse_cursor body in video_console.c')
                vid_base_txt = vid_base_txt.replace(
                    old_cur,
                    '\tuint32_t *where;\n\tint line, col;\n\n\tif (!vinfo.v_depth || annibale_frames_shown != 0) {',
                    1,
                )
            else:
                req(m_fn is not None and m_fn.group(2) == '\tif (!vinfo.v_depth) {', f'unexpected {vc_fn} guard')
                start, end = m_fn.span(2)
                vid_base_txt = vid_base_txt[:start] + '\tif (!vinfo.v_depth || annibale_frames_shown != 0) {' + vid_base_txt[end:]

        # Compile static objects once (annibale_ufs.o, annibale_goodix.o and gic_v3_irq.o do not depend on args_pa)
        ufs_orig, ufs_cwd, ufs_args = _recipe(db, cc, ufs_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        ufs_args[ufs_args.index(ufs_orig)] = str(ufs_c)
        ufs_args[ufs_args.index('-o') + 1] = str(out / 'annibale_ufs.o')
        ufs_args += ['-Oz', '-iquote', str((witness.SOURCE / ufs_rel).parent),
                     '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD']
        entry.ck.run_logged(ufs_args, ufs_cwd, env, out / 'annibale_ufs.compile.log')

        def compile_staged(rel, out_name, dir_hint):
            orig, cwd, args = _recipe(db, cc, rel, witness.DB.parent / dir_hint)
            args[args.index(orig)] = str(out / 'src' / rel)
            args[args.index('-o') + 1] = str(out / out_name)
            first_i = args.index('-I')
            args[first_i:first_i] = ['-I', str(out / 'src/bsd')]
            args += ['-iquote', str((out / 'src' / rel).parent),
                     '-iquote', str((witness.SOURCE / rel).parent),
                     '-iquote', str(witness.SOURCE / 'bsd/dev/adreno8'),
                     '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD']
            entry.ck.run_logged(args, cwd, env, out / f'{out_name}.compile.log')

        inp_orig, inp_cwd, inp_args = _recipe(db, cc, INPUT_REL, witness.DB.parent / 'bsd/DEVELOPMENT')
        inp_args[inp_args.index(inp_orig)] = str(input_c)
        inp_args[inp_args.index('-o') + 1] = str(out / 'annibale_goodix.o')
        inp_first_i = inp_args.index('-I')
        inp_args[inp_first_i:inp_first_i] = ['-I', str(out / 'src/bsd')]
        inp_args += ['-iquote', str((witness.SOURCE / INPUT_REL).parent),
                     '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD']
        entry.ck.run_logged(inp_args, inp_cwd, env, out / 'annibale_goodix.compile.log')

        bat_orig, bat_cwd, bat_args = _recipe(db, cc, bat_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        bat_args[bat_args.index(bat_orig)] = str(bat_dir / 'annibale_battery.c')
        bat_args[bat_args.index('-o') + 1] = str(out / 'annibale_battery.o')
        bat_first_i = bat_args.index('-I')
        bat_args[bat_first_i:bat_first_i] = ['-I', str(out / 'src/bsd')]
        bat_args += ['-iquote', str(bat_dir),
                     '-iquote', str((witness.SOURCE / bat_rel).parent),
                     '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD']
        entry.ck.run_logged(bat_args, bat_cwd, env, out / 'annibale_battery.compile.log')

        gic_orig, gic_cwd, gic_args = _recipe(db, cc, gic_rel)
        gic_args[gic_args.index(gic_orig)] = str(out / 'src' / gic_rel)
        gic_args[gic_args.index('-o') + 1] = str(out / 'gic_v3_irq.o')
        gic_args += ['-iquote', str(out / 'headers'),
                     '-iquote', str((witness.SOURCE / gic_rel).parent),
                     '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD']
        entry.ck.run_logged(gic_args, gic_cwd, env, out / 'gic_v3_irq.compile.log')

        k90_obj_specs = (
            (Path('bsd/dev/adreno8/adreno8_bo.c'), 'adreno8_bo.o', 'bsd/DEVELOPMENT'),
            (Path('bsd/dev/adreno8/adreno8_hfi.c'), 'adreno8_hfi.o', 'bsd/DEVELOPMENT'),
            (Path('bsd/dev/adreno8/adreno8_rpmh.c'), 'adreno8_rpmh.o', 'bsd/DEVELOPMENT'),
            (Path('bsd/dev/annibale/annibale_rpmh.c'), 'annibale_rpmh.o', 'bsd/DEVELOPMENT'),
            (Path('bsd/dev/annibale/annibale_cpufreq.c'), 'annibale_cpufreq.o', 'bsd/DEVELOPMENT'),
            (gdisp_rel, 'annibale_gpu_dispatch.o', 'bsd/DEVELOPMENT'),
            (agpu_rel, 'AnnibaleGPU.cpo', 'iokit/DEVELOPMENT'),
            (Path('iokit/Kernel/MiniIOMobileFramebuffer.cpp'), 'MiniIOMobileFramebuffer.cpo', 'iokit/DEVELOPMENT'),
            (Path('iokit/Kernel/MiniIOSurface.cpp'), 'MiniIOSurface.cpo', 'iokit/DEVELOPMENT'),
            (Path('iokit/Kernel/MiniM2Scaler.cpp'), 'MiniM2Scaler.cpo', 'iokit/DEVELOPMENT'),
        )
        for rel_p, obj_n, d_hint in k90_obj_specs:
            compile_staged(rel_p, obj_n, d_hint)

        # 2-pass (up to 3) geometry convergence for md0/dt/args/md1/top
        md0_pa = 0x905940000
        args_pa = 0x905d50000
        md1_pa = 0x905d54000
        top_pa = md1_pa + md1_size

        pe_orig, pe_cwd, pe_args_base = _recipe(db, cc, pe_rel, witness.DB.parent / 'iokit/DEVELOPMENT')
        asm_orig, asm_cwd, asm_args_base = _recipe(db, cc, asm_rel)
        vid_orig, vid_cwd, vid_args_base = _recipe(db, cc, vid_rel)

        geom = None
        fl = out / 'os.filelist'
        m = None
        for attempt in range(3):
            (out / 'src' / asm_rel).write_text(_rewrite_plx_defines(asm_base_txt, grant, args_pa, md1_size))
            (out / 'src' / vid_rel).write_text(_rewrite_plx_defines(vid_base_txt, grant, args_pa, md1_size))

            pe_a = list(pe_args_base)
            pe_a[pe_a.index(pe_orig)] = str(out / 'src' / pe_rel)
            pe_a[pe_a.index('-o') + 1] = str(out / 'GenericARMPE.cpo')
            pe_a += [
                '-iquote', str((witness.SOURCE / pe_rel).parent),
                f'-DPLQ_STEP2_MD0_PA={md0_pa:#x}ULL',
                f'-DPLQ_STEP2_MD1_PA={md1_pa:#x}ULL',
                f'-DPLQ_STEP2_MD1_SIZE={md1_size:#x}ULL',
                f'-DPLQ_STEP2_TOP_PA={top_pa:#x}ULL',
                f'-DPLQ_STEP2_LIVE_USB={int(live_usb)}',
                '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD',
            ]
            entry.ck.run_logged(pe_a, pe_cwd, env, out / 'GenericARMPE.compile.log')

            asm_a = list(asm_args_base)
            asm_a[asm_a.index(asm_orig)] = str(out / 'src' / asm_rel)
            asm_a[asm_a.index('-o') + 1] = str(out / 'start.o')
            asm_a += ['-iquote', str((witness.SOURCE / asm_rel).parent),
                      '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD']
            entry.ck.run_logged(asm_a, asm_cwd, env, out / 'start.compile.log')

            vid_a = list(vid_args_base)
            vid_a[vid_a.index(vid_orig)] = str(out / 'src' / vid_rel)
            vid_a[vid_a.index('-o') + 1] = str(out / 'video_console.o')
            vid_a += ['-iquote', str(out / 'headers'),
                      '-iquote', str((witness.SOURCE / vid_rel).parent),
                      '-D' + witness.ENABLED + '=1',
                      '-D' + entry.ck.DEFINE + '=1',
                      '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-LAUNCHD']
            entry.ck.run_logged(vid_a, vid_cwd, env, out / 'video_console.compile.log')

            new_list = list(base_list)
            repl = {
                str(BASE_DIR / 'annibale_ufs.o'): str(out / 'annibale_ufs.o'),
                str(BASE_DIR / 'gic_v3_irq.o'): str(out / 'gic_v3_irq.o'),
                str(BASE_DIR / 'GenericARMPE.cpo'): str(out / 'GenericARMPE.cpo'),
                str(BASE_DIR / 'start.o'): str(out / 'start.o'),
                str(BASE_DIR / 'video_console.o'): str(out / 'video_console.o'),
            }
            for obj_name in (
                'annibale_goodix.o', 'annibale_battery.o',
                'adreno8_bo.o', 'adreno8_hfi.o', 'adreno8_rpmh.o',
                'annibale_rpmh.o', 'annibale_cpufreq.o', 'annibale_gpu_dispatch.o',
                'AnnibaleGPU.cpo', 'MiniIOMobileFramebuffer.cpo',
                'MiniIOSurface.cpo', 'MiniM2Scaler.cpo',
            ):
                hits = [o for o in new_list if Path(o).name == obj_name]
                req(len(hits) == 1, 'missing object in base list: ' + obj_name)
                repl[hits[0]] = str(out / obj_name)
            for old_o, new_o in repl.items():
                req(new_list.count(old_o) == 1, 'missing object in base list: ' + old_o)
                new_list[new_list.index(old_o)] = new_o
            staged_ath12k = None
            if ath12k_path is not None:
                staged_ath12k = out / 'ath12k.o'
                shutil.copy2(ath12k_path, staged_ath12k)
                new_list.append(str(staged_ath12k))
            fl.write_text('\n'.join(new_list) + '\n')

            m = link(fl, NAME)
            g = entry.geometry(m)
            new_md0 = int(g['root'], 16)
            new_args = int(g['args'], 16)
            new_md1 = new_args + 0x4000
            new_top = new_md1 + md1_size
            if (new_md0, new_args, new_md1, new_top) == (md0_pa, args_pa, md1_pa, top_pa):
                geom = dict(g, md1=hex(new_md1), md1_size=md1_size, top=hex(new_top))
                break
            req(attempt < 2, 'geometry did not converge')
            md0_pa, args_pa, md1_pa, top_pa = new_md0, new_args, new_md1, new_top

        req(m is not None and geom is not None, 'missing converged link')
        req(link(fl, NAME).data == m.data, 'relink not byte-reproducible')

    # Static safety audit
    import ownership_static as dis
    p = out / (NAME + '.bin')
    impl_txt = impl_bytes.decode()
    forbidden_tokens = (
        '0x2a', '0x2A', '0x8a', '0x8A', '0x42', '0x35',
        'UPIU_FLAG_WRITE', 'UTRD_DD_OUT', 'BLOCK_OP_WRITE',
        'ufshc_write', 'ufs_write',
    )
    for tok in forbidden_tokens:
        req(tok not in impl_txt, 'forbidden write opcode/flag token in plq110-ufs-launchd.inc: ' + tok)

    for obj_name in ('annibale_ufs.o', 'annibale_goodix.o'):
        obj_dis = subprocess.check_output(
            ['/usr/bin/xcrun', 'llvm-objdump', '-d', '--no-show-raw-insn', str(out / obj_name)],
            text=True,
        )
        for line in obj_dis.splitlines():
            ins = re.match(r'\s*[a-f0-9]+:\s+([a-z0-9.]+)\b', line)
            if ins:
                mnem = ins.group(1).lower()
                if obj_name == 'annibale_ufs.o':
                    req(mnem not in ('smc', 'hvc', 'msr', 'mrs'),
                        'forbidden privileged op in annibale_ufs.o: ' + line.strip())
                else:
                    req(mnem not in ('smc', 'hvc'),
                        'forbidden smc/hvc op in annibale_goodix.o: ' + line.strip())

    q = dis.code(m, p, '_bsd_init')
    dispatch = ['_IOFindBSDRoot', '_vfs_mountroot', '_devfs_kernel_mount', '_annibale_ufs_init', '_bsd_utaskbootstrap']
    order = [[(i.va - q[0].va) // 4 for i in dis.edge(m, q, fn)] for fn in dispatch]
    req(all(len(a) == 1 for a in order) and sorted(a[0] for a in order) == [a[0] for a in order],
        'wrong _bsd_init dispatch order')
    reset_seq = dis.code(m, p, '_plq110_os_reset_after_display')
    req(len(dis.edge(m, reset_seq, '_plq110_ramoops_flush_console')) >= 1 and
        len(dis.edge(m, reset_seq, '_plq110_input_quiesce')) >= 1,
        'reset path does not quiesce input and flush console to ramoops')
    wd_seq = dis.code(m, p, '_plq_console_watchdog')
    req(len(dis.edge(m, wd_seq, '_plq110_input_stop')) >= 1,
        'watchdog path does not stop input before reset')
    base_new_list = new_list[:-1] if ath12k_path is not None else new_list
    if ath12k_path is not None:
        req(len(new_list) == len(base_list) + 1 and new_list[-1] == str(out / 'ath12k.o'),
            'unexpected ath12k.o position in object list')
    diff_objs = {Path(new_p).name for old_p, new_p in zip(base_list, base_new_list) if old_p != new_p}
    expected_objs = {
        'annibale_ufs.o', 'annibale_goodix.o', 'annibale_battery.o',
        'adreno8_bo.o', 'adreno8_hfi.o', 'adreno8_rpmh.o',
        'annibale_rpmh.o', 'annibale_cpufreq.o', 'annibale_gpu_dispatch.o',
        'AnnibaleGPU.cpo', 'MiniIOMobileFramebuffer.cpo', 'MiniIOSurface.cpo', 'MiniM2Scaler.cpo',
        'gic_v3_irq.o', 'GenericARMPE.cpo', 'start.o', 'video_console.o',
    }
    req(diff_objs == expected_objs and
        '_annibale_sparse_init' not in m.edges('_bsd_init'),
        'unexpected changed objects or sparse call: ' + str(diff_objs))
    req(0x904000000 <= int(geom['root'], 16) <= 0x908000000 and int(geom['top'], 16) < 0xa80000000,
        'unexpected RAM disk geometry bounds')

    report = {
        'name': NAME,
        'sha256': e.sha(m.data),
        'previous_kernel_sha256': BASE_KERNEL_SHA,
        'geometry': geom,
        'grant_commitment': hashlib.sha256(run_bytes).hexdigest(),
        'run_file': str(token_path),
        'changed_objects': sorted(expected_objs) + (['ath12k.o'] if ath12k_path is not None else []),
        **({'ath12k_sha256': e.sha(e.read(out / 'ath12k.o', 16 << 20))} if ath12k_path is not None else {}),
        'source_sha256': {
            UFS_INC.name: e.sha(impl_bytes),
            BOARD_INC.name: e.sha(board_bytes),
            RESET_SRC.name: e.sha(reset_bytes),
            INPUT_SRC.name: e.sha(input_bytes),
            **{name: e.sha(content) for name, content in input_headers.items()},
            **{f'k90-gpu/{name}': digest for name, digest in k90_gpu_hashes.items()},
        },
        'live_usb': live_usb,
        'read_only_ufs_by_construction': True,
        'zero_write_opcodes': True,
        'annibale_sparse_absent': True,
        'bsd_init_dispatch_order_ok': True,
        'reset_flushes_ramoops': True,
    }
    (out / 'review.json').write_text(json.dumps(report, indent=2) + '\n')
    return out, report


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-file', type=Path, default=None)
    ap.add_argument('--md1-size', type=lambda s: int(s, 0), default=0x400000)
    ap.add_argument('--ath12k-obj', type=Path, default=None)
    ap.add_argument('--live-usb', action='store_true')
    args = ap.parse_args()
    out, rep = build(args.run_file, md1_size=args.md1_size, ath12k_obj=args.ath12k_obj, live_usb=args.live_usb)
    print(json.dumps(dict(directory=str(out), sha256=rep['sha256'], geometry=rep['geometry'],
                          run_file=rep['run_file']), indent=2))
