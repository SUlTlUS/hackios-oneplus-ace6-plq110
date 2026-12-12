"""Build the Ace 6 board overlay for the resident K90 loader contract."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

import entry_kernel as entry
import launchd_kernel as launchd
import k90_resident_kernel as resident
import plq110_standalone_base as standalone_base
import userspace_evidence as e
import userspace_evidence_witness as witness
from verify import MachO

SOURCE = Path('iokit/Kernel/GenericARMPE.cpp')


def board_overlay(text):
    start = text.index('\tstatic const char args[] =')
    end = text.index('\tstatic const uint64_t base =', start)
    text = text[:start] + text[end:]
    marker = 'extern "C" __attribute__((noinline)) bool\nplq110_board_profile(void)'
    helper = '''static bool
board_arg(const char *args, const char *wanted)
{
    size_t n = strlen(wanted);
    while (*args) {
        while (*args == ' ') args++;
        const char *start = args;
        while (*args && *args != ' ') args++;
        if ((size_t)(args - start) == n && memcmp(start, wanted, n) == 0) return true;
    }
    return false;
}

'''
    text = resident.one(text, marker, helper + marker)
    text = resident.one(
        text,
        '\tstatic const char ios_model[] = "iPhone18,3";',
        '\tstatic const char ios_model_v57[] = "iPhone18,3";\n'
        '\tstatic const char ios_model_v54[] = "iPhone18,2";',
    )
    text = resident.one(text, 'if (!cmd || strncmp(cmd, args, sizeof(args)) != 0)',
        'if (!cmd || !board_arg(cmd, "rootdev=md0") || !board_arg(cmd, "root_apfs=ufs_darwin") ||\n\t    !board_arg(cmd, "ufs=2") || !board_arg(cmd, "ufs_native=1") ||\n\t    !board_arg(cmd, "cpus=7") || !board_arg(cmd, "bootcpu=7"))')
    text = resident.one(
        text,
        '\t    !board_property(root, "model", ios_model, sizeof(ios_model)) ||',
        '\t    !(board_property(root, "model", ios_model_v57, sizeof(ios_model_v57)) ||\n'
        '\t      board_property(root, "model", ios_model_v54, sizeof(ios_model_v54))) ||',
    )
    text = resident.one(text, 'loader_stub_slot[1] != 0 ||\n\t    loader_stub_slot[2] != 0x3153424536514c50ULL',
                         'loader_stub_slot[1] == 0 ||\n\t    loader_stub_slot[2] != 0')
    return text


def build(standalone=False, ath12k_obj=None):
    os.umask(0o077)
    e.BUILD.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='k90-board-kernel-', dir=e.BUILD))
    (out / 'tmp').mkdir()
    (out / 'src/iokit/Kernel').mkdir(parents=True, exist_ok=True)
    for rel in launchd.K90_GPU_FILES:
        dst_p = out / 'src' / rel
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        dst_p.write_bytes((launchd.K90_GPU / rel).read_bytes())
    src = out / 'src/iokit/Kernel'
    board = board_overlay((entry.BOARD / 'plq110-launchd-board.inc').read_text())
    (src / 'plq110-board-platform.inc').write_text(board)
    print(out, flush=True)
    env = dict(os.environ, ZERO_AR_DATE='1', TMPDIR=str(out / 'tmp'))
    with entry.ram.source_lock(witness.SOURCE):
        obj_dir = witness.DB.parent
        recipes = {
            'compile_commands.json': (obj_dir / 'compile_commands.json').read_bytes(),
            '.LDFLAGS': (obj_dir / '.LDFLAGS').read_bytes(),
            entry.ck.ARCHIVES: (obj_dir / entry.ck.ARCHIVES).read_bytes(),
        }
        db = json.loads(recipes['compile_commands.json'])
        cc = subprocess.check_output(['/usr/bin/xcrun', '--find', 'clang'], text=True).strip()
        orig, cwd, args = launchd._recipe(db, cc, SOURCE, witness.DB.parent / 'iokit/DEVELOPMENT')
        lines, generic_arm_pe_src, anchors = standalone_base.build_base(out, db, cc, env, ath12k_obj=ath12k_obj)
        staged = generic_arm_pe_src.read_text()
        upstream = (witness.SOURCE / SOURCE).read_text()
        marker = 'extern "C" {\nvoid hv_wdt_pet_NOW(void);'
        e.require(staged.count(marker) == upstream.count(marker) == 1, 'haltRestart anchor changed')
        staged = staged[:staged.index(marker)] + upstream[upstream.index(marker):]
        (src / 'GenericARMPE.cpp').write_text(staged)
        old = anchors['GenericARMPE.cpo']
        e.require(lines.count(old) == 1, 'board object missing from kernel')
        lines[lines.index(old)] = str(out / 'GenericARMPE.cpo')

        mr_rel = Path('osfmk/arm64/machine_routines.c')
        mr_orig, mr_cwd, mr_args = launchd._recipe(db, cc, mr_rel, witness.DB.parent / 'osfmk/DEVELOPMENT')
        mr_cmd = list(mr_args)
        mr_cmd[mr_cmd.index(mr_orig)] = str(witness.SOURCE / mr_rel)
        mr_cmd[mr_cmd.index('-o') + 1] = str(out / 'machine_routines.o')
        entry.ck.run_logged(mr_cmd, mr_cwd, env, out / 'machine_routines.o.log')
        old_mr = anchors['machine_routines.o']
        e.require(lines.count(old_mr) == 1, 'legacy machine_routines object missing from kernel')
        lines[lines.index(old_mr)] = str(out / 'machine_routines.o')

        fb_rel = Path('iokit/Kernel/MiniIOMobileFramebuffer.cpp')
        fb_orig, fb_cwd, fb_args = launchd._recipe(db, cc, fb_rel, witness.DB.parent / 'iokit/DEVELOPMENT')
        fb_cmd = list(fb_args)
        fb_cmd[fb_cmd.index(fb_orig)] = str(out / 'src' / fb_rel)
        fb_cmd[fb_cmd.index('-o') + 1] = str(out / 'MiniIOMobileFramebuffer.cpo')
        fb_first_i = fb_cmd.index('-I')
        fb_cmd[fb_first_i:fb_first_i] = ['-I', str(out / 'src/bsd')]
        fb_cmd += ['-iquote', str((out / 'src' / fb_rel).parent),
                   '-iquote', str((witness.SOURCE / fb_rel).parent),
                   '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(fb_cmd, fb_cwd, env, out / 'MiniIOMobileFramebuffer.cpo.log')
        old_fb = anchors['MiniIOMobileFramebuffer.cpo']
        e.require(lines.count(old_fb) == 1, 'legacy MiniIOMobileFramebuffer object missing from kernel')
        lines[lines.index(old_fb)] = str(out / 'MiniIOMobileFramebuffer.cpo')

        ufs_orig, ufs_cwd, ufs_args = launchd._recipe(db, cc, resident.REL, witness.DB.parent / 'bsd/DEVELOPMENT')
        bsd_dir = out / 'src/bsd/dev/annibale'
        bsd_dir.mkdir(parents=True, exist_ok=True)
        ufs_raw = e.read(witness.SOURCE / resident.REL, 64 << 10)
        (bsd_dir / 'plq110-ufs-launchd.inc').write_bytes(e.read(entry.BOARD / 'plq110-ufs-launchd.inc', 64 << 10))
        (bsd_dir / 'plq110-k90-services.inc').write_bytes(e.read(entry.BOARD / 'plq110-k90-services.inc', 8 << 10))
        ufs_idx = ufs_raw.index(resident.ufs_ro.SLICE_MARKER)
        (bsd_dir / 'plq_board.c').write_bytes(
            ufs_raw[:ufs_idx] + b'#include "plq110-ufs-launchd.inc"\n#include "plq110-k90-services.inc"\n'
        )
        pb_cmd = list(ufs_args)
        pb_cmd[pb_cmd.index(ufs_orig)] = str(bsd_dir / 'plq_board.c')
        pb_cmd[pb_cmd.index('-o') + 1] = str(out / 'plq_board.o')
        pb_cmd += ['-Oz', '-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / resident.REL).parent),
                   '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        pb_cmd += [f'-D{name}=plq_legacy_{name}' for name in resident.ALIAS]
        entry.ck.run_logged(pb_cmd, ufs_cwd, env, out / 'plq_board.o.log')
        old_pb = anchors['plq_board.o']
        e.require(lines.count(old_pb) == 1, 'legacy plq_board.o missing from kernel')
        lines[lines.index(old_pb)] = str(out / 'plq_board.o')

        bl_rel = Path('iokit/Kernel/MiniAppleARMBacklight.cpp')
        (out / 'src' / bl_rel).write_bytes((launchd.K90_GPU / bl_rel).read_bytes())
        bl_orig, bl_cwd, bl_args = launchd._recipe(db, cc, bl_rel, witness.DB.parent / 'iokit/DEVELOPMENT')
        bl_cmd = list(bl_args)
        bl_cmd[bl_cmd.index(bl_orig)] = str(out / 'src' / bl_rel)
        bl_cmd[bl_cmd.index('-o') + 1] = str(out / 'MiniAppleARMBacklight.cpo')
        bl_cmd += ['-iquote', str((out / 'src' / bl_rel).parent),
                   '-iquote', str((witness.SOURCE / bl_rel).parent),
                   '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(bl_cmd, bl_cwd, env, out / 'MiniAppleARMBacklight.cpo.log')
        old_bl = str(witness.DB.parent / 'iokit/DEVELOPMENT/MiniAppleARMBacklight.cpo')
        e.require(lines.count(old_bl) == 1, 'legacy MiniAppleARMBacklight object missing from kernel')
        lines[lines.index(old_bl)] = str(out / 'MiniAppleARMBacklight.cpo')

        # Ace 6 audio cdev helper (creates /dev/annibale-audio without double-starting K90 board services)
        aud_rel = Path('bsd/dev/annibale/annibale_audio.c')
        aud_src = (witness.SOURCE / aud_rel).read_text()
        aud_helper = '''
void annibale_audio_cdev_init(void);

void
annibale_audio_cdev_init(void)
{
\tint major = cdevsw_add(-1, &audio_cdevsw);

\tif (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "annibale-audio") == NULL) {
\t\tprintf("annibale-audio: cannot create the device\\n");
\t\treturn;
\t}
\treport_call = thread_call_allocate(audio_report, NULL);
\taudio_recording_init();
\tannibale_virtio_sound_init();
}
'''
        (bsd_dir / 'annibale_audio.c').write_text(aud_src + aud_helper)
        aud_orig, aud_cwd, aud_args = launchd._recipe(db, cc, aud_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        aud_cmd = list(aud_args)
        aud_cmd[aud_cmd.index(aud_orig)] = str(bsd_dir / 'annibale_audio.c')
        aud_cmd[aud_cmd.index('-o') + 1] = str(out / 'annibale_audio.o')
        aud_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / aud_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(aud_cmd, aud_cwd, env, out / 'annibale_audio.o.log')
        old_aud = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_audio.o')
        e.require(lines.count(old_aud) == 1, 'legacy annibale_audio.o missing from kernel')
        lines[lines.index(old_aud)] = str(out / 'annibale_audio.o')

        # Ace 6 dual TFA9865 smart amp (qupv3_hub_i2c4 GPIO72/73, 0x34/0x35, RST GPIO164/2; never touch battery GPIO66/67)
        amp_rel = Path('bsd/dev/annibale/annibale_audio_amp.c')
        amp_src = (witness.SOURCE / amp_rel).read_text()
        amp_src = resident.one(amp_src, '#define PIN_SDA                 64u', '#define PIN_SDA                 72u')
        amp_src = resident.one(amp_src, '#define PIN_SCL                 65u', '#define PIN_SCL                 73u')
        amp_src = resident.one(amp_src, '#define PIN_RST_BOT             107u', '#define PIN_RST_BOT             2u')
        amp_src = resident.one(amp_src, '#define PIN_RST_TOP             108u', '#define PIN_RST_TOP             164u')
        amp_src = resident.one(amp_src, '#define TFA_ADDR_TOP            0x36u', '#define TFA_ADDR_TOP            0x34u')
        amp_src = resident.one(amp_src, '#define TFA_ADDR_BOT            0x34u', '#define TFA_ADDR_BOT            0x35u')
        amp_src = resident.one(amp_src, '#define TFA_CAL_TOP_MOHM        5885u', '#define TFA_CAL_TOP_MOHM        6000u')
        amp_src = resident.one(amp_src, '#define TFA_CAL_BOT_MOHM        5827u', '#define TFA_CAL_BOT_MOHM        6000u')
        amp_src = resident.one(amp_src, '\ttlmm_wr(GPIO_CFG(PIN_IRQ_TOP), od_input_cfg(PIN_IRQ_TOP));\n\ttlmm_wr(GPIO_CFG(PIN_IRQ_BOT), od_input_cfg(PIN_IRQ_BOT));',
                               '\t/* Ace 6: do not touch K90 IRQ/SW GPIOs 66/67/84 (66/67 are battery I2C). */')
        amp_src = amp_src.replace('\tgpio_push_pull(PIN_SPK_SW, false);\n', '')
        amp_src = resident.one(amp_src, 'say("hub_i2c0 (SDA GPIO64=%u, SCL GPIO65=%u, ldob15=%d) bus_online=%d\\n",',
                               'say("hub_i2c4 (SDA GPIO72=%u, SCL GPIO73=%u, ldob15=%d) bus_online=%d\\n",')
        amp_src = resident.one(
            amp_src,
            'static const struct tfa_bf_val tfa_cnt_dev_post[] = {\n'
            '\t{ 0x6802, 4 },    { 0x6842, 1 },    { 0x6872, 2 },    { 0x8790, 0 },\n'
            '\t{ 0x5f54, 5 },    { 0x63c1, 1 },    { 0x62b2, 6 },    { 0x6243, 4 },\n'
            '\t{ 0x65b0, 0 },    { 0x68a1, 2 },    { 0xce30, 0 },    { 0x5a13, 7 },\n'
            '\t{ 0x7509, 0x1aa },{ 0x75a4, 7 },    { 0x7424, 0x0a }, { 0x7687, 0xf0 },\n'
            '\t{ 0x6705, 0x21 }, { 0x0834, 0x13 }, { 0x50f0, 1 },    { 0x5b41, 1 },\n'
            '\t{ 0x5b62, 3 },    { 0x5a53, 8 },    { 0x5a91, 2 },    { 0x5b03, 5 },\n'
            '\t{ 0x5ab3, 5 },    { 0x5c81, 3 },    { 0x5b93, 0 },    { 0x5c43, 0 },\n'
            '\t{ 0x7ce1, 1 },\n'
            '};',
            'static const struct tfa_bf_val tfa_cnt_dev_post[] = {\n'
            '\t/* Ace 6 /odm/firmware/tfa98xx.cnt (3a65_08) device bitfields */\n'
            '\t{ 0x6802, 0x4 },  { 0x6842, 0x1 },  { 0x6872, 0x2 },  { 0x0256, 0x61 },\n'
            '\t{ 0x00a0, 0x1 },  { 0x8790, 0x0 },  { 0x5f54, 0x5 },  { 0x66e1, 0x0 },\n'
            '\t{ 0x6765, 0x18 }, { 0x6105, 0x2 },  { 0x6165, 0x18 }, { 0x7c05, 0x32 },\n'
            '\t{ 0x7c65, 0x3 },  { 0x63c1, 0x1 },  { 0xd7c0, 0x1 },  { 0x6203, 0x6 },\n'
            '\t{ 0x50e0, 0x1 },  { 0xd190, 0x0 },  { 0x5a13, 0x4 },  { 0x7444, 0x12 },\n'
            '\t{ 0x7584, 0x16 }, { 0x7687, 0xa6 }, { 0x6705, 0x21 }, { 0x0833, 0x8 },\n'
            '\t{ 0x50f0, 0x1 },  { 0x5b41, 0x0 },  { 0x5b62, 0x2 },  { 0x5a53, 0x9 },\n'
            '\t{ 0x5a91, 0x2 },  { 0x5b03, 0x9 },  { 0x5ab3, 0x1 },  { 0x5c81, 0x3 },\n'
            '\t{ 0x5b93, 0x0 },  { 0x5c43, 0x0 },  { 0x68a1, 0x2 },  { 0x7ce1, 0x1 },\n'
            '\t{ 0xc6c1, 0x0 },\n'
            '};',
        )
        amp_src = resident.one(
            amp_src,
            'static const struct tfa_bf_val tfa_cnt_prof_stereo[] = {\n'
            '\t{ 0x0203, 8 },    /* AUDFS = 48 kHz */\n'
            '\t{ 0x0256, 0x61 }, /* CSKIP / FRACTDEL */\n'
            '\t{ 0x2130, 1 },    /* TDM sink enable */\n'
            '\t{ 0x0040, 1 },    /* DCA boost enable */\n'
            '\t{ 0x2030, 0 },    /* TDM source format */\n'
            '\t{ 0x7ce1, 1 },\n'
            '};',
            'static const struct tfa_bf_val tfa_cnt_prof_stereo[] = {\n'
            '\t/* Ace 6 /odm/firmware/tfa98xx.cnt speaker profile */\n'
            '\t{ 0x0203, 8 },    /* AUDFS = 48 kHz */\n'
            '\t{ 0x0256, 0x61 }, /* CSKIP / FRACTDEL */\n'
            '\t{ 0x2130, 1 },    /* TDM sink enable */\n'
            '\t{ 0x0040, 1 },    /* DCA boost enable */\n'
            '\t{ 0x5f54, 0x0a }, /* Ace 6 speaker gain */\n'
            '\t{ 0x60e1, 1 },    /* Ace 6 speaker profile 0x60[15:14] */\n'
            '\t{ 0x2030, 0 },    /* TDM source format */\n'
            '\t{ 0x7ce1, 1 },\n'
            '};',
        )
        amp_src = resident.one(
            amp_src,
            '\tif (!tfa_write_bf_table(addr, tfa_cnt_dev_post, sizeof(tfa_cnt_dev_post) / sizeof(tfa_cnt_dev_post[0]))) {\n'
            '\t\treturn false;\n'
            '\t}',
            '\tif (!tfa_write_bf_table(addr, tfa_cnt_dev_post, sizeof(tfa_cnt_dev_post) / sizeof(tfa_cnt_dev_post[0]))) {\n'
            '\t\treturn false;\n'
            '\t}\n'
            '\tif (ch != 0 && !tfa_set_bf(addr, 0x7687u, 0xc0u)) {\n'
            '\t\treturn false;\n'
            '\t}',
        )
        (bsd_dir / 'annibale_audio_amp.c').write_text(amp_src)
        amp_orig, amp_cwd, amp_args = launchd._recipe(db, cc, amp_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        amp_cmd = list(amp_args)
        amp_cmd[amp_cmd.index(amp_orig)] = str(bsd_dir / 'annibale_audio_amp.c')
        amp_cmd[amp_cmd.index('-o') + 1] = str(out / 'annibale_audio_amp.o')
        amp_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / amp_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(amp_cmd, amp_cwd, env, out / 'annibale_audio_amp.o.log')
        old_amp = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_audio_amp.o')
        e.require(lines.count(old_amp) == 1, 'legacy annibale_audio_amp.o missing from kernel')
        lines[lines.index(old_amp)] = str(out / 'annibale_audio_amp.o')

        # Ace 6 AudioReach guard: remove K90 +12 dB digital preamp overdrive (0 dB unity preamp)
        reach_rel = Path('bsd/dev/annibale/annibale_audio_reach.c')
        reach_src = resident.one(
            (witness.SOURCE / reach_rel).read_text(),
            '\tannibale_guard_configure(true, 18 * 8);',
            '\tannibale_guard_configure(true, 0);',
        )
        (bsd_dir / 'annibale_audio_reach.c').write_text(reach_src)
        reach_orig, reach_cwd, reach_args = launchd._recipe(db, cc, reach_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        reach_cmd = list(reach_args)
        reach_cmd[reach_cmd.index(reach_orig)] = str(bsd_dir / 'annibale_audio_reach.c')
        reach_cmd[reach_cmd.index('-o') + 1] = str(out / 'annibale_audio_reach.o')
        reach_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / reach_rel).parent),
                      '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(reach_cmd, reach_cwd, env, out / 'annibale_audio_reach.o.log')
        old_reach = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_audio_reach.o')
        e.require(lines.count(old_reach) == 1, 'legacy annibale_audio_reach.o missing from kernel')
        lines[lines.index(old_reach)] = str(out / 'annibale_audio_reach.o')

        # Ace 6 WCD939x analog microphone capture (AMIC1->ADC1->SWR_MIC4->TX_DEC1, AMIC5->ADC4->SWR_MIC9->TX_DEC0)
        mic_rel = Path('bsd/dev/annibale/annibale_mic.c')
        mic_src = (witness.SOURCE / mic_rel).read_text()
        mic_src = resident.one(
            mic_src,
            '#include <sys/annibale_audio.h>',
            '#include <sys/annibale_audio.h>\n#include <sys/annibale_rpmh.h>',
        )
        mic_src = resident.one(
            mic_src,
            'static vm_offset_t tlmm_base;',
            'static vm_offset_t tlmm_base;\n'
            'static volatile uint32_t *va_swrm_regs;\n'
            'static uint8_t va_swrm_wcd_dev;\n'
            'static uint8_t va_swrm_cmd_id = 1u;',
        )
        mic_src = resident.one(
            mic_src,
            'static bool\nmic_configure_dmic_pins(void)\n{\n'
            '\tstatic const unsigned en_pins[] = { PIN_DMIC23_EN, PIN_DMIC01_EN };\n'
            '\tstatic const struct {\n'
            '\t\tunsigned pin;\n'
            '\t\tbool is_clk;\n'
            '\t} lpi_dmic_pins[] = {\n'
            '\t\t{ 6u, true }, { 7u, false },\n'
            '\t\t{ 8u, true }, { 9u, false },\n'
            '\t\t{ 12u, true }, { 13u, false },\n'
            '\t\t{ 17u, true }, { 18u, false }, /* dmic67 pair, present in the K90 dts */\n'
            '\t};\n\n'
            '\tif (tlmm_base == 0) {\n'
            '\t\ttlmm_base = ml_io_map(TLMM_PHYS, TLMM_SIZE);\n'
            '\t}\n'
            '\tif (tlmm_base == 0) {\n'
            '\t\tsay("TLMM mapping failed\\n");\n'
            '\t\treturn false;\n'
            '\t}\n'
            '\tfor (unsigned i = 0; i < sizeof(en_pins) / sizeof(en_pins[0]); i++) {\n'
            '\t\tvm_offset_t cfg_reg = tlmm_base + 0x1000UL * en_pins[i];\n'
            '\t\tvm_offset_t io_reg = cfg_reg + 4UL;\n'
            '\t\tuint32_t cfg = *(volatile uint32_t *)cfg_reg;\n'
            '\t\tcfg = (cfg & ~0x3ffu) | (1u << 9) | (3u << 6) | 3u; /* GPIO output-high, 8 mA, pull-up */\n'
            '\t\tif (cfg & (1u << 11)) {\n'
            '\t\t\tcfg |= (1u << 12);\n'
            '\t\t}\n'
            '\t\t*(volatile uint32_t *)io_reg = 2u;\n'
            '\t\t*(volatile uint32_t *)cfg_reg = cfg;\n'
            '\t}\n'
            '\t__builtin_arm_dsb(0xf);\n\n'
            '\tvm_offset_t lpi_tlmm = ml_io_map(LPI_TLMM_PHYS, LPI_TLMM_SIZE);\n'
            '\tif (lpi_tlmm == 0) {\n'
            '\t\tsay("LPI TLMM mapping failed\\n");\n'
            '\t\treturn false;\n'
            '\t}\n'
            '\tfor (unsigned i = 0; i < sizeof(lpi_dmic_pins) / sizeof(lpi_dmic_pins[0]); i++) {\n'
            '\t\tvm_offset_t reg = lpi_tlmm + 0x1000UL * lpi_dmic_pins[i].pin;\n'
            '\t\tuint32_t v = *(volatile uint32_t *)reg;\n'
            '\t\tv = (v & ~0x3ffu) | (3u << 6) | (1u << 2); /* func 1, 8 mA, bias disable */\n'
            '\t\tif (lpi_dmic_pins[i].is_clk) {\n'
            '\t\t\tv |= (1u << 9);\n'
            '\t\t\t*(volatile uint32_t *)(reg + 4UL) = 2u;\n'
            '\t\t}\n'
            '\t\t*(volatile uint32_t *)reg = v;\n'
            '\t}',
            'static bool\nmic_configure_dmic_pins(void)\n{\n'
            '\t/* Ace 6 WCD939x power rails: ldob15 (1.8V), bobb1 (3.296V micbias), ldoi2 (1.2V px) */\n'
            '\tbool r1 = annibale_rpmh_regulator("ldob15", 1800u, true, ANNIBALE_RPMH_MODE_HPM);\n'
            '\tbool r2 = annibale_rpmh_regulator("bobb1", 3296u, true, ANNIBALE_RPMH_MODE_HPM);\n'
            '\tbool r3 = annibale_rpmh_regulator("ldoi2", 1200u, true, ANNIBALE_RPMH_MODE_HPM);\n'
            '\tsay("WCD939x rails ldob15=%d bobb1=%d ldoi2=%d\\n", r1 ? 1 : 0, r2 ? 1 : 0, r3 ? 1 : 0);\n'
            '\tdelay_for_interval(5, NSEC_PER_MSEC);\n\n'
            '\tif (tlmm_base == 0) {\n'
            '\t\ttlmm_base = ml_io_map(TLMM_PHYS, TLMM_SIZE);\n'
            '\t}\n'
            '\tif (tlmm_base == 0) {\n'
            '\t\tsay("TLMM mapping failed\\n");\n'
            '\t\treturn false;\n'
            '\t}\n'
            '\t/* Release WCD939x reset (TLMM GPIO 101): pulse low 2 ms then drive high */\n'
            '\t{\n'
            '\t\tvm_offset_t cfg_reg = tlmm_base + 0x1000UL * 101u;\n'
            '\t\tvm_offset_t io_reg = cfg_reg + 4UL;\n'
            '\t\tuint32_t cfg = *(volatile uint32_t *)cfg_reg;\n'
            '\t\tcfg = (cfg & ~0x3ffu) | (1u << 9) | (1u << 6); /* GPIO output, 4 mA, no pull */\n'
            '\t\tif (cfg & (1u << 11)) {\n'
            '\t\t\tcfg |= (1u << 12);\n'
            '\t\t}\n'
            '\t\t*(volatile uint32_t *)io_reg = 0u;\n'
            '\t\t*(volatile uint32_t *)cfg_reg = cfg;\n'
            '\t\t__builtin_arm_dsb(0xf);\n'
            '\t\tdelay_for_interval(2, NSEC_PER_MSEC);\n'
            '\t\t*(volatile uint32_t *)io_reg = 2u;\n'
            '\t\t__builtin_arm_dsb(0xf);\n'
            '\t\tdelay_for_interval(10, NSEC_PER_MSEC);\n'
            '\t\tsay("WCD939x reset GPIO 101 released (io=%#x)\\n", *(volatile uint32_t *)io_reg);\n'
            '\t}\n\n'
            '\tvm_offset_t lpi_tlmm = ml_io_map(LPI_TLMM_PHYS, LPI_TLMM_SIZE);\n'
            '\tif (lpi_tlmm == 0) {\n'
            '\t\tsay("LPI TLMM mapping failed\\n");\n'
            '\t\treturn false;\n'
            '\t}',
        )
        wcd_helpers = '''
static uint8_t
mic_swr_next_id(void)
{
\tuint8_t id = va_swrm_cmd_id++;
\tif (va_swrm_cmd_id >= 0x0fu) {
\t\tva_swrm_cmd_id = 1u;
\t}
\treturn id;
}

static void
mic_swr_wr(uint8_t dev, uint16_t reg, uint8_t val, uint8_t force_cid)
{
\tif (va_swrm_regs == NULL) {
\t\treturn;
\t}
\tuint8_t cid = force_cid ? force_cid : mic_swr_next_id();
\tuint32_t cmd = ((uint32_t)val << 24) | ((uint32_t)(dev & 0x0fu) << 20) |
\t    ((uint32_t)(cid & 0x0fu) << 16) | (uint32_t)reg;
\tva_swrm_regs[0x5020 / 4] = cmd;
\t__builtin_arm_dsb(0xf);
\tdelay_for_interval(200, NSEC_PER_USEC);
}

static bool
mic_swr_rd(uint8_t dev, uint16_t reg, uint8_t *out)
{
\tif (va_swrm_regs == NULL) {
\t\treturn false;
\t}
\tuint8_t cid = mic_swr_next_id();
\tuint32_t cmd = (1u << 24) | ((uint32_t)(dev & 0x0fu) << 20) |
\t    ((uint32_t)(cid & 0x0fu) << 16) | (uint32_t)reg;
\tva_swrm_regs[0x5024 / 4] = cmd;
\t__builtin_arm_dsb(0xf);
\tfor (unsigned i = 0; i < 20u; i++) {
\t\tdelay_for_interval(250, NSEC_PER_USEC);
\t\tuint32_t v = va_swrm_regs[0x5040 / 4];
\t\tif (((v >> 8) & 0x0fu) == cid) {
\t\t\tif (out != NULL) {
\t\t\t\t*out = (uint8_t)(v & 0xffu);
\t\t\t}
\t\t\treturn true;
\t\t}
\t}
\treturn false;
}

static void
mic_wcd939x_init(void)
{
\tif (va_swrm_regs == NULL || va_swrm_wcd_dev == 0) {
\t\tsay("WCD939x TX slave not enumerated on VA SWRM\\n");
\t\treturn;
\t}
\tuint8_t dev = va_swrm_wcd_dev;
\tuint8_t id0 = 0, id1 = 0, id2 = 0, id3 = 0;
\tbool r0 = mic_swr_rd(dev, 0x0050u, &id0);
\tbool r1 = mic_swr_rd(dev, 0x0051u, &id1);
\tbool r2 = mic_swr_rd(dev, 0x0052u, &id2);
\tbool r3 = mic_swr_rd(dev, 0x0053u, &id3);
\tsay("WCD939x dev=%u SCP_ID rd=%d%d%d%d %02x:%02x:%02x:%02x\\n",
\t    dev, r0 ? 1 : 0, r1 ? 1 : 0, r2 ? 1 : 0, r3 ? 1 : 0, id0, id1, id2, id3);

\t/* Verified Ace 6 Android A active handset-mic register sequence (AMIC1->ADC1, AMIC5->ADC4) */
\tstatic const struct { uint16_t reg; uint8_t val; } wcd_seq[] = {
\t\t{ 0x3001u, 0x80u }, { 0x3009u, 0x0cu }, { 0x300bu, 0x02u },
\t\t{ 0x3402u, 0x01u }, { 0x3403u, 0x0eu }, { 0x3404u, 0x01u }, { 0x3406u, 0x03u },
\t\t{ 0x3408u, 0x18u }, { 0x3409u, 0xf0u }, { 0x340bu, 0x55u },
\t\t{ 0x340du, 0xfcu }, { 0x340eu, 0xfcu }, { 0x340fu, 0xfcu },
\t\t{ 0x3410u, 0x01u }, { 0x3411u, 0x10u }, { 0x3417u, 0x1fu }, { 0x3457u, 0x02u },
\t\t{ 0x345au, 0x0fu }, { 0x345bu, 0x06u },
\t\t{ 0x345cu, 0x01u }, { 0x345du, 0x01u }, { 0x345eu, 0x01u }, { 0x345fu, 0x01u },
\t\t/* MICBIAS1..4 (2.7V) & analog TX channel mux (CH1_AMIC1, CH4_AMIC5) */
\t\t{ 0x3022u, 0x62u }, { 0x3023u, 0x22u }, { 0x3025u, 0x22u }, { 0x3026u, 0x62u },
\t\t{ 0x300eu, 0x20u }, { 0x300fu, 0x0cu }, { 0x3010u, 0x2cu }, { 0x3011u, 0x00u },
\t\t{ 0x3014u, 0x25u }, { 0x3015u, 0x09u },
\t\t{ 0x306au, 0x50u }, { 0x306bu, 0xfau }, { 0x306cu, 0x01u }, { 0x306du, 0xa4u },
\t\t{ 0x306eu, 0xfau }, { 0x306fu, 0x01u }, { 0x3070u, 0x24u }, { 0x3071u, 0xfau },
\t\t{ 0x3072u, 0x81u }, { 0x3073u, 0x24u }, { 0x3074u, 0xfau }, { 0x3075u, 0x81u },
\t\t{ 0x3076u, 0x24u },
\t\t/* TX digital & SWR TX channel enable */
\t\t{ 0x3120u, 0x02u }, { 0x3121u, 0x03u }, { 0x3122u, 0xe4u }, { 0x3123u, 0x0fu },
\t\t{ 0x3127u, 0x01u }, { 0x3128u, 0x20u },
\t\t/* WCD939x Slave DP1 (ADC1->SWR_MIC4) Bank 0 & Bank 1 */
\t\t{ 0x0120u, 0x01u }, { 0x0122u, 0x01u }, { 0x0128u, 0x01u },
\t\t{ 0x0130u, 0x01u }, { 0x0132u, 0x01u }, { 0x0138u, 0x01u },
\t\t/* WCD939x Slave DP2 (ADC4->SWR_MIC9) Bank 0 & Bank 1 */
\t\t{ 0x0220u, 0x02u }, { 0x0222u, 0x01u }, { 0x0228u, 0x02u },
\t\t{ 0x0230u, 0x02u }, { 0x0232u, 0x01u }, { 0x0238u, 0x02u },
\t};
\tfor (unsigned i = 0; i < sizeof(wcd_seq) / sizeof(wcd_seq[0]); i++) {
\t\tmic_swr_wr(dev, wcd_seq[i].reg, wcd_seq[i].val, 0u);
\t}

\t/* VA_SWRM Master DP3 (SWR_MIC4/AMIC1) & DP4 (SWR_MIC9/AMIC5) Bank 0 & Bank 1 */
\tva_swrm_regs[0x1324 / 4] = 0x01000001u;
\tva_swrm_regs[0x1328 / 4] = 0x01u;
\tva_swrm_regs[0x1364 / 4] = 0x01000001u;
\tva_swrm_regs[0x1368 / 4] = 0x01u;
\tva_swrm_regs[0x1380 / 4] = 0x01u;
\tva_swrm_regs[0x1384 / 4] = 0x01u;
\tva_swrm_regs[0x1424 / 4] = 0x02000001u;
\tva_swrm_regs[0x1428 / 4] = 0x02u;
\tva_swrm_regs[0x1464 / 4] = 0x02000001u;
\tva_swrm_regs[0x1468 / 4] = 0x02u;
\tva_swrm_regs[0x1480 / 4] = 0x01u;
\tva_swrm_regs[0x1484 / 4] = 0x01u;
\tva_swrm_regs[0x104c / 4] = 0x01u;
\t__builtin_arm_dsb(0xf);

\t/* Broadcast SCP bank switch (dev=0xf, reg=0x0044, val=0x40, cid=0xf) */
\tmic_swr_wr(0x0fu, 0x0044u, 0x40u, 0x0fu);
\tdelay_for_interval(10, NSEC_PER_MSEC);

\tuint8_t v_dp1 = 0, v_dp2 = 0, v_3127 = 0, v_3417 = 0;
\t(void)mic_swr_rd(dev, 0x0120u, &v_dp1);
\t(void)mic_swr_rd(dev, 0x0220u, &v_dp2);
\t(void)mic_swr_rd(dev, 0x3127u, &v_3127);
\t(void)mic_swr_rd(dev, 0x3417u, &v_3417);
\tsay("WCD939x active readback: dp1=%#x dp2=%#x 3127=%#x 3417=%#x\\n",
\t    v_dp1, v_dp2, v_3127, v_3417);
}
'''
        mic_src = resident.one(
            mic_src,
            'static void mic_dump_regs(void);',
            'static void mic_dump_regs(void);\n' + wcd_helpers,
        )
        mic_src = resident.one(
            mic_src,
            '\tsay("VA SWR slave status %#x, dev-ids", s[0x1090 / 4]);\n'
            '\tfor (unsigned m = 0; m < 5u; m++) {\n'
            '\t\tsay(" %u:%#x/%#x", m, s[(0x0530 + m * 8) / 4], s[(0x0534 + m * 8) / 4]);\n'
            '\t}\n'
            '\tsay("\\n");\n}',
            '\tva_swrm_regs = s;\n'
            '\t/* Give WCD939x TX slave up to 50 ms to finish auto-enumeration */\n'
            '\tfor (unsigned w = 0; w < 50u && (s[0x1090 / 4] == 0u); w++) {\n'
            '\t\tdelay_for_interval(1, NSEC_PER_MSEC);\n'
            '\t}\n'
            '\tsay("VA SWR slave status %#x, dev-ids", s[0x1090 / 4]);\n'
            '\tva_swrm_wcd_dev = 0;\n'
            '\tfor (unsigned m = 0; m < 5u; m++) {\n'
            '\t\tuint32_t lo = s[(0x0530 + m * 8) / 4];\n'
            '\t\tuint32_t hi = s[(0x0534 + m * 8) / 4];\n'
            '\t\tsay(" %u:%#x/%#x", m, lo, hi);\n'
            '\t\tif (m > 0u && (lo & 0x00ffffffu) == 0x00170223u) {\n'
            '\t\t\tva_swrm_wcd_dev = (uint8_t)m;\n'
            '\t\t}\n'
            '\t}\n'
            '\tif (va_swrm_wcd_dev == 0 && ((s[0x1090 / 4] >> 2) & 3u) != 0u) {\n'
            '\t\tva_swrm_wcd_dev = 1u;\n'
            '\t}\n'
            '\tsay("\\n");\n'
            '\tmic_wcd939x_init();\n'
            '}',
        )
        mic_src = resident.one(
            mic_src,
            '\tregs[(tx + 4) / 4] = (1u << 7) | (2u << 5); /* DMIC select, 150 Hz HPF */\n'
            '\tregs[tx / 4] = (1u << 5) | 4u;     /* TX CLK_EN, 48 kHz, unmuted */',
            '\tif (swr && is_tx) {\n'
            '\t\tregs[(tx + 4) / 4] = 0x10u;        /* SWR_MIC analog input (bit 7 = 0), HPF */\n'
            '\t\tregs[(tx + 8) / 4] = 0x0bu;\n'
            '\t} else {\n'
            '\t\tregs[(tx + 4) / 4] = (1u << 7) | (2u << 5); /* DMIC select, 150 Hz HPF */\n'
            '\t}\n'
            '\tregs[tx / 4] = (1u << 5) | 4u;     /* TX CLK_EN, 48 kHz, unmuted */',
        )
        mic_src = resident.one(
            mic_src,
            '\tmic_setup_tx_macro(1, mic_dmic_sel, 0);',
            '\t/* Ace 6 WCD939x handset-mic: DEC0 <- SWR_MIC9 (AMIC5), DEC1 <- SWR_MIC4 (AMIC1) */\n'
            '\tmic_setup_tx_macro(0, 0x0au, 1);\n'
            '\tmic_setup_tx_macro(1, 0x05u, 1);',
        )
        mic_src = resident.one(
            mic_src,
            '\t\tmic_last_bytes = valid_bytes;\n\t}',
            '\t\tmic_last_bytes = valid_bytes;\n'
            '\t\tstatic uint32_t live_periods, live_logs;\n'
            '\t\tstatic int32_t win_lo = 32767, win_hi = -32768;\n'
            '\t\tstatic uint32_t win_pk;\n'
            '\t\tfor (uint32_t i = 0; i < valid_samples; i++) {\n'
            '\t\t\tint32_t s = period_mono[i];\n'
            '\t\t\tif (s < win_lo) win_lo = s;\n'
            '\t\t\tif (s > win_hi) win_hi = s;\n'
            '\t\t\tuint32_t a = s < 0 ? (uint32_t)-s : (uint32_t)s;\n'
            '\t\t\tif (a > win_pk) win_pk = a;\n'
            '\t\t}\n'
            '\t\tif (++live_periods >= 50u && live_logs < 15u) {\n'
            '\t\t\tlive_logs++;\n'
            '\t\t\tsay("live stat #%u: bytes=%u win=%d..%d win_peak=%u max_peak=%u\\n",\n'
            '\t\t\t    live_logs, valid_bytes, win_lo, win_hi, win_pk, mic_peak);\n'
            '\t\t\tlive_periods = 0;\n'
            '\t\t\twin_lo = 32767;\n'
            '\t\t\twin_hi = -32768;\n'
            '\t\t\twin_pk = 0;\n'
            '\t\t}\n'
            '\t}',
        )
        (bsd_dir / 'annibale_mic.c').write_text(mic_src)
        mic_orig, mic_cwd, mic_args = launchd._recipe(db, cc, mic_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        mic_cmd = list(mic_args)
        mic_cmd[mic_cmd.index(mic_orig)] = str(bsd_dir / 'annibale_mic.c')
        mic_cmd[mic_cmd.index('-o') + 1] = str(out / 'annibale_mic.o')
        mic_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / mic_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(mic_cmd, mic_cwd, env, out / 'annibale_mic.o.log')
        old_mic = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_mic.o')
        e.require(lines.count(old_mic) == 1, 'legacy annibale_mic.o missing from kernel')
        lines[lines.index(old_mic)] = str(out / 'annibale_mic.o')

        # Ace 6 PMIH010X HV-Haptics (qcom,hv-haptics@f000: lra-period-us=5882, vmax-mv=1250, wf-vmax-mv=3600)
        hap_rel = Path('bsd/dev/annibale/annibale_haptic.c')
        hap_hdr_rel = Path('bsd/dev/annibale/annibale_haptic_data.h')
        hap_hdr = (witness.SOURCE / hap_hdr_rel).read_text()
        hap_hdr = resident.one(hap_hdr, '#define VIB_CAL_F0_DECIDHZ      1737', '#define VIB_CAL_F0_DECIDHZ      1700')
        hap_hdr = resident.one(hap_hdr, '#define LRA_PERIOD_US           5714', '#define LRA_PERIOD_US           5882')
        hap_hdr = resident.one(hap_hdr, '#define VMAX_MV                 1300', '#define VMAX_MV                 1250')
        (bsd_dir / 'annibale_haptic_data.h').write_text(hap_hdr)
        (bsd_dir / 'annibale_haptic.c').write_bytes((witness.SOURCE / hap_rel).read_bytes())
        hap_orig, hap_cwd, hap_args = launchd._recipe(db, cc, hap_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        hap_cmd = list(hap_args)
        hap_cmd[hap_cmd.index(hap_orig)] = str(bsd_dir / 'annibale_haptic.c')
        hap_cmd[hap_cmd.index('-o') + 1] = str(out / 'annibale_haptic.o')
        hap_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / hap_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(hap_cmd, hap_cwd, env, out / 'annibale_haptic.o.log')
        old_hap = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_haptic.o')
        e.require(lines.count(old_hap) == 1, 'legacy annibale_haptic.o missing from kernel')
        lines[lines.index(old_hap)] = str(out / 'annibale_haptic.o')

        # Ace 6 LUN 0 + LUN 4 + LUN 5 GPT read-only discovery in k90_ufs.o (exposes persist, modem_a/b, and modemst1/2/fsg for rmtfs)
        ufs_rw_rel = Path('bsd/dev/annibale/annibale_ufs_rw.inc')
        ufs_rw_src = (witness.SOURCE / ufs_rw_rel).read_text()
        lun4_helper = '''struct plq_ro_part {
\tchar name[36];
\tuint8_t lun;
\tuint64_t start_byte;
\tuint64_t size_byte;
};
static struct plq_ro_part plq_ro_parts[256];
static uint32_t plq_ro_part_count;

static void
plq_gpt_scan_lun(uint32_t lun)
{
\tif (!ufs_native_on) {
\t\treturn;
\t}
\tbool have_lun = (lun == 5u);
\tfor (uint32_t i = 0; !have_lun && i < ufs_parts; i++) {
\t\tif ((ufs_page->part[i].flags & BLOCK_PART_UNIT) != 0 && ufs_lun[i] == lun) {
\t\t\thave_lun = true;
\t\t\tbreak;
\t\t}
\t}
\tif (!have_lun) {
\t\treturn;
\t}
\tuint8_t *hdr = kalloc_data(4096, Z_WAITOK);
\tif (hdr == NULL) {
\t\treturn;
\t}
\tif (ufshc_read(lun, 4096ULL, hdr, 4096u) != 0 || memcmp(hdr, "EFI PART", 8) != 0) {
\t\tkfree_data(hdr, 4096);
\t\treturn;
\t}
\tuint64_t part_lba = 0;
\tuint32_t num_entries = 0, entry_size = 0;
\tmemcpy(&part_lba, hdr + 72, sizeof(part_lba));
\tmemcpy(&num_entries, hdr + 80, sizeof(num_entries));
\tmemcpy(&entry_size, hdr + 84, sizeof(entry_size));
\tkfree_data(hdr, 4096);
\tif (entry_size < 128u || entry_size > 512u || num_entries == 0 || num_entries > 128u ||
\t    part_lba < 2u || part_lba >= 64u) {
\t\treturn;
\t}
\tuint32_t table_bytes = (num_entries * entry_size + 4095u) & ~4095u;
\tuint8_t *ent = kalloc_data(table_bytes, Z_WAITOK);
\tif (ent == NULL) {
\t\treturn;
\t}
\tif (ufshc_read(lun, part_lba * 4096ULL, ent, table_bytes) == 0) {
\t\tuint32_t added = 0;
\t\tfor (uint32_t e = 0; e < num_entries && plq_ro_part_count < 256u; e++) {
\t\t\tconst uint8_t *p = ent + e * entry_size;
\t\t\tbool zero_guid = true;
\t\t\tfor (unsigned k = 0; k < 16u; k++) {
\t\t\t\tif (p[k] != 0) { zero_guid = false; break; }
\t\t\t}
\t\t\tif (zero_guid) continue;
\t\t\tuint64_t first_lba = 0, last_lba = 0;
\t\t\tmemcpy(&first_lba, p + 32, sizeof(first_lba));
\t\t\tmemcpy(&last_lba, p + 40, sizeof(last_lba));
\t\t\tif (first_lba == 0 || last_lba < first_lba) continue;
\t\t\tchar nm[36];
\t\t\tunsigned nlen = 0;
\t\t\tfor (unsigned k = 0; k < 35u; k++) {
\t\t\t\tuint16_t ch = (uint16_t)(p[56 + 2 * k] | (p[57 + 2 * k] << 8));
\t\t\t\tif (ch == 0) break;
\t\t\t\tnm[nlen++] = (ch < 128u) ? (char)ch : '_';
\t\t\t}
\t\t\tnm[nlen] = '\\0';
\t\t\tif (nlen == 0) continue;
\t\t\tstrlcpy(plq_ro_parts[plq_ro_part_count].name, nm, sizeof(plq_ro_parts[plq_ro_part_count].name));
\t\t\tplq_ro_parts[plq_ro_part_count].lun = (uint8_t)lun;
\t\t\tplq_ro_parts[plq_ro_part_count].start_byte = first_lba * 4096ULL;
\t\t\tplq_ro_parts[plq_ro_part_count].size_byte = (last_lba - first_lba + 1ULL) * 4096ULL;
\t\t\tplq_ro_part_count++;
\t\t\tadded++;
\t\t}
\t\tprintf("ufs: native: LUN %u GPT discovered %u read-only partitions\\n", lun, added);
\t}
\tkfree_data(ent, table_bytes);
}

static void
plq_gpt_scan_all(void)
{
\tplq_gpt_scan_lun(0u);
\tplq_gpt_scan_lun(4u);
\tplq_gpt_scan_lun(5u);
}

int
annibale_ufs_part_read(const char *part_name, uint64_t offset, void *buf, uint64_t len)'''
        ufs_rw_src = resident.one(
            ufs_rw_src,
            'int\nannibale_ufs_part_read(const char *part_name, uint64_t offset, void *buf, uint64_t len)',
            lun4_helper,
        )
        ufs_rw_src = resident.one(
            ufs_rw_src,
            '\t\t\treturn ufs_read(i, offset, (uint8_t *)buf, len);\n\t\t}\n\t}\n\treturn ENOENT;',
            '\t\t\treturn ufs_read(i, offset, (uint8_t *)buf, len);\n\t\t}\n\t}\n'
            '\tif (ufs_native_on) {\n'
            '\t\tfor (uint32_t i = 0; i < plq_ro_part_count; i++) {\n'
            '\t\t\tif (strcmp(plq_ro_parts[i].name, part_name) == 0) {\n'
            '\t\t\t\tif (offset >= plq_ro_parts[i].size_byte || len > plq_ro_parts[i].size_byte - offset) {\n'
            '\t\t\t\t\treturn EINVAL;\n'
            '\t\t\t\t}\n'
            '\t\t\t\treturn ufshc_read(plq_ro_parts[i].lun, plq_ro_parts[i].start_byte + offset, (uint8_t *)buf, len);\n'
            '\t\t\t}\n'
            '\t\t}\n'
            '\t}\n'
            '\treturn ENOENT;',
        )
        (bsd_dir / 'annibale_ufs_rw.inc').write_text(ufs_rw_src)
        k90_ufs_src = resident.one(
            ufs_raw.decode(),
            '\tufshc_set_luns(mask);',
            '\tmask |= (1u << 5); /* Ace 6: allow read-only LUN 5 access for modemst1/modemst2/fsg */\n\tufshc_set_luns(mask);',
        )
        k90_ufs_src = resident.one(
            k90_ufs_src,
            '\t\t\tufs_native_writable(ufs_darwin_nvram_part);',
            '\t\t\tufs_native_writable(ufs_darwin_nvram_part);\n\t\t\tplq_gpt_scan_all();',
        )
        k90_ufs_src = resident.one(
            k90_ufs_src,
            '\tAnnibaleNVRAMStart();',
            '\tAnnibaleNVRAMStart();\n\textern void plq110_k90_services_init(void);\n\tplq110_k90_services_init();',
        )
        (bsd_dir / 'k90_ufs.c').write_text(k90_ufs_src)
        ku_cmd = list(ufs_args)
        ku_cmd[ku_cmd.index(ufs_orig)] = str(bsd_dir / 'k90_ufs.c')
        ku_cmd[ku_cmd.index('-o') + 1] = str(out / 'k90_ufs.o')
        ku_cmd += ['-Oz', '-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / resident.REL).parent),
                   '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(ku_cmd, ufs_cwd, env, out / 'k90_ufs.o.log')
        old_ku = anchors['annibale_ufs.o']
        e.require(lines.count(old_ku) == 1, 'legacy k90_ufs.o missing from kernel')
        lines[lines.index(old_ku)] = str(out / 'k90_ufs.o')

        # Ace 6 ADSP carveout size (adspslpi_region@9ee00000 is 0x05080000 on Ace 6 vs 0x04580000 on K90)
        adsp_rel = Path('bsd/dev/annibale/annibale_adsp.c')
        adsp_src = resident.one(
            (witness.SOURCE / adsp_rel).read_text(),
            '#define ADSP_MEMORY_SIZE          0x04580000u',
            '#define ADSP_MEMORY_SIZE          0x05080000u',
        )
        (bsd_dir / 'annibale_adsp.c').write_text(adsp_src)
        adsp_orig, adsp_cwd, adsp_args = launchd._recipe(db, cc, adsp_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        adsp_cmd = list(adsp_args)
        adsp_cmd[adsp_cmd.index(adsp_orig)] = str(bsd_dir / 'annibale_adsp.c')
        adsp_cmd[adsp_cmd.index('-o') + 1] = str(out / 'annibale_adsp.o')
        adsp_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / adsp_rel).parent),
                     '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(adsp_cmd, adsp_cwd, env, out / 'annibale_adsp.o.log')
        old_adsp = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_adsp.o')
        e.require(lines.count(old_adsp) == 1, 'legacy annibale_adsp.o missing from kernel')
        lines[lines.index(old_adsp)] = str(out / 'annibale_adsp.o')

        # Ace 6 Stage 3 Camera: Front IMX471 (CSIPHY4) + Rear Main IMX906 (CSIPHY5)
        # + Rear Ultra-Wide OV08D10 (ktmWide mode 2: 1600x1200@30fps, CSIPHY1 2-lane D-PHY,
        # GPIO113/114 8-bit I2C 0x36 ID=0x5608, MCLK0 GPIO89, RST GPIO178, ldom4/ldom5/ldoi1)
        cam_rel = Path('bsd/dev/annibale/annibale_camera.c')
        cam_src = (witness.SOURCE / cam_rel).read_text()
        cam_src = resident.one(
            cam_src,
            '\tif (tlmm_base != 0) {\n'
            '\t\ttlmm_config_pin(GPIO_CCI0_M1_SDA, 1, 3, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_CCI0_M1_SCL, 1, 3, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_WIDE_VANA, 0, 0, 2, true, true);\n'
            '\t\ttlmm_config_pin(GPIO_WIDE_RESET, 0, 0, 2, true, false);\n'
            '\t\ttlmm_config_pin(GPIO_FRONT_RESET, 0, 0, 2, true, false);\n'
            '\t\ttlmm_config_pin(GPIO_WIDE_MCLK1, 1, 0, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_FRONT_MCLK4, 1, 0, 2, false, false);\n'
            '\t}',
            '\tif (tlmm_base != 0) {\n'
            '\t\t/* Ace 6 Stage 3: CCI0 M1 (115/116), MCLK0 (89), MCLK1 (90), MCLK4 (93), UW reset (178), front reset (7). */\n'
            '\t\ttlmm_config_pin(GPIO_CCI0_M1_SDA, 1, 3, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_CCI0_M1_SCL, 1, 3, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_UW_RESET, 0, 0, 2, true, false);\n'
            '\t\ttlmm_config_pin(GPIO_FRONT_RESET, 0, 0, 2, true, false);\n'
            '\t\ttlmm_config_pin(GPIO_UW_MCLK0, 1, 0, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_WIDE_MCLK1, 1, 0, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_FRONT_MCLK4, 1, 0, 2, false, false);\n'
            '\t}\n'
            '\t(void)cam_wide_pmic_reset(false);',
        )
        cam_src = resident.one(
            cam_src,
            '\t\trcgr_enable_xo(mclkcc_base, MCLKCC_MCLK1_CMD_RCGR, MCLKCC_MCLK1_CFG_RCGR);\n'
            '\t\t(void)cbcr_enable(mclkcc_base, MCLKCC_MCLK1_CBCR, true);',
            '\t\trcgr_enable_xo(mclkcc_base, MCLKCC_MCLK0_CMD_RCGR, MCLKCC_MCLK0_CFG_RCGR);\n'
            '\t\t(void)cbcr_enable(mclkcc_base, MCLKCC_MCLK0_CBCR, true);\n'
            '\t\trcgr_enable_xo(mclkcc_base, MCLKCC_MCLK1_CMD_RCGR, MCLKCC_MCLK1_CFG_RCGR);\n'
            '\t\t(void)cbcr_enable(mclkcc_base, MCLKCC_MCLK1_CBCR, true);',
        )
        cam_src = resident.one(
            cam_src,
            '\t/* 1. Vote RPMh MMCX/MXC nominal rails and all 7 camera VRM regulators */\n'
            '\tcam_vote_rpmh_supplies(true);\n'
            '\tdelay_for_interval(2, NSEC_PER_MSEC);',
            '\t/* 1. Hold rear reset low, vote RPMh MMCX/MXC nominal rails and camera VRM regulators */\n'
            '\t(void)cam_wide_pmic_reset(false);\n'
            '\tcam_vote_rpmh_supplies(true);\n'
            '\tdelay_for_interval(5, NSEC_PER_MSEC);',
        )
        cam_src = resident.one(
            cam_src,
            '\tif (tlmm_base != 0) {\n'
            '\t\tdelay_for_interval(2, NSEC_PER_MSEC);\n'
            '\t\ttlmm_set_out(GPIO_WIDE_RESET, true);\n'
            '\t\ttlmm_set_out(GPIO_FRONT_RESET, true);\n'
            '\t\tdelay_for_interval(5, NSEC_PER_MSEC);\n'
            '\t}',
            '\tif (tlmm_base != 0) {\n'
            '\t\tdelay_for_interval(3, NSEC_PER_MSEC);\n'
            '\t\t(void)cam_wide_pmic_reset(true);\n'
            '\t\ttlmm_set_out(GPIO_UW_RESET, true);\n'
            '\t\ttlmm_set_out(GPIO_FRONT_RESET, true);\n'
            '\t\tdelay_for_interval(10, NSEC_PER_MSEC);\n'
            '\t}',
        )
        cam_src = cam_src.replace(
            '\tif (tlmm_base != 0) {\n'
            '\t\ttlmm_set_out(GPIO_WIDE_RESET, false);\n'
            '\t\ttlmm_set_out(GPIO_FRONT_RESET, false);\n'
            '\t\ttlmm_set_out(GPIO_WIDE_VANA, false);\n'
            '\t}',
            '\t(void)cam_wide_pmic_reset(false);\n'
            '\tif (tlmm_base != 0) {\n'
            '\t\ttlmm_set_out(GPIO_UW_RESET, false);\n'
            '\t\ttlmm_set_out(GPIO_FRONT_RESET, false);\n'
            '\t}',
        )
        cam_src = cam_src.replace(
            '\t\treg_wr(mclkcc_base, MCLKCC_MCLK1_CBCR, reg_rd(mclkcc_base, MCLKCC_MCLK1_CBCR) & ~1u);',
            '\t\treg_wr(mclkcc_base, MCLKCC_MCLK0_CBCR, reg_rd(mclkcc_base, MCLKCC_MCLK0_CBCR) & ~1u);\n'
            '\t\treg_wr(mclkcc_base, MCLKCC_MCLK1_CBCR, reg_rd(mclkcc_base, MCLKCC_MCLK1_CBCR) & ~1u);',
        )
        cam_src = resident.one(
            cam_src,
            '\tsay("CPAS=0x%08x/0x%08x titan_top=%u smmu=%u wide=0x%04x@0x%02x(bus=%u) front=0x%04x@0x%02x ready\\n",\n'
            '\t    cached_cpas_ver, cached_cpas_cap, titan_top_on ? 1u : 0u, cam_smmu_slot,\n'
            '\t    wide_chip_id, wide_slave_addr, wide_bus_mode, front_chip_id, front_slave_addr);',
            '\tsay("CPAS=0x%08x/0x%08x titan_top=%u smmu=%u wide=0x%04x@0x%02x(bus=%u) front=0x%04x@0x%02x uw=0x%04x@0x%02x ready\\n",\n'
            '\t    cached_cpas_ver, cached_cpas_cap, titan_top_on ? 1u : 0u, cam_smmu_slot,\n'
            '\t    wide_chip_id, wide_slave_addr, wide_bus_mode, front_chip_id, front_slave_addr, uw_chip_id, uw_slave_addr);',
        )
        cam_src = resident.one(
            cam_src,
            '\t\t\tif ((cmd.bytes != CAM_NATIVE_PROFILE_BYTES && cmd.bytes != CAM_BACK_PROFILE_BYTES) ||',
            '\t\t\tif ((cmd.bytes != CAM_NATIVE_PROFILE_BYTES && cmd.bytes != CAM_BACK_PROFILE_BYTES && cmd.bytes != CAM_UW_PROFILE_BYTES) ||',
        )
        cam_src = resident.one(
            cam_src,
            '\t\tif (cam_native_back_mode24()) {\n'
            '\t\t\tfl |= ANNIBALE_CAM_INFO_FLAG_BACK_MODE24;\n'
            '\t\t}',
            '\t\tif (cam_native_back_mode24()) {\n'
            '\t\t\tfl |= ANNIBALE_CAM_INFO_FLAG_BACK_MODE24;\n'
            '\t\t}\n'
            '\t\tif (cam_native_uw_mode2()) {\n'
            '\t\t\tfl |= (1u << 8);\n'
            '\t\t}',
        )
        cam_src = resident.one(
            cam_src,
            '\tcam_vote_rpmh_supplies(false);\n'
            '\tsay("camera pipeline powered down\\n");',
            '\tcam_vote_rpmh_supplies(false);\n'
            '\tdelay_for_interval(25, NSEC_PER_MSEC);\n'
            '\tsay("camera pipeline powered down\\n");',
        )
        (bsd_dir / 'annibale_camera.c').write_text(cam_src)

        cam_hw_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_hw.inc').read_text()
        cam_hw_src = resident.one(
            cam_hw_src,
            '#define CSIPHY3_PHYS            0x0adaf000UL',
            '#define CSIPHY1_PHYS            0x0adab000UL    /* Ace 6 rear UW OV08D10 uses CSIPHY1 */\n'
            '#define CSIPHY1_SIZE            0x00002000UL\n'
            '#define CSIPHY3_PHYS            0x0adb3000UL    /* Ace 6 rear IMX906 uses CSIPHY5 */',
        )
        cam_hw_src = resident.one(
            cam_hw_src,
            '#define MCLKCC_MCLK1_CMD_RCGR           0x401cu',
            '#define MCLKCC_MCLK0_CMD_RCGR           0x4000u\n'
            '#define MCLKCC_MCLK0_CFG_RCGR           0x4004u\n'
            '#define MCLKCC_MCLK0_CBCR               0x4018u\n'
            '#define MCLKCC_MCLK1_CMD_RCGR           0x401cu',
        )
        cam_hw_src = resident.one(
            cam_hw_src,
            '#define GPIO_WIDE_MCLK1                 90u     /* cam_mclk (func 1): Rear Wide OV50E */',
            '#define GPIO_UW_MCLK0                   89u     /* cam_mclk0 (func 1): Rear UW OV08D10 */\n'
            '#define GPIO_UW_RESET                   178u    /* CAM_RESET0: Rear UW OV08D10 */\n'
            '#define GPIO_CCI0_M0_SDA                113u    /* cci_i2c_sda0 / GPIO OD I2C */\n'
            '#define GPIO_CCI0_M0_SCL                114u    /* cci_i2c_scl0 / GPIO OD I2C */\n'
            '#define GPIO_WIDE_MCLK1                 90u     /* cam_mclk (func 1): Rear Wide OV50E */',
        )
        cam_hw_src = resident.one(
            cam_hw_src,
            'static uint16_t wide_chip_id = 0;\n'
            'static uint16_t front_chip_id = 0;\n'
            'static uint8_t wide_slave_addr = 0x36u;\n'
            'static uint8_t front_slave_addr = 0x10u;',
            'static uint16_t wide_chip_id = 0;\n'
            'static uint16_t front_chip_id = 0;\n'
            'static uint16_t uw_chip_id = 0;\n'
            'static uint8_t wide_slave_addr = 0x36u;\n'
            'static uint8_t front_slave_addr = 0x10u;\n'
            'static uint8_t uw_slave_addr = 0x36u;',
        )
        cam_hw_src = resident.one(
            cam_hw_src,
            'static const struct cam_vrm_rail cam_vrm_rails[] = {\n'
            '\t{ "bobb2",  3296u, ANNIBALE_RPMH_MODE_AUTO, false }, /* pm_humu_bob2: rear camera BOB parent */\n'
            '\t{ "ldom1",  1200u, ANNIBALE_RPMH_MODE_HPM,  false }, /* pm8010m_l1: front OV20B DVDD (1.056..1.200 V) */\n'
            '\t{ "ldoi1",  1152u, ANNIBALE_RPMH_MODE_HPM,  false }, /* pm_v8i_l1: rear wide OV50E DVDD (1.152 V) */\n'
            '\t{ "ldom5",  1800u, ANNIBALE_RPMH_MODE_NONE, false }, /* pm8010m_l5: front OV20B DOVDD (1.8 V, no mode reg) */\n'
            '\t{ "ldob10", 1800u, ANNIBALE_RPMH_MODE_HPM,  false }, /* pm_humu_l10: rear wide OV50E DOVDD (1.8 V) */\n'
            '\t{ "ldom3",  2800u, ANNIBALE_RPMH_MODE_NONE, false }, /* pm8010m_l3: front OV20B AVDD (2.8 V, no mode reg) */\n'
            '\t{ "ldob8",  3104u, ANNIBALE_RPMH_MODE_HPM,  true  }, /* pm_humu_l8: rear wide VCM AF (3.104 V, enabled only by back sensor sequence) */\n'
            '};',
            'static const struct cam_vrm_rail cam_vrm_rails[] = {\n'
            '\t/* Ace 6 Stage 3 rails: front IMX471 (l1/l4/l5) + rear IMX906 (l2/l3/l5/l6/l7) + rear UW OV08D10 (l4/l5/ldoi1) */\n'
            '\t{ "ldom5",  1800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
            '\t{ "ldom1",  1050u, ANNIBALE_RPMH_MODE_HPM,  false },\n'
            '\t{ "ldom4",  2800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
            '\t{ "ldom2",  1100u, ANNIBALE_RPMH_MODE_HPM,  false },\n'
            '\t{ "ldom3",  2800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
            '\t{ "ldom6",  1800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
            '\t{ "ldoi1",  1200u, ANNIBALE_RPMH_MODE_HPM,  false },\n'
            '\t{ "ldom7",  2800u, ANNIBALE_RPMH_MODE_NONE, true  },\n'
            '};',
        )
        cam_hw_src = resident.one(
            cam_hw_src,
            '\tstatic const uint16_t ppids[3] = { 0x0c40u, 0x0c42u, 0x0c44u };',
            '\tstatic const uint16_t ppids[3] = { 0x0c40u, 0x0c43u, 0x0c44u };',
        )
        pmic_rst_helper = '''
/* Ace 6 rear IMX906 reset: PM8550VE@8 GPIO 5 (pinctrl@8800 + 0x400 -> ppid 0x088c) via SPMI v7 ARB */
static vm_offset_t cam_spmi_cnfg;
static vm_offset_t cam_wide_rst_ch;
static uint32_t cam_wide_rst_apid = UINT32_MAX;

static bool
cam_wide_pmic_reset(bool high)
{
\tif (cam_spmi_core == 0) {
\t\tcam_spmi_core = ml_io_map(CAM_SPMI_CORE_PHYS, CAM_SPMI_CORE_SIZE);
\t\tcam_spmi_obsrv = ml_io_map(CAM_SPMI_OBSRV_PHYS, CAM_SPMI_OBSRV_SIZE);
\t}
\tif (cam_spmi_cnfg == 0) {
\t\tcam_spmi_cnfg = ml_io_map(0x0c42d000UL, 0x4000UL);
\t}
\tif (cam_spmi_core == 0 || cam_spmi_cnfg == 0) {
\t\treturn false;
\t}
\tif (cam_wide_rst_apid == UINT32_MAX) {
\t\tuint32_t max_apid = (CAM_SPMI_CORE_SIZE - 0x2000u) / 4u;
\t\tfor (uint32_t n = 0; n < max_apid; n++) {
\t\t\tif (((reg_rd(cam_spmi_core, 0x2000u + 4u * n) >> 8) & 0xfffu) == 0x088cu) {
\t\t\t\tcam_wide_rst_apid = n;
\t\t\t\tbreak;
\t\t\t}
\t\t}
\t\tif (cam_wide_rst_apid == UINT32_MAX) {
\t\t\tsay("rear PM8550VE@8 GPIO5 (ppid 0x088c) missing from SPMI ARB\\n");
\t\t\treturn false;
\t\t}
\t\tif ((reg_rd(cam_spmi_cnfg, 4u * cam_wide_rst_apid) & 7u) != 0) {
\t\t\tsay("rear PM8550VE@8 GPIO5 ch=%u owned by ee=%u\\n",
\t\t\t    cam_wide_rst_apid, reg_rd(cam_spmi_cnfg, 4u * cam_wide_rst_apid) & 7u);
\t\t\treturn false;
\t\t}
\t\tcam_wide_rst_ch = ml_io_map(0x0c500000UL + 0x1000UL * cam_wide_rst_apid, 0x1000UL);
\t}
\tif (cam_wide_rst_ch == 0) {
\t\treturn false;
\t}
\tconst uint8_t writes[6][2] = {
\t\t{ 0x41u, 0x01u }, /* DIG_VIN_CTL = VIN1 (1.8V) */
\t\t{ 0x42u, 0x05u }, /* DIG_PULL_CTL = no pull */
\t\t{ 0x45u, 0x01u }, /* DIG_OUT_CTL = push-pull, low drive */
\t\t{ 0x40u, 0x01u }, /* MODE_CTL = digital output */
\t\t{ 0x44u, high ? 0x80u : 0x00u }, /* DIG_OUT_SOURCE_CTL */
\t\t{ 0x46u, 0x80u }, /* EN_CTL = enable */
\t};
\tfor (unsigned i = 0; i < 6u; i++) {
\t\tuint32_t st = 0;
\t\tannibale_spmi_lock();
\t\treg_wr(cam_wide_rst_ch, 0x10u, writes[i][1]);
\t\treg_wr(cam_wide_rst_ch, 0x00u, (uint32_t)writes[i][0] << 4);
\t\tfor (unsigned t = 0; t < 2000u && !(st & 1u); t++) {
\t\t\tst = reg_rd(cam_wide_rst_ch, 0x08u);
\t\t\tdelay_for_interval(1, NSEC_PER_USEC);
\t\t}
\t\tannibale_spmi_unlock();
\t\tif ((st & 0xfu) != 1u) {
\t\t\tsay("rear PM8550VE@8 GPIO5 write reg=%#x val=%#x failed st=%#x\\n",
\t\t\t    writes[i][0], writes[i][1], st);
\t\t\treturn false;
\t\t}
\t}
\treturn true;
}

#define WIDE_SENSOR_SLAVE7            0x1au
#define UW_SENSOR_SLAVE7              0x36u
#define UW_SENSOR_ID_EXPECTED         0x5608u

static bool
od_i2c_read16_reg8(uint32_t sda_pin, uint32_t scl_pin, uint8_t slave7, uint8_t reg, uint16_t *out_val)
{
	if (!od_i2c_start(sda_pin, scl_pin)) {
		return false;
	}
	if (!od_i2c_tx_byte(sda_pin, scl_pin, (uint8_t)((slave7 << 1) | 0u)) ||
	    !od_i2c_tx_byte(sda_pin, scl_pin, reg) ||
	    !od_i2c_start(sda_pin, scl_pin) ||
	    !od_i2c_tx_byte(sda_pin, scl_pin, (uint8_t)((slave7 << 1) | 1u))) {
		od_i2c_stop(sda_pin, scl_pin);
		return false;
	}
	uint8_t hi = 0, lo = 0;
	bool ok = od_i2c_rx_byte(sda_pin, scl_pin, true, &hi) &&
	    od_i2c_rx_byte(sda_pin, scl_pin, false, &lo);
	od_i2c_stop(sda_pin, scl_pin);
	if (ok) {
		*out_val = (uint16_t)(((uint16_t)hi << 8) | lo);
	}
	return ok;
}

static bool
uw_probe_id(uint16_t *out_id)
{
	if (tlmm_base == 0) {
		return false;
	}
	tlmm_config_pin(GPIO_CCI0_M0_SDA, 0, 3, 2, false, false);
	tlmm_config_pin(GPIO_CCI0_M0_SCL, 0, 3, 2, false, false);
	od_i2c_sda(GPIO_CCI0_M0_SDA, true);
	(void)od_i2c_scl_high(GPIO_CCI0_M0_SCL);
	delay_for_interval(50, NSEC_PER_USEC);
	if (!od_i2c_write_bytes(GPIO_CCI0_M0_SDA, GPIO_CCI0_M0_SCL, UW_SENSOR_SLAVE7, 0xfdu, 0x00u, 0u, 2u)) {
		return false;
	}
	return od_i2c_read16_reg8(GPIO_CCI0_M0_SDA, GPIO_CCI0_M0_SCL, UW_SENSOR_SLAVE7, 0x00u, out_id);
}
'''
        cam_hw_src = resident.one(
            cam_hw_src,
            '#define WIDE_SENSOR_ID_REG            0x300au\n'
            '#define WIDE_SENSOR_ID_EXPECTED       0x5650u\n'
            '#define WIDE_SENSOR_ID_MASK           0x0000ffffu\n'
            '#define FRONT_SENSOR_ID_REG           0x300bu\n'
            '#define FRONT_SENSOR_ID_EXPECTED      0x2042u\n'
            '#define FRONT_SENSOR_ID_MASK          0xffffffffu',
            pmic_rst_helper +
            '#define WIDE_SENSOR_ID_REG            0x0016u\n'
            '#define WIDE_SENSOR_ID_EXPECTED       0x0906u\n'
            '#define WIDE_SENSOR_ID_MASK           0x0000ffffu\n'
            '#define FRONT_SENSOR_ID_REG           0x0016u\n'
            '#define FRONT_SENSOR_ID_EXPECTED      0x0471u\n'
            '#define FRONT_SENSOR_ID_MASK          0x0000ffffu',
        )
        cam_hw_src = resident.one(
            cam_hw_src,
            '\tbool cci_initialized = can_touch_cci0 && cci0_m1_init();\n'
            '\tif (cci_initialized && cci0_m1_read16(SENSOR_SLAVE7, WIDE_SENSOR_ID_REG, &id) &&\n'
            '\t    sensor_id_matches(id, WIDE_SENSOR_ID_EXPECTED, WIDE_SENSOR_ID_MASK)) {\n'
            '\t\twide_chip_id = id;\n'
            '\t\twide_slave_addr = SENSOR_SLAVE7;\n'
            '\t\twide_bus_mode = 1u;\n'
            '\t\tsay("CCI0 M1 rear wide sensor matched at 0x%02x: chip_id=0x%04x\\n", SENSOR_SLAVE7, id);\n'
            '\t}\n\n'
            '\t/* A failed CCI transfer requires reset before the same bus can use GPIO. */\n'
            '\tif (wide_chip_id == 0 && tlmm_base != 0 && (!cci_initialized || cci_ready)) {\n'
            '\t\tod_i2c_sda(GPIO_CCI0_M1_SDA, true);\n'
            '\t\t(void)od_i2c_scl_high(GPIO_CCI0_M1_SCL);\n'
            '\t\tdelay_for_interval(50, NSEC_PER_USEC);\n'
            '\t\tif (od_i2c_read16_reg16(GPIO_CCI0_M1_SDA, GPIO_CCI0_M1_SCL,\n'
            '\t\t    SENSOR_SLAVE7, WIDE_SENSOR_ID_REG, &id) &&\n'
            '\t\t    sensor_id_matches(id, WIDE_SENSOR_ID_EXPECTED, WIDE_SENSOR_ID_MASK)) {\n'
            '\t\t\twide_chip_id = id;\n'
            '\t\t\twide_slave_addr = SENSOR_SLAVE7;\n'
            '\t\t\twide_bus_mode = 2u;\n'
            '\t\t\tsay("GPIO115/116 I2C rear wide sensor matched at 0x%02x: chip_id=0x%04x\\n", SENSOR_SLAVE7, id);\n'
            '\t\t}\n'
            '\t}',
            '\tbool cci_initialized = can_touch_cci0 && cci0_m1_init();\n'
            '\tfor (unsigned attempt = 0; attempt < 3u && wide_chip_id == 0; attempt++) {\n'
            '\t\tif (attempt > 0u) {\n'
            '\t\t\tuint32_t irq_st = cci0_base != 0 ? reg_rd(cci0_base, CCI_IRQ_STATUS_0) : 0u;\n'
            '\t\t\tsay("rear wide IMX906 retry %u: cci_irq=%#x sda=%u scl=%u\\n", attempt, irq_st,\n'
            '\t\t\t    tlmm_base != 0 && tlmm_get_in(GPIO_CCI0_M1_SDA) ? 1u : 0u,\n'
            '\t\t\t    tlmm_base != 0 && tlmm_get_in(GPIO_CCI0_M1_SCL) ? 1u : 0u);\n'
            '\t\t\tif (tlmm_base != 0) {\n'
            '\t\t\t\t/* 9-clock I2C bus recovery on GPIO115/116 in case a slave held SDA low */\n'
            '\t\t\t\tod_i2c_sda(GPIO_CCI0_M1_SDA, true);\n'
            '\t\t\t\tfor (unsigned clk = 0; clk < 9u; clk++) {\n'
            '\t\t\t\t\ttlmm_config_pin(GPIO_CCI0_M1_SCL, 0, 3, 2, true, false);\n'
            '\t\t\t\t\tdelay_for_interval(5, NSEC_PER_USEC);\n'
            '\t\t\t\t\t(void)od_i2c_scl_high(GPIO_CCI0_M1_SCL);\n'
            '\t\t\t\t\tdelay_for_interval(5, NSEC_PER_USEC);\n'
            '\t\t\t\t}\n'
            '\t\t\t\tod_i2c_stop(GPIO_CCI0_M1_SDA, GPIO_CCI0_M1_SCL);\n'
            '\t\t\t\ttlmm_config_pin(GPIO_CCI0_M1_SDA, 1, 3, 2, false, false);\n'
            '\t\t\t\ttlmm_config_pin(GPIO_CCI0_M1_SCL, 1, 3, 2, false, false);\n'
            '\t\t\t}\n'
            '\t\t\t(void)cam_wide_pmic_reset(false);\n'
            '\t\t\tdelay_for_interval(5, NSEC_PER_MSEC);\n'
            '\t\t\t(void)cam_wide_pmic_reset(true);\n'
            '\t\t\tdelay_for_interval(12, NSEC_PER_MSEC);\n'
            '\t\t\tcci_initialized = can_touch_cci0 && cci0_m1_init();\n'
            '\t\t}\n'
            '\t\tif (cci_initialized && cci0_m1_read16(WIDE_SENSOR_SLAVE7, WIDE_SENSOR_ID_REG, &id) &&\n'
            '\t\t    sensor_id_matches(id, WIDE_SENSOR_ID_EXPECTED, WIDE_SENSOR_ID_MASK)) {\n'
            '\t\t\twide_chip_id = id;\n'
            '\t\t\twide_slave_addr = WIDE_SENSOR_SLAVE7;\n'
            '\t\t\twide_bus_mode = 1u;\n'
            '\t\t\tsay("CCI0 M1 rear wide IMX906 matched at 0x%02x: chip_id=0x%04x\\n", WIDE_SENSOR_SLAVE7, id);\n'
            '\t\t}\n'
            '\t}\n\n'
            '\tif (wide_chip_id == 0 && tlmm_base != 0) {\n'
            '\t\tod_i2c_sda(GPIO_CCI0_M1_SDA, true);\n'
            '\t\t(void)od_i2c_scl_high(GPIO_CCI0_M1_SCL);\n'
            '\t\tdelay_for_interval(50, NSEC_PER_USEC);\n'
            '\t\tif (od_i2c_read16_reg16(GPIO_CCI0_M1_SDA, GPIO_CCI0_M1_SCL,\n'
            '\t\t    WIDE_SENSOR_SLAVE7, WIDE_SENSOR_ID_REG, &id) &&\n'
            '\t\t    sensor_id_matches(id, WIDE_SENSOR_ID_EXPECTED, WIDE_SENSOR_ID_MASK)) {\n'
            '\t\t\twide_chip_id = id;\n'
            '\t\t\twide_slave_addr = WIDE_SENSOR_SLAVE7;\n'
            '\t\t\twide_bus_mode = 2u;\n'
            '\t\t\tsay("GPIO115/116 I2C rear wide IMX906 matched at 0x%02x: chip_id=0x%04x\\n", WIDE_SENSOR_SLAVE7, id);\n'
            '\t\t} else {\n'
            '\t\t\tsay("rear wide IMX906 probe failed after retries (sda=%u scl=%u id=%#x)\\n",\n'
            '\t\t\t    tlmm_get_in(GPIO_CCI0_M1_SDA) ? 1u : 0u,\n'
            '\t\t\t    tlmm_get_in(GPIO_CCI0_M1_SCL) ? 1u : 0u, id);\n'
            '\t\t}\n'
            '\t}\n'
            '\tuw_chip_id = 0;\n'
            '\tif (uw_probe_id(&id) && id == UW_SENSOR_ID_EXPECTED) {\n'
            '\t\tuw_chip_id = id;\n'
            '\t\tuw_slave_addr = UW_SENSOR_SLAVE7;\n'
            '\t\tsay("GPIO113/114 I2C rear ultra-wide OV08D10 matched at 0x%02x: chip_id=0x%04x\\n", UW_SENSOR_SLAVE7, id);\n'
            '\t}',
        )
        (bsd_dir / 'annibale_camera_hw.inc').write_text(cam_hw_src)

        cam_prof_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_profile.inc').read_text()
        cam_prof_src = resident.one(
            cam_prof_src,
            '#define CAM_BACK_PROFILE_BYTES ANNIBALE_CAMERA_BACK_PROFILE_BYTES',
            '#define CAM_BACK_PROFILE_BYTES ANNIBALE_CAMERA_BACK_PROFILE_BYTES\n'
            '#define CAM_UW_PROFILE_BYTES 2456u',
        )
        cam_prof_src = resident.one(
            cam_prof_src,
            '\tstatic const uint8_t expected[SHA256_DIGEST_LENGTH] = {\n'
            '\t\t0xc8, 0xe1, 0x07, 0xdf, 0xc7, 0x59, 0x91, 0x28,\n'
            '\t\t0xb2, 0xb1, 0xe1, 0xef, 0x96, 0x61, 0xcf, 0x62,\n'
            '\t\t0x93, 0xf6, 0xf7, 0xc7, 0xb5, 0xd3, 0x09, 0x84,\n'
            '\t\t0x08, 0x7e, 0x98, 0x6f, 0xd0, 0xae, 0x1f, 0x08,\n'
            '\t};',
            '\tstatic const uint8_t expected[SHA256_DIGEST_LENGTH] = {\n'
            '\t\t/* Ace 6 Front Sony IMX471 mode 1 (2304x1728@30fps, 6440 B RWCTAB03) */\n'
            '\t\t0xa2, 0xbe, 0xcb, 0xeb, 0x68, 0xdb, 0x81, 0x01,\n'
            '\t\t0xaa, 0x39, 0x49, 0x74, 0x7b, 0x02, 0x08, 0x6c,\n'
            '\t\t0x05, 0x51, 0xe0, 0x71, 0x52, 0xc7, 0x71, 0x07,\n'
            '\t\t0x58, 0x15, 0x7b, 0x10, 0x56, 0x48, 0xa5, 0x14,\n'
            '\t};',
        )
        cam_prof_src = resident.one(
            cam_prof_src,
            '\tstatic const uint8_t expected_back[SHA256_DIGEST_LENGTH] = {\n'
            '\t\t0x83, 0x27, 0x35, 0x46, 0x2b, 0xe3, 0xfe, 0x12,\n'
            '\t\t0x26, 0xa2, 0x36, 0x01, 0xb4, 0x1c, 0xe7, 0xdd,\n'
            '\t\t0x53, 0x25, 0x27, 0x49, 0x62, 0xff, 0x9b, 0x17,\n'
            '\t\t0xe6, 0x90, 0xc3, 0x9f, 0xa3, 0xd4, 0xaf, 0x9e,\n'
            '\t};',
            '\tstatic const uint8_t expected_back[SHA256_DIGEST_LENGTH] = {\n'
            '\t\t/* Ace 6 Rear Main Sony IMX906 mode 10 (1728x1296@30fps, 16136 B RWCTAB03) */\n'
            '\t\t0xe7, 0xef, 0x4a, 0x76, 0x38, 0xe4, 0xa5, 0xb4,\n'
            '\t\t0x72, 0x95, 0x33, 0x1d, 0x95, 0xde, 0x96, 0x44,\n'
            '\t\t0x95, 0x7e, 0xf1, 0x61, 0xe0, 0x2b, 0x1d, 0xeb,\n'
            '\t\t0xc9, 0x96, 0xd2, 0x88, 0x8f, 0x98, 0x79, 0xf8,\n'
            '\t};\n'
            '\tstatic const uint8_t expected_uw[SHA256_DIGEST_LENGTH] = {\n'
            '\t\t/* Ace 6 Rear UW OV08D10 (ktmWideF sub_id 0x4610) mode 2 (1600x1200@30fps, 2456 B RWCTAB03) */\n'
            '\t\t0xc1, 0x65, 0x82, 0x9c, 0x5b, 0xcd, 0xdd, 0xfa,\n'
            '\t\t0xab, 0xb5, 0x2b, 0xcb, 0x53, 0xd2, 0x81, 0x93,\n'
            '\t\t0xd4, 0x09, 0x98, 0x10, 0x5b, 0x81, 0xd3, 0xce,\n'
            '\t\t0x22, 0xd1, 0xd8, 0xd4, 0x6d, 0x79, 0xdf, 0x9c,\n'
            '\t};',
        )
        cam_prof_src = resident.one(
            cam_prof_src,
            '\tif (data == NULL || (bytes != CAM_NATIVE_PROFILE_BYTES && bytes != CAM_BACK_PROFILE_BYTES) ||',
            '\tif (data == NULL || (bytes != CAM_NATIVE_PROFILE_BYTES && bytes != CAM_BACK_PROFILE_BYTES && bytes != CAM_UW_PROFILE_BYTES) ||',
        )
        cam_prof_src = resident.one(
            cam_prof_src,
            '\tconst uint8_t *selected = profile->sensor == 1u ? expected_back : expected;',
            '\tconst uint8_t *selected = profile->sensor == 1u ? expected_back : (profile->sensor == 3u ? expected_uw : expected);',
        )
        cam_prof_src = resident.one(
            cam_prof_src,
            '#define CAM_NATIVE_PD_WIDTH     2560u\n'
            '#define CAM_NATIVE_PD_HEIGHT    480u\n'
            '#define CAM_NATIVE_PD_STRIDE    3200u       /* 2560 * 10 / 8 (MIPI RAW10) */',
            '#define CAM_NATIVE_PD_WIDTH     1728u       /* Ace 6 IMX906 Mode 10 PDConfigData[10] */\n'
            '#define CAM_NATIVE_PD_HEIGHT    324u\n'
            '#define CAM_NATIVE_PD_STRIDE    2160u       /* 1728 * 10 / 8 (MIPI RAW10, 16B aligned) */',
        )
        (bsd_dir / 'annibale_camera_profile.inc').write_text(cam_prof_src)

        cam_pdaf_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_pdaf.inc').read_text()
        cam_pdaf_src = resident.one(
            cam_pdaf_src,
            '#define CAM_EEPROM_SLAVE7         0x51u',
            '#define CAM_EEPROM_SLAVE7         0x50u       /* Ace 6 ktmMain_eeprom (0xa0 >> 1) */',
        )
        cam_pdaf_src = resident.one(
            cam_pdaf_src,
            '\t/* VC=1, DT=0x2b (RAW10): decode 2, packing 1, timestamp strobe 2. */\n'
            '\tuint32_t path = (1u << 22) | (0x2bu << 16) | (2u << 12) | (1u << 6) | (2u << 8);',
            '\t/* Ace 6 IMX906 Mode 10: VC=0, DT=0x30 (RAW10 PD): decode 2, packing 1, timestamp strobe 2. */\n'
            '\tuint32_t path = (0u << 22) | (0x30u << 16) | (2u << 12) | (1u << 6) | (2u << 8);',
        )
        cam_pdaf_src = resident.one(
            cam_pdaf_src,
            '\t\tsay("eeprom: gt24p128f %u B vendor=%#02x af=%u/%u pd_hdr=%#x/%ux%u dcc_h0=%#x dcc_v0=%#x\\n",\n'
            '\t\t    CAM_EEPROM_CACHE_BYTES, cam_eeprom_cache[0x0001u],\n'
            '\t\t    cam_eeprom_u16_be(0x002du), cam_eeprom_u16_be(0x0031u),\n'
            '\t\t    cam_eeprom_u16_be(0x0eedu), cam_eeprom_u16_be(0x0eefu), cam_eeprom_u16_be(0x0ef1u),\n'
            '\t\t    cam_eeprom_u16_be(0x126du), cam_eeprom_u16_be(0x1713u));',
            '\t\tsay("eeprom: ktmMain 0x50 %u B id=%#04x af92=%#04x/%#04x af538=%#04x/%#04x gmL940=%#04x/%#04x gmRafa=%#04x/%#04x dccCc0=%#04x/%#04x\\n",\n'
            '\t\t    CAM_EEPROM_CACHE_BYTES, cam_eeprom_u16_be(0x0000u),\n'
            '\t\t    cam_eeprom_u16_be(0x0092u), cam_eeprom_u16_be(0x0096u),\n'
            '\t\t    cam_eeprom_u16_be(0x0538u), cam_eeprom_u16_be(0x053cu),\n'
            '\t\t    cam_eeprom_u16_be(0x0940u), cam_eeprom_u16_be(0x0942u),\n'
            '\t\t    cam_eeprom_u16_be(0x0afau), cam_eeprom_u16_be(0x0afcu),\n'
            '\t\t    cam_eeprom_u16_be(0x0cc0u), cam_eeprom_u16_be(0x0cc2u));',
        )
        (bsd_dir / 'annibale_camera_pdaf.inc').write_text(cam_pdaf_src)

        cam_exp_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_exposure.inc').read_text()
        cam_exp_src = resident.one(
            cam_exp_src,
            '#define OV20B_M4_FLL_MIN        3333u\n'
            '#define OV20B_M4_FLL_MAX        6666u\n'
            '#define OV20B_M4_MARGIN         4u\n'
            '#define OV20B_M4_LINE_NS        10000u\n'
            '#define OV20B_M4_GAIN_UNITY     256u\n'
            '#define OV20B_M4_GAIN_DEFAULT   1024u\n'
            '#define OV20B_M4_GAIN_MAX       4088u\n'
            '#define OV20B_M4_BLACK_10BIT    64u',
            '#define OV20B_M4_FLL_MIN        4304u\n'
            '#define OV20B_M4_FLL_MAX        8608u\n'
            '#define OV20B_M4_MARGIN         18u\n'
            '#define OV20B_M4_LINE_NS        7745u\n'
            '#define OV20B_M4_GAIN_UNITY     256u\n'
            '#define OV20B_M4_GAIN_DEFAULT   1024u\n'
            '#define OV20B_M4_GAIN_MAX       4096u\n'
            '#define OV20B_M4_BLACK_10BIT    64u',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '#define OVX8000_M24_FLL_MIN     6250u\n'
            '#define OVX8000_M24_FLL_MAX     12500u\n'
            '#define OVX8000_M24_MARGIN      32u\n'
            '#define OVX8000_M24_LINE_NS     5333u\n'
            '#define OVX8000_M24_GAIN_UNITY  256u\n'
            '#define OVX8000_M24_GAIN_MAX    4096u\n'
            '#define OVX8000_M24_BLACK_10BIT 64u',
            '#define OVX8000_M24_FLL_MIN     7528u\n'
            '#define OVX8000_M24_FLL_MAX     15056u\n'
            '#define OVX8000_M24_MARGIN      24u\n'
            '#define OVX8000_M24_LINE_NS     4427u\n'
            '#define OVX8000_M24_GAIN_UNITY  256u\n'
            '#define OVX8000_M24_GAIN_MAX    4096u\n'
            '#define OVX8000_M24_BLACK_10BIT 64u',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '#define OVX8000_FOCUS_DEFAULT   275u\n'
            '#define OVX8000_FOCUS_MAX       700u',
            '#define OVX8000_FOCUS_DEFAULT   400u /* Ace 6 ktmMain_actuator initialCode 0x0190 */\n'
            '#define OVX8000_FOCUS_MAX       930u /* Ace 6 ktmMain_actuator totalSteps 0x03a2 */',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '\treturn p != NULL && p->sensor == 2u && p->mode == 4u &&\n'
            '\t       p->width == 2592u && p->height == 1458u;',
            '\treturn p != NULL && p->sensor == 2u && p->mode == 4u &&\n'
            '\t       p->width == 2304u && p->height == 1728u;',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '\treturn p != NULL && p->sensor == 1u && p->mode == 24u &&\n'
            '\t       p->width == 2560u && p->height == 1920u;',
            '\treturn p != NULL && p->sensor == 1u && p->mode == 24u &&\n'
            '\t       p->width == 1728u && p->height == 1296u;',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            'static void\ncam_native_exposure_invalidate(void)',
            '#define OV08D10_M2_FLL_MIN      2541u\n'
            '#define OV08D10_M2_FLL_MAX      5082u\n'
            '#define OV08D10_M2_MARGIN       16u\n'
            '#define OV08D10_M2_LINE_NS      13114u\n'
            '#define OV08D10_M2_GAIN_UNITY   256u\n'
            '#define OV08D10_M2_GAIN_DEFAULT 768u\n'
            '#define OV08D10_M2_GAIN_MAX     3968u\n'
            '#define OV08D10_M2_BLACK_10BIT  64u\n\n'
            'static bool\ncam_native_is_ov08d10_m2(const struct annibale_camera_profile *p)\n'
            '{\n'
            '\treturn p != NULL && p->sensor == 3u && p->mode == 2u &&\n'
            '\t       p->width == 1600u && p->height == 1200u;\n'
            '}\n\n'
            'static void\ncam_native_exposure_invalidate(void)',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '\t} else {\n'
            '\t\tcam_native_exposure_reset();\n'
            '\t}',
            '\t} else if (cam_native_is_ov08d10_m2(p)) {\n'
            '\t\tcam_native_frame_lines = OV08D10_M2_FLL_MIN;\n'
            '\t\tcam_native_exposure_lines = OV08D10_M2_FLL_MIN - OV08D10_M2_MARGIN;\n'
            '\t\tcam_native_gain = OV08D10_M2_GAIN_DEFAULT;\n'
            '\t} else {\n'
            '\t\tcam_native_exposure_reset();\n'
            '\t}',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '\t\tcam_native_gain = MIN(MAX(gain, OVX8000_M24_GAIN_UNITY), OVX8000_M24_GAIN_MAX);\n'
            '\t\treturn true;\n'
            '\t}\n'
            '\treturn false;',
            '\t\tcam_native_gain = MIN(MAX(gain, OVX8000_M24_GAIN_UNITY), OVX8000_M24_GAIN_MAX);\n'
            '\t\treturn true;\n'
            '\t}\n'
            '\tif (cam_native_is_ov08d10_m2(p)) {\n'
            '\t\tuint32_t fll = frame_lines >= OV08D10_M2_FLL_MIN ?\n'
            '\t\t    MIN(frame_lines, OV08D10_M2_FLL_MAX) : OV08D10_M2_FLL_MIN;\n'
            '\t\tuint32_t max_lines = fll - OV08D10_M2_MARGIN;\n'
            '\t\tcam_native_frame_lines = fll;\n'
            '\t\tcam_native_exposure_lines = MIN(MAX(lines, 4u), max_lines);\n'
            '\t\tcam_native_gain = MIN(MAX(gain, OV08D10_M2_GAIN_UNITY), OV08D10_M2_GAIN_MAX);\n'
            '\t\treturn true;\n'
            '\t}\n'
            '\treturn false;',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '\t\tf->focus = cam_native_shown[1][3];\n'
            '\t}\n'
            '}',
            '\t\tf->focus = cam_native_shown[1][3];\n'
            '\t} else if (cam_native_is_ov08d10_m2(p)) {\n'
            '\t\tf->black = OV08D10_M2_BLACK_10BIT;\n'
            '\t\tf->exposure_lines = lines;\n'
            '\t\tf->line_ns = OV08D10_M2_LINE_NS;\n'
            '\t\tf->gain = gain;\n'
            '\t\tf->gain_unity = OV08D10_M2_GAIN_UNITY;\n'
            '\t\tf->gain_max = OV08D10_M2_GAIN_MAX;\n'
            '\t\tf->frame_lines = frame_lines;\n'
            '\t\tf->frame_lines_min = OV08D10_M2_FLL_MIN;\n'
            '\t\tf->frame_lines_max = OV08D10_M2_FLL_MAX;\n'
            '\t\tf->margin = OV08D10_M2_MARGIN;\n'
            '\t}\n'
            '}',
        )
        cam_exp_src = resident.one(
            cam_exp_src,
            '\t\tcam_native_gain = OVX8000_M24_GAIN_UNITY;',
            '\t\tcam_native_gain = 1024u; /* Ace 6 IMX906 4x initial gain for bright first preview frame */',
        )
        (bsd_dir / 'annibale_camera_exposure.inc').write_text(cam_exp_src)

        cam_clk_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_clock.inc').read_text()
        cam_clk_src = resident.one(
            cam_clk_src,
            '#define CAMCC_PHY3_TIMER_CMD     0x10064u\n'
            '#define CAMCC_PHY3_TIMER_CBCR    0x1007cu\n'
            '#define CAMCC_PHY3_RX_CBCR       0x10080u',
            '#define CAMCC_PHY1_TIMER_CMD     0x10024u /* Ace 6 CSIPHY1 (rear UW OV08D10) */\n'
            '#define CAMCC_PHY1_TIMER_CBCR    0x1003cu /* Ace 6 CSIPHY1 */\n'
            '#define CAMCC_PHY1_RX_CBCR       0x10040u /* Ace 6 CSIPHY1 */\n'
            '#define CAMCC_PHY3_TIMER_CMD     0x100a4u /* Ace 6 CSIPHY5 */\n'
            '#define CAMCC_PHY3_TIMER_CBCR    0x100bcu /* Ace 6 CSIPHY5 */\n'
            '#define CAMCC_PHY3_RX_CBCR       0x100c0u /* Ace 6 CSIPHY5 */',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\tbool back = cam_profile->sensor == 1u;\n'
            '\tcam_native_rcgs[4].command = back ? CAMCC_PHY3_TIMER_CMD : CAMCC_PHY4_TIMER_CMD;\n'
            '\tcam_native_branches[3] = back ? CAMCC_PHY3_TIMER_CBCR : CAMCC_PHY4_TIMER_CBCR;\n'
            '\tcam_native_branches[4] = back ? CAMCC_PHY3_RX_CBCR : CAMCC_PHY4_RX_CBCR;',
            '\tbool back = cam_profile->sensor == 1u;\n'
            '\tbool uw = cam_profile->sensor == 3u;\n'
            '\tcam_native_rcgs[4].command = back ? CAMCC_PHY3_TIMER_CMD : (uw ? CAMCC_PHY1_TIMER_CMD : CAMCC_PHY4_TIMER_CMD);\n'
            '\tcam_native_branches[3] = back ? CAMCC_PHY3_TIMER_CBCR : (uw ? CAMCC_PHY1_TIMER_CBCR : CAMCC_PHY4_TIMER_CBCR);\n'
            '\tcam_native_branches[4] = back ? CAMCC_PHY3_RX_CBCR : (uw ? CAMCC_PHY1_RX_CBCR : CAMCC_PHY4_RX_CBCR);',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            'static bool\n'
            'cam_native_sensor_power(bool up)\n'
            '{\n'
            '\tbool back = cam_profile->sensor == 1u;\n'
            '\tconst struct annibale_camera_power *power = cam_profile_power(up);\n'
            '\tuint32_t count = up ? cam_profile->up_count : cam_profile->down_count;\n'
            '\tfor (uint32_t i = 0; i < count; i++) {\n'
            '\t\tbool ok;\n'
            '\t\tswitch (power[i].type) {\n'
            '\t\tcase 0: {\n'
            '\t\t\tuint32_t command = back ? MCLKCC_MCLK1_CMD_RCGR : MCLKCC_MCLK4_CMD_RCGR;\n'
            '\t\t\tuint32_t config = command + 4u;\n'
            '\t\t\tuint32_t branch = back ? MCLKCC_MCLK1_CBCR : MCLKCC_MCLK4_CBCR;',
            'static bool\n'
            'cam_native_sensor_power(bool up)\n'
            '{\n'
            '\tbool back = cam_profile->sensor == 1u;\n'
            '\tbool uw = cam_profile->sensor == 3u;\n'
            '\tconst struct annibale_camera_power *power = cam_profile_power(up);\n'
            '\tuint32_t count = up ? cam_profile->up_count : cam_profile->down_count;\n'
            '\tfor (uint32_t i = 0; i < count; i++) {\n'
            '\t\tbool ok;\n'
            '\t\tswitch (power[i].type) {\n'
            '\t\tcase 0: {\n'
            '\t\t\tuint32_t command = back ? MCLKCC_MCLK1_CMD_RCGR : (uw ? MCLKCC_MCLK0_CMD_RCGR : MCLKCC_MCLK4_CMD_RCGR);\n'
            '\t\t\tuint32_t config = command + 4u;\n'
            '\t\t\tuint32_t branch = back ? MCLKCC_MCLK1_CBCR : (uw ? MCLKCC_MCLK0_CBCR : MCLKCC_MCLK4_CBCR);',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\t\tcase 1:\n'
            '\t\t\tif (back) {\n'
            '\t\t\t\ttlmm_config_pin(GPIO_WIDE_VANA, 0, 0, 2, true, power[i].value != 0);\n'
            '\t\t\t\tok = (reg_rd(tlmm_base, GPIO_WIDE_VANA * 0x1000u + 4u) & 2u) ==\n'
            '\t\t\t\t    (power[i].value != 0 ? 2u : 0);\n'
            '\t\t\t} else {\n'
            '\t\t\t\tok = annibale_rpmh_regulator("ldom3", 2800u, power[i].value != 0, ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\t}\n'
            '\t\t\tbreak;\n'
            '\t\tcase 2:\n'
            '\t\t\tok = power[i].value == 0 || power[i].value == (back ? 1u : 1200000u);\n'
            '\t\t\tok = ok && annibale_rpmh_regulator(back ? "ldoi1" : "ldom1", back ? 1152u : 1200u,\n'
            '\t\t\t    power[i].value != 0,\n'
            '\t\t\t    power[i].value != 0 ? ANNIBALE_RPMH_MODE_HPM : ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tbreak;\n'
            '\t\tcase 3:\n'
            '\t\t\tok = annibale_rpmh_regulator(back ? "ldob10" : "ldom5", 1800u, power[i].value != 0,\n'
            '\t\t\t    back && power[i].value != 0 ? ANNIBALE_RPMH_MODE_HPM : ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tbreak;\n'
            '\t\tcase 4:\n'
            '\t\t\tif (!back) {\n'
            '\t\t\t\tok = false;\n'
            '\t\t\t\tbreak;\n'
            '\t\t\t}\n'
            '\t\t\tif (power[i].value == 0 && !cam_vaf_powered) {\n'
            '\t\t\t\tok = true;\n'
            '\t\t\t\tbreak;\n'
            '\t\t\t}\n'
            '\t\t\tok = annibale_rpmh_regulator("ldob8", 3104u, power[i].value != 0,\n'
            '\t\t\t    power[i].value != 0 ? ANNIBALE_RPMH_MODE_HPM : ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tif (ok) {\n'
            '\t\t\t\tcam_vaf_powered = power[i].value != 0;\n'
            '\t\t\t}\n'
            '\t\t\tbreak;\n'
            '\t\tcase 14:\n'
            '\t\t\tok = back && (power[i].value == 0 || power[i].value == 3296000u) &&\n'
            '\t\t\t    annibale_rpmh_regulator("bobb2", 3296u, power[i].value != 0,\n'
            '\t\t\t    power[i].value != 0 ? ANNIBALE_RPMH_MODE_AUTO : ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tbreak;\n'
            '\t\tcase 8: {\n'
            '\t\t\tuint32_t pin = back ? GPIO_WIDE_RESET : GPIO_FRONT_RESET;\n'
            '\t\t\ttlmm_config_pin(pin, 0, 0, 2, true, power[i].value != 0);\n'
            '\t\t\tok = (reg_rd(tlmm_base, pin * 0x1000u + 4u) & 2u) ==\n'
            '\t\t\t    (power[i].value != 0 ? 2u : 0);\n'
            '\t\t\tbreak;\n'
            '\t\t}',
            '\t\tcase 1:\n'
            '\t\t\tok = annibale_rpmh_regulator(back ? "ldom3" : "ldom4", 2800u, power[i].value != 0, ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tbreak;\n'
            '\t\tcase 2:\n'
            '\t\t\tif (uw) {\n'
            '\t\t\t\tok = power[i].value == 0 || power[i].value == 1u || power[i].value == 1200000u;\n'
            '\t\t\t\tok = ok && annibale_rpmh_regulator("ldoi1", 1200u, up,\n'
            '\t\t\t\t    up ? ANNIBALE_RPMH_MODE_HPM : ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\t} else {\n'
            '\t\t\t\tok = power[i].value == 0 || power[i].value == 1u || power[i].value == (back ? 1100000u : 1050000u);\n'
            '\t\t\t\tok = ok && annibale_rpmh_regulator(back ? "ldom2" : "ldom1", back ? 1100u : 1050u,\n'
            '\t\t\t\t    power[i].value != 0,\n'
            '\t\t\t\t    power[i].value != 0 ? ANNIBALE_RPMH_MODE_HPM : ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\t}\n'
            '\t\t\tbreak;\n'
            '\t\tcase 3:\n'
            '\t\t\tok = annibale_rpmh_regulator("ldom5", 1800u, power[i].value != 0, ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tbreak;\n'
            '\t\tcase 4:\n'
            '\t\t\tif (!back) {\n'
            '\t\t\t\tok = false;\n'
            '\t\t\t\tbreak;\n'
            '\t\t\t}\n'
            '\t\t\tif (power[i].value == 0 && !cam_vaf_powered) {\n'
            '\t\t\t\tok = true;\n'
            '\t\t\t\tbreak;\n'
            '\t\t\t}\n'
            '\t\t\tok = annibale_rpmh_regulator("ldom7", 2800u, power[i].value != 0, ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tif (ok) {\n'
            '\t\t\t\tcam_vaf_powered = power[i].value != 0;\n'
            '\t\t\t}\n'
            '\t\t\tbreak;\n'
            '\t\tcase 6:\n'
            '\t\t\tok = back && annibale_rpmh_regulator("ldom6", 1800u, power[i].value != 0, ANNIBALE_RPMH_MODE_NONE);\n'
            '\t\t\tbreak;\n'
            '\t\tcase 7:\n'
            '\t\t\tok = true; /* Ace 6 cam-sensor0 has no cam_v_custom2 */\n'
            '\t\t\tbreak;\n'
            '\t\tcase 8: {\n'
            '\t\t\tif (back) {\n'
            '\t\t\t\tok = cam_wide_pmic_reset(power[i].value != 0);\n'
            '\t\t\t} else {\n'
            '\t\t\t\tuint32_t pin = uw ? GPIO_UW_RESET : GPIO_FRONT_RESET;\n'
            '\t\t\t\ttlmm_config_pin(pin, 0, 0, 2, true, power[i].value != 0);\n'
            '\t\t\t\tok = (reg_rd(tlmm_base, pin * 0x1000u + 4u) & 2u) ==\n'
            '\t\t\t\t    (power[i].value != 0 ? 2u : 0);\n'
            '\t\t\t}\n'
            '\t\t\tbreak;\n'
            '\t\t}',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\tif (!back && up) {\n'
            '\t\tcam_mux_front_se9_od();\n'
            '\t\tcam_spmi_front_ldo_probe("front-seq-up");\n'
            '\t}',
            '\tif (!back && !uw && up) {\n'
            '\t\tcam_mux_front_se9_od();\n'
            '\t\tcam_spmi_front_ldo_probe("front-seq-up");\n'
            '\t}',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\tif (cam_native_exposure_lines == 0 || cam_native_gain == 0 ||\n'
            '\t    (!cam_native_is_ov20b_m4(cam_profile) && !cam_native_is_ovx8000_m24(cam_profile))) {\n'
            '\t\treturn true;\n'
            '\t}',
            '\tif (cam_native_exposure_lines == 0 || cam_native_gain == 0 ||\n'
            '\t    (!cam_native_is_ov20b_m4(cam_profile) && !cam_native_is_ovx8000_m24(cam_profile) &&\n'
            '\t     !cam_native_is_ov08d10_m2(cam_profile))) {\n'
            '\t\treturn true;\n'
            '\t}',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\t/* OV20B40 0x3500..0x3502 stores integration lines in Q4 fixed-point ([3:0] fractional). */\n'
            '\tuint32_t raw_exp = cam_native_is_ov20b_m4(cam_profile) ? (lines << 4u) : lines;\n'
            '\tbool back = cam_profile->sensor == 1u;',
            '\tbool back = cam_profile->sensor == 1u;\n'
            '\tif (cam_profile->sensor == 3u) {\n'
            '\t\t/* Ace 6 rear UW OV08D10 (ktmWideF / com.qti.sensor.ktmWide.so FillExposureSettings): */\n'
            '\t\t/* page 1: 0x05..0x06 = (fll - 2501) << 1, 0x24 = gain >> 4, 0x02..0x04 = lines << 1, 0x01 = 0x01 */\n'
            '\t\tuint32_t exp2 = lines << 1u;\n'
            '\t\tuint32_t vblank2 = (fll > 2501u ? (fll - 2501u) : 40u) << 1u;\n'
            '\t\tuint32_t ag8 = gain >> 4u;\n'
            '\t\tif (ag8 < 0x10u) ag8 = 0x10u;\n'
            '\t\tif (ag8 > 0xf8u) ag8 = 0xf8u;\n'
            '\t\tconst struct { uint8_t reg; uint8_t val; } uw_ops[] = {\n'
            '\t\t\t{ 0xfdu, 0x01u },\n'
            '\t\t\t{ 0x05u, (uint8_t)((vblank2 >> 8) & 0xffu) },\n'
            '\t\t\t{ 0x06u, (uint8_t)(vblank2 & 0xffu) },\n'
            '\t\t\t{ 0x24u, (uint8_t)ag8 },\n'
            '\t\t\t{ 0x02u, (uint8_t)((exp2 >> 16) & 0xffu) },\n'
            '\t\t\t{ 0x03u, (uint8_t)((exp2 >> 8) & 0xffu) },\n'
            '\t\t\t{ 0x04u, (uint8_t)(exp2 & 0xffu) },\n'
            '\t\t\t{ 0x01u, 0x01u },\n'
            '\t\t};\n'
            '\t\tfor (size_t k = 0; k < sizeof(uw_ops) / sizeof(uw_ops[0]); k++) {\n'
            '\t\t\tif (!od_i2c_write_bytes(GPIO_CCI0_M0_SDA, GPIO_CCI0_M0_SCL, uw_slave_addr,\n'
            '\t\t\t    uw_ops[k].reg, uw_ops[k].val, 0u, 2u)) {\n'
            '\t\t\t\tsay("sensor 3 exposure register %#x failed\\n", uw_ops[k].reg);\n'
            '\t\t\t\treturn false;\n'
            '\t\t\t}\n'
            '\t\t\tcam_native_exp_writes++;\n'
            '\t\t}\n'
            '\t\tcam_native_applied_frame_lines = fll;\n'
            '\t\tcam_native_applied_exposure_lines = lines;\n'
            '\t\tcam_native_applied_gain = gain;\n'
            '\t\treturn true;\n'
            '\t}\n'
            '\t{\n'
            '\t\t/* Ace 6 Sony IMX471 (front) & IMX906 (back) SMIA exposure/gain registers */\n'
            '\t\tuint32_t unity = back ? OVX8000_M24_GAIN_UNITY : OV20B_M4_GAIN_UNITY;\n'
            '\t\tuint32_t ag = gain > unity ? (1024u - (1024u * unity) / gain) : 0u;\n'
            '\t\tif (ag > 960u) {\n'
            '\t\t\tag = 960u;\n'
            '\t\t}\n'
            '\t\tconst struct { uint16_t reg; uint8_t val; } sony_ops[] = {\n'
            '\t\t\t{ 0x0104u, 0x01u },\n'
            '\t\t\t{ 0x0340u, (uint8_t)((fll >> 8) & 0xffu) },\n'
            '\t\t\t{ 0x0341u, (uint8_t)(fll & 0xffu) },\n'
            '\t\t\t{ 0x0202u, (uint8_t)((lines >> 8) & 0xffu) },\n'
            '\t\t\t{ 0x0203u, (uint8_t)(lines & 0xffu) },\n'
            '\t\t\t{ 0x0204u, (uint8_t)((ag >> 8) & 0x03u) },\n'
            '\t\t\t{ 0x0205u, (uint8_t)(ag & 0xffu) },\n'
            '\t\t\t{ 0x0104u, 0x00u },\n'
            '\t\t};\n'
            '\t\tfor (size_t k = 0; k < sizeof(sony_ops) / sizeof(sony_ops[0]); k++) {\n'
            '\t\t\tbool exp_ok = back ?\n'
            '\t\t\t    wide_bus_write(wide_slave_addr, (uint8_t)(sony_ops[k].reg >> 8),\n'
            '\t\t\t    (uint8_t)sony_ops[k].reg, sony_ops[k].val, 3u) :\n'
            '\t\t\t    od_i2c_write_bytes(GPIO_SE9_I2C_SDA, GPIO_SE9_I2C_SCL, front_slave_addr,\n'
            '\t\t\t    (uint8_t)(sony_ops[k].reg >> 8), (uint8_t)sony_ops[k].reg,\n'
            '\t\t\t    sony_ops[k].val, 3u);\n'
            '\t\t\tif (!exp_ok) {\n'
            '\t\t\t\tsay("sensor %u exposure register %#x failed\\n", cam_profile->sensor, sony_ops[k].reg);\n'
            '\t\t\t\treturn false;\n'
            '\t\t\t}\n'
            '\t\t\tcam_native_exp_writes++;\n'
            '\t\t}\n'
            '\t\tcam_native_applied_frame_lines = fll;\n'
            '\t\tcam_native_applied_exposure_lines = lines;\n'
            '\t\tcam_native_applied_gain = gain;\n'
            '\t\treturn true;\n'
            '\t}\n'
            '\tuint32_t raw_exp = lines;',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\t\tbool ok = cam_profile->sensor == 1u ?\n'
            '\t\t    wide_bus_write(wide_slave_addr, (uint8_t)(entries[i].address >> 8),\n'
            '\t\t    (uint8_t)entries[i].address, (uint8_t)entries[i].value, 3u) :\n'
            '\t\t    od_i2c_write_bytes(GPIO_SE9_I2C_SDA, GPIO_SE9_I2C_SCL, front_slave_addr,\n'
            '\t\t    (uint8_t)(entries[i].address >> 8), (uint8_t)entries[i].address,\n'
            '\t\t    (uint8_t)entries[i].value, 3u);',
            '\t\tbool ok = cam_profile->sensor == 1u ?\n'
            '\t\t    wide_bus_write(wide_slave_addr, (uint8_t)(entries[i].address >> 8),\n'
            '\t\t    (uint8_t)entries[i].address, (uint8_t)entries[i].value, 3u) :\n'
            '\t\t    (cam_profile->sensor == 3u ?\n'
            '\t\t    od_i2c_write_bytes(GPIO_CCI0_M0_SDA, GPIO_CCI0_M0_SCL, uw_slave_addr,\n'
            '\t\t    (uint8_t)entries[i].address, (uint8_t)entries[i].value, 0u, 2u) :\n'
            '\t\t    od_i2c_write_bytes(GPIO_SE9_I2C_SDA, GPIO_SE9_I2C_SCL, front_slave_addr,\n'
            '\t\t    (uint8_t)(entries[i].address >> 8), (uint8_t)entries[i].address,\n'
            '\t\t    (uint8_t)entries[i].value, 3u));\n'
            '\t\tif (cam_profile->sensor == 3u && entries[i].address == 0x20u && entries[i].value == 0x0eu) {\n'
            '\t\t\t/* OV08D10 page-0 0x20=0x0e triggers SW reset and may drop the data ACK. */\n'
            '\t\t\tdelay_for_interval(5, NSEC_PER_MSEC);\n'
            '\t\t\tok = true;\n'
            '\t\t}',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '#define OVX8000_LENS_REST       512u',
            '#define OVX8000_LENS_REST       400u /* Ace 6 ktmMain_actuator initialCode 0x0190 */',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '#define OVX8000_LENS_STEP       32u\n'
            '#define OVX8000_LENS_STEP_US    10800u  /* GT9764V AAC3: 9.8 ms with 0x06=0x40, 0x07=7, plus 1 ms settling margin. */',
            '#define OVX8000_LENS_STEP       256u\n'
            '#define OVX8000_LENS_STEP_US    2000u   /* Ace 6 ktmMain_actuator closed-loop fast step 2 ms */',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\t\tif (!wide_bus_write(OVX8000_LENS_SLAVE, 0x03u, (uint8_t)(next >> 8), (uint8_t)next, 3u)) {',
            '\t\tuint16_t code16 = (uint16_t)((next & 0x3ffu) << 6u);\n'
            '\t\tif (!wide_bus_write(OVX8000_LENS_SLAVE, 0x00u, (uint8_t)(code16 >> 8), (uint8_t)(code16 & 0xffu), 3u)) {',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            'static void\n'
            'cam_native_lens_up(void)\n'
            '{\n'
            '\tstatic const uint8_t setup[][2] = { { 0x02u, 0x02u }, { 0x06u, 0x40u }, { 0x07u, 0x07u }, { 0x0bu, 0x03u } };\n'
            '\n'
            '\tif (!cam_native_is_ovx8000_m24(cam_profile)) {\n'
            '\t\treturn;\n'
            '\t}\n'
            '\tuint32_t found_control = cam_native_lens_read(0x02u, 1u);\n'
            '\tuint32_t found_position = cam_native_lens_read(0x03u, 2u);\n'
            '\tcam_native_lens_ready = true;\n'
            '\tfor (size_t i = 0; cam_native_lens_ready && i < sizeof(setup) / sizeof(setup[0]); i++) {\n'
            '\t\tcam_native_lens_ready = wide_bus_write(OVX8000_LENS_SLAVE, setup[i][0], setup[i][1], 0, 2u);\n'
            '\t}\n'
            '\tif (!cam_native_lens_ready) {\n'
            '\t\tsay("lens set-up failed\\n");\n'
            '\t\treturn;\n'
            '\t}\n'
            '\tcam_native_applied_focus = found_position == UINT32_MAX ? OVX8000_LENS_REST : (found_position & 0x3ffu);\n'
            '\tuint32_t control = cam_native_lens_read(0x02u, 1u);\n'
            '\tuint32_t position = cam_native_lens_read(0x03u, 2u);\n'
            '\tuint32_t mode = cam_native_lens_read(0x06u, 1u);\n'
            '\tuint32_t timing = cam_native_lens_read(0x07u, 1u);\n'
            '\tsay("lens: found control %#x position %#x; set up control %#x position %#x mode %#x timing %#x\\n",\n'
            '\t    found_control, found_position, control, position, mode, timing);\n'
            '\tcam_native_apply_focus(true);\n'
            '}\n'
            '\n'
            'static void\n'
            'cam_native_lens_down(void)\n'
            '{\n'
            '\tif (cam_native_lens_ready && cam_native_applied_focus != ANNIBALE_CAMERA_NO_FOCUS &&\n'
            '\t    cam_native_lens_walk(cam_native_applied_focus, OVX8000_LENS_REST)) {\n'
            '\t\tdelay_for_interval(OVX8000_LENS_STEP_US, NSEC_PER_USEC);\n'
            '\t}\n'
            '\tif (cam_native_lens_ready && wide_bus_write(OVX8000_LENS_SLAVE, 0x02u, 0x01u, 0, 2u)) {\n'
            '\t\tdelay_for_interval(200, NSEC_PER_USEC);\n'
            '\t}\n'
            '\tcam_native_lens_ready = false;\n'
            '\tcam_native_applied_focus = ANNIBALE_CAMERA_NO_FOCUS;\n'
            '}',
            'static void\n'
            'cam_native_lens_up(void)\n'
            '{\n'
            '\tif (!cam_native_is_ovx8000_m24(cam_profile)) {\n'
            '\t\treturn;\n'
            '\t}\n'
            '\t/* Ace 6 ktmMain_actuator (0x0c on CCI0 M1): reg 0x02=0x00 Active (wait 10 ms), reg 0x00=(pos<<6). */\n'
            '\tuint32_t found_control = cam_native_lens_read(0x02u, 1u);\n'
            '\tuint32_t found_position = cam_native_lens_read(0x00u, 2u);\n'
            '\tcam_native_lens_ready = wide_bus_write(OVX8000_LENS_SLAVE, 0x02u, 0x00u, 0u, 2u);\n'
            '\tif (!cam_native_lens_ready) {\n'
            '\t\tsay("lens: ktmMain 0x0c active write failed (bus=%u)\\n", wide_bus_mode);\n'
            '\t\treturn;\n'
            '\t}\n'
            '\tdelay_for_interval(10, NSEC_PER_MSEC);\n'
            '\tcam_native_applied_focus = found_position == UINT32_MAX ? OVX8000_LENS_REST : ((found_position >> 6u) & 0x3ffu);\n'
            '\tuint32_t control = cam_native_lens_read(0x02u, 1u);\n'
            '\tuint32_t position = cam_native_lens_read(0x00u, 2u);\n'
            '\tsay("lens: ktmMain 0x0c found ctrl=%#x pos=%#x; active ctrl=%#x pos=%#x (bus=%u)\\n",\n'
            '\t    found_control, found_position, control, position, wide_bus_mode);\n'
            '\tcam_native_apply_focus(true);\n'
            '\textern void annibale_ois_set(bool on);\n'
            '\tannibale_ois_set(true);\n'
            '}\n'
            '\n'
            'static void\n'
            'cam_native_lens_down(void)\n'
            '{\n'
            '\textern void annibale_ois_set(bool on);\n'
            '\tannibale_ois_set(false);\n'
            '\tif (cam_native_lens_ready && cam_native_applied_focus != ANNIBALE_CAMERA_NO_FOCUS &&\n'
            '\t    cam_native_lens_walk(cam_native_applied_focus, OVX8000_LENS_REST)) {\n'
            '\t\tdelay_for_interval(OVX8000_LENS_STEP_US, NSEC_PER_USEC);\n'
            '\t}\n'
            '\tif (cam_native_lens_ready && wide_bus_write(OVX8000_LENS_SLAVE, 0x02u, 0x40u, 0u, 2u)) {\n'
            '\t\tdelay_for_interval(1, NSEC_PER_MSEC);\n'
            '\t}\n'
            '\tcam_native_lens_ready = false;\n'
            '\tcam_native_applied_focus = ANNIBALE_CAMERA_NO_FOCUS;\n'
            '}',
        )
        (bsd_dir / 'annibale_camera_clock.inc').write_text(cam_clk_src)

        cam_phy_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_phy.inc').read_text()
        cam_phy_src = resident.one(
            cam_phy_src,
            'static vm_offset_t cam_phy3_base, cam_phy4_base;',
            'static vm_offset_t cam_phy1_base, cam_phy3_base, cam_phy4_base;',
        )
        cam_phy_src = resident.one(
            cam_phy_src,
            '\tbool cphy = cam_profile->sensor == 1u;\n'
            '\tvm_offset_t *mapping = cphy ? &cam_phy3_base : &cam_phy4_base;\n'
            '\tif (*mapping == 0) {\n'
            '\t\t*mapping = ml_io_map(cphy ? CSIPHY3_PHYS : CSIPHY4_PHYS,\n'
            '\t\t    cphy ? CSIPHY3_SIZE : CSIPHY4_SIZE);\n'
            '\t}',
            '\tbool cphy = cam_profile->sensor == 1u;\n'
            '\tbool uw = cam_profile->sensor == 3u;\n'
            '\tvm_offset_t *mapping = cphy ? &cam_phy3_base : (uw ? &cam_phy1_base : &cam_phy4_base);\n'
            '\tif (*mapping == 0) {\n'
            '\t\t*mapping = ml_io_map(cphy ? CSIPHY3_PHYS : (uw ? CSIPHY1_PHYS : CSIPHY4_PHYS),\n'
            '\t\t    cphy ? CSIPHY3_SIZE : (uw ? CSIPHY1_SIZE : CSIPHY4_SIZE));\n'
            '\t}',
        )
        cam_phy_src = resident.one(
            cam_phy_src,
            '\tif (!annibale_rpmh_regulator(cphy ? "ldof1" : "ldoi3", 880u, true, ANNIBALE_RPMH_MODE_HPM)) {',
            '\tif (!annibale_rpmh_regulator((cphy || uw) ? "ldof1" : "ldoi3", 880u, true, ANNIBALE_RPMH_MODE_HPM)) {',
        )
        cam_phy_src = resident.one(
            cam_phy_src,
            '\tbool cphy = cam_profile != NULL && cam_profile->sensor == 1u;\n'
            '\tvm_offset_t base = cphy ? cam_phy3_base : cam_phy4_base;',
            '\tbool cphy = cam_profile != NULL && cam_profile->sensor == 1u;\n'
            '\tbool uw = cam_profile != NULL && cam_profile->sensor == 3u;\n'
            '\tvm_offset_t base = cphy ? cam_phy3_base : (uw ? cam_phy1_base : cam_phy4_base);',
        )
        cam_phy_src = resident.one(
            cam_phy_src,
            '\t\tif (!annibale_rpmh_regulator(cphy ? "ldof1" : "ldoi3", 880u, false, ANNIBALE_RPMH_MODE_NONE)) {',
            '\t\tif (!annibale_rpmh_regulator((cphy || uw) ? "ldof1" : "ldoi3", 880u, false, ANNIBALE_RPMH_MODE_NONE)) {',
        )
        cam_phy_src = resident.one(
            cam_phy_src,
            '\t/* Native START enables lanes after REFGEN, then programs common and lane tables. */\n'
            '\treg_wr(base, 0x1014u, cphy ? 0x2au : 0xd5u);',
            '\t/* Native START enables lanes after REFGEN, then programs common and lane tables. */\n'
            '\tuint32_t lane_mask = cphy ? 0x2au : (uw ? 0x85u : 0xd5u);\n'
            '\treg_wr(base, 0x1014u, lane_mask);',
        )
        cam_phy_src = resident.one(
            cam_phy_src,
            '\tcam_native_phy_configured = reg_rd(base, 0x1014u) == (cphy ? 0x2au : 0xd5u) &&',
            '\tcam_native_phy_configured = reg_rd(base, 0x1014u) == lane_mask &&',
        )
        (bsd_dir / 'annibale_camera_phy.inc').write_text(cam_phy_src)

        cam_nat_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_native.inc').read_text()
        cam_nat_src = resident.one(
            cam_nat_src,
            'static bool\n'
            'cam_native_back_mode24(void)\n'
            '{\n'
            '\treturn cam_hw_mmio != 0 && wide_chip_id == WIDE_SENSOR_ID_EXPECTED &&\n'
            '\t       cached_csid_ver == 0x30000004u && cached_ife_ver == 0x20050000u;\n'
            '}',
            'static bool\n'
            'cam_native_back_mode24(void)\n'
            '{\n'
            '\treturn cam_hw_mmio != 0 && wide_chip_id == WIDE_SENSOR_ID_EXPECTED &&\n'
            '\t       cached_csid_ver == 0x30000004u && cached_ife_ver == 0x20050000u;\n'
            '}\n\n'
            'static bool\n'
            'cam_native_uw_mode2(void)\n'
            '{\n'
            '\treturn cam_hw_mmio != 0 && uw_chip_id == UW_SENSOR_ID_EXPECTED &&\n'
            '\t       cached_csid_ver == 0x30000004u && cached_ife_ver == 0x20050000u;\n'
            '}',
        )
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tbool back = cam_profile->sensor == 1u;\n'
            '\tif (back ? !cam_native_back_mode24() : !cam_native_front_mode4()) {\n'
            '\t\treturn ENXIO;\n'
            '\t}',
            '\tbool back = cam_profile->sensor == 1u;\n'
            '\tbool uw = cam_profile->sensor == 3u;\n'
            '\tif (back ? !cam_native_back_mode24() : (uw ? !cam_native_uw_mode2() : !cam_native_front_mode4())) {\n'
            '\t\treturn ENXIO;\n'
            '\t}',
        )
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tbool identified = back ?\n'
            '\t    (wide_bus_mode == 1u ? cci0_m1_read16(wide_slave_addr, WIDE_SENSOR_ID_REG, &id) :\n'
            '\t    (wide_bus_mode == 2u && od_i2c_read16_reg16(GPIO_CCI0_M1_SDA, GPIO_CCI0_M1_SCL,\n'
            '\t    wide_slave_addr, WIDE_SENSOR_ID_REG, &id))) :\n'
            '\t    od_i2c_read16_reg16(GPIO_SE9_I2C_SDA, GPIO_SE9_I2C_SCL,\n'
            '\t    front_slave_addr, FRONT_SENSOR_ID_REG, &id);\n'
            '\tif (!identified || id != (back ? WIDE_SENSOR_ID_EXPECTED : FRONT_SENSOR_ID_EXPECTED)) {',
            '\tbool identified = back ?\n'
            '\t    (wide_bus_mode == 1u ? cci0_m1_read16(wide_slave_addr, WIDE_SENSOR_ID_REG, &id) :\n'
            '\t    (wide_bus_mode == 2u && od_i2c_read16_reg16(GPIO_CCI0_M1_SDA, GPIO_CCI0_M1_SCL,\n'
            '\t    wide_slave_addr, WIDE_SENSOR_ID_REG, &id))) :\n'
            '\t    (uw ? uw_probe_id(&id) :\n'
            '\t    od_i2c_read16_reg16(GPIO_SE9_I2C_SDA, GPIO_SE9_I2C_SCL,\n'
            '\t    front_slave_addr, FRONT_SENSOR_ID_REG, &id));\n'
            '\tif (!identified || id != (back ? WIDE_SENSOR_ID_EXPECTED : (uw ? UW_SENSOR_ID_EXPECTED : FRONT_SENSOR_ID_EXPECTED))) {',
        )
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tuint32_t receive = (cam_profile->lane_count - 1u) | (cam_profile->lane_assign << 4) |\n'
            '\t    ((back ? 4u : 5u) << 20) | (back ? 1u << 24 : 0);',
            '\tbool uw = cam_profile->sensor == 3u;\n'
            '\tuint32_t receive = (cam_profile->lane_count - 1u) | (cam_profile->lane_assign << 4) |\n'
            '\t    ((back ? 6u : (uw ? 2u : 5u)) << 20) | (back ? 1u << 24 : 0); /* Ace 6: CSIPHY5=6, CSIPHY1=2, CSIPHY4=5 */',
        )
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tif (!cam_native_clocks_up() || !cam_native_phy_up()) {\n'
            '\t\treturn EIO;\n'
            '\t}\n'
            '\tif (cam_native_initialized) {\n'
            '\t\treturn 0;\n'
            '\t}\n'
            '\tcam_native_sensor_powered = true;\n'
            '\t/* Open\'s identity probe is powered down before applying the module\'s sequence. */\n'
            '\tcam_native_lens_down();\n'
            '\tif (!cam_native_sensor_power(false) || !cam_native_sensor_power(true)) {\n'
            '\t\treturn EIO;\n'
            '\t}',
            '\tif (!cam_native_clocks_up()) {\n'
            '\t\tsay("prepare failed: cam_native_clocks_up (crm_failed=%u rcg=%u br=%u)\\n",\n'
            '\t\t    cam_crm_failed ? 1u : 0u, cam_native_rcg_changes, cam_native_branch_changes);\n'
            '\t\treturn EIO;\n'
            '\t}\n'
            '\tif (!cam_native_phy_up()) {\n'
            '\t\tsay("prepare failed: cam_native_phy_up (supplies=%#x)\\n", cam_native_phy_supplies);\n'
            '\t\treturn EIO;\n'
            '\t}\n'
            '\tif (cam_native_initialized) {\n'
            '\t\treturn 0;\n'
            '\t}\n'
            '\tcam_native_sensor_powered = true;\n'
            '\t/* Open\'s identity probe is powered down before applying the module\'s sequence. */\n'
            '\tcam_native_lens_down();\n'
            '\tif (!cam_native_sensor_power(false)) {\n'
            '\t\tsay("prepare failed: cam_native_sensor_power(false)\\n");\n'
            '\t\treturn EIO;\n'
            '\t}\n'
            '\tif (!cam_native_sensor_power(true)) {\n'
            '\t\tsay("prepare failed: cam_native_sensor_power(true)\\n");\n'
            '\t\treturn EIO;\n'
            '\t}',
        )
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tif (!cam_native_register_table(0u, cam_profile->init_count) ||\n'
            '\t    !cam_native_register_table(1u, cam_profile->mode_count)) {\n'
            '\t\treturn EIO;\n'
            '\t}',
            '\tif (!cam_native_register_table(0u, cam_profile->init_count)) {\n'
            '\t\tsay("prepare failed: init register table\\n");\n'
            '\t\treturn EIO;\n'
            '\t}\n'
            '\tif (!cam_native_register_table(1u, cam_profile->mode_count)) {\n'
            '\t\tsay("prepare failed: mode register table\\n");\n'
            '\t\treturn EIO;\n'
            '\t}',
        )
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tcam_native_eeprom_load();\n'
            '\tcam_native_lens_up();',
            '\t/* Ace 6: load ktmMain_eeprom (0x50) for PDAF and enable ktmMain_actuator (0x0c) closed-loop AF. */\n'
            '\tcam_native_eeprom_load();\n'
            '\tcam_native_lens_up();',
        )
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tcam_diag_capture_failure(cam_native_sof_ms, cam_native_overflow_ms,\n'
            '\t    (uint32_t)((mach_absolute_time() - began) / 24000u));',
            '\tcam_diag_capture_failure(cam_native_sof_ms, cam_native_overflow_ms,\n'
            '\t    (uint32_t)((mach_absolute_time() - began) / 24000u));\n'
            '\tif (cam_profile != NULL && cam_profile->sensor == 3u) {\n'
            '\t\tuint16_t r2021 = 0, ra0a1 = 0;\n'
            '\t\t(void)od_i2c_write_bytes(GPIO_CCI0_M0_SDA, GPIO_CCI0_M0_SCL, uw_slave_addr, 0xfdu, 0x00u, 0u, 2u);\n'
            '\t\tbool ok20 = od_i2c_read16_reg8(GPIO_CCI0_M0_SDA, GPIO_CCI0_M0_SCL, uw_slave_addr, 0x20u, &r2021);\n'
            '\t\tbool oka0 = od_i2c_read16_reg8(GPIO_CCI0_M0_SDA, GPIO_CCI0_M0_SCL, uw_slave_addr, 0xa0u, &ra0a1);\n'
            '\t\tsay("uw_diag: mclk0=%#x phy1_t=%#x phy1_rx=%#x rx_cfg0=%#x\\n",\n'
            '\t\t    mclkcc_base ? reg_rd(mclkcc_base, MCLKCC_MCLK0_CBCR) : 0u,\n'
            '\t\t    camcc_base ? reg_rd(camcc_base, CAMCC_PHY1_TIMER_CBCR) : 0u,\n'
            '\t\t    camcc_base ? reg_rd(camcc_base, CAMCC_PHY1_RX_CBCR) : 0u,\n'
            '\t\t    csid_lite_base ? reg_rd(csid_lite_base, CAM980_RX_CFG0) : 0u);\n'
            '\t\tsay("uw_diag: phy1 1000=%#x 1014=%#x 1058=%#x 105c=%#x 1060=%#x 1184=%#x ov08d10 20/21=%#x(%u) a0/a1=%#x(%u)\\n",\n'
            '\t\t    cam_phy1_base ? reg_rd(cam_phy1_base, 0x1000u) : 0u,\n'
            '\t\t    cam_phy1_base ? reg_rd(cam_phy1_base, 0x1014u) : 0u,\n'
            '\t\t    cam_phy1_base ? reg_rd(cam_phy1_base, 0x1058u) : 0u,\n'
            '\t\t    cam_phy1_base ? reg_rd(cam_phy1_base, 0x105cu) : 0u,\n'
            '\t\t    cam_phy1_base ? reg_rd(cam_phy1_base, 0x1060u) : 0u,\n'
            '\t\t    cam_phy1_base ? reg_rd(cam_phy1_base, 0x1184u) : 0u,\n'
            '\t\t    r2021, ok20 ? 1u : 0u, ra0a1, oka0 ? 1u : 0u);\n'
            '\t}',
        )
        (bsd_dir / 'annibale_camera_native.inc').write_text(cam_nat_src)

        cam_orig, cam_cwd, cam_args = launchd._recipe(db, cc, cam_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        cam_cmd = list(cam_args)
        cam_cmd[cam_cmd.index(cam_orig)] = str(bsd_dir / 'annibale_camera.c')
        cam_cmd[cam_cmd.index('-o') + 1] = str(out / 'annibale_camera.o')
        cam_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / cam_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(cam_cmd, cam_cwd, env, out / 'annibale_camera.o.log')
        old_cam = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_camera.o')
        e.require(lines.count(old_cam) == 1, 'legacy annibale_camera.o missing from kernel')
        lines[lines.index(old_cam)] = str(out / 'annibale_camera.o')

        # Ace 6 SN28Z729 battery gauge (GPIO66/67): add t_BUF turnaround + NACK retry, fix log tag, and call annibale_modem_init()
        bat_rel = Path('bsd/dev/annibale/annibale_battery.c')
        bat_src = (witness.SOURCE / bat_rel).read_text()
        (bsd_dir / 'annibale_battery_trace.inc').write_text(
            (witness.SOURCE / 'bsd/dev/annibale/annibale_battery_trace.inc').read_text()
        )
        bat_src = resident.one(
            bat_src,
            'extern vm_offset_t ml_io_map(vm_offset_t, vm_size_t);',
            'extern vm_offset_t ml_io_map(vm_offset_t, vm_size_t);\n'
            'extern boolean_t ml_set_interrupts_enabled(boolean_t enable);\n'
            'extern bool plq110_board_profile(void);\n'
            '/* Ace 6 Qualcomm standard qcom_battmgr (24B pmic_glink owner 0x800a) state */\n'
            'struct plq_bm_req {\n'
            '\tuint32_t owner;\n'
            '\tuint32_t type;\n'
            '\tuint32_t opcode;\n'
            '\tuint32_t batt_id;\n'
            '\tuint32_t prop_id;\n'
            '\tuint32_t value;\n'
            '};\n'
            'static struct {\n'
            '\tbool     notify_sent;\n'
            '\tuint32_t rx_logs;\n'
            '\tint32_t  usb_online, vbus_uv, ibus_ua, icl_ua, usb_type, batt_status;\n'
            '\tuint64_t usb_online_at, vbus_at, ibus_at, icl_at, usb_type_at, batt_status_at;\n'
            '\tuint32_t applied_icl_ua, applied_fcc_ua, applied_hv_mv;\n'
            '\tint32_t  temp_c100;\n'
            '\tuint32_t cell_mv;\n'
            '\tuint32_t set_icl_rc;\n'
            '} plq_bm;\n'
            '/* Ace 6 (PLQ110) stock DT oplus,comm / oplus,wired JEITA table (silicon_1 2S cell) */\n'
            'static uint32_t\n'
            'plq_jeita_fcc_ma(int32_t temp_c100, uint32_t cell_mv)\n'
            '{\n'
            '\tstatic const int16_t thr_c10[8] = { -100, 0, 50, 120, 160, 350, 450, 530 };\n'
            '\tstatic const uint16_t fcc_hv[9] = { 0, 521, 1042, 1563, 2200, 2200, 2200, 1000, 0 };\n'
            '\tstatic const uint16_t fv_mv[9]  = { 4530, 4530, 4530, 4530, 4530, 4530, 4510, 4130, 4130 };\n'
            '\tint32_t t10 = temp_c100 / 10;\n'
            '\tunsigned band = 0;\n'
            '\twhile (band < 8u && t10 >= thr_c10[band]) {\n'
            '\t\tband++;\n'
            '\t}\n'
            '\tif (cell_mv >= 4600u || (fv_mv[band] <= 4200u && cell_mv >= fv_mv[band])) {\n'
            '\t\treturn 0u;\n'
            '\t}\n'
            '\treturn fcc_hv[band];\n'
            '}\n',
        )
        bat_src = resident.one(
            bat_src,
            '\tprintf("battery: BQ27Z561 on GPIO52/53, address %#x; reading standard commands\\n", GAUGE_ADDRESS);\n\tpins = ml_io_map(0x0f134000UL, 0x2000);',
            '\tprintf("battery: SN28Z729 on GPIO66/67, address %#x; reading standard commands\\n", GAUGE_ADDRESS);\n\tpins = ml_io_map(0x0f142000UL, 0x2000);',
        )
        bat_src = resident.one(
            bat_src,
            '\tbzero(pmic_glink_state.mca, sizeof(pmic_glink_state.mca));',
            '\tbzero(pmic_glink_state.mca, sizeof(pmic_glink_state.mca));\n\tbzero(&plq_bm, sizeof(plq_bm));',
        )
        bat_src = resident.one(
            bat_src,
            '\tif (len >= sizeof(header)) {\n\t\tuint32_t type = header[1];',
            '\tif (plq110_board_profile() && len >= 24 && header[1] == BATTMGR_TYPE_REQ) {\n'
            '\t\tuint32_t op = header[2], prop = header[3], rc = header[5];\n'
            '\t\tint32_t val = (int32_t)header[4];\n'
            '\t\tif (plq_bm.rx_logs < 24u || op == 0x31u || op == 0x33u || rc != 0) {\n'
            '\t\t\tif (plq_bm.rx_logs < 40u || rc != 0) {\n'
            '\t\t\t\tplq_bm.rx_logs++;\n'
            '\t\t\t\tprintf("battery: qcom_battmgr rx op=%#x prop=%u val=%d rc=%u\\n", op, prop, val, rc);\n'
            '\t\t\t}\n'
            '\t\t}\n'
            '\t\tif (rc == 0) {\n'
            '\t\t\tif (op == 0x32u /* BC_USB_STATUS_GET */) {\n'
            '\t\t\t\tif (prop == 0u) { plq_bm.usb_online = val; plq_bm.usb_online_at = now; }\n'
            '\t\t\t\telse if (prop == 1u) {\n'
            '\t\t\t\t\tplq_bm.vbus_uv = val; plq_bm.vbus_at = now;\n'
            '\t\t\t\t\tpmic_glink_state.mca[MCA_VBUS].value = val;\n'
            '\t\t\t\t\tpmic_glink_state.mca[MCA_VBUS].result = 0;\n'
            '\t\t\t\t\tpmic_glink_state.mca[MCA_VBUS].at = now;\n'
            '\t\t\t\t}\n'
            '\t\t\t\telse if (prop == 3u) { plq_bm.ibus_ua = val; plq_bm.ibus_at = now; }\n'
            '\t\t\t\telse if (prop == 5u) { plq_bm.icl_ua = val; plq_bm.icl_at = now; }\n'
            '\t\t\t\telse if (prop == 7u) { plq_bm.usb_type = val; plq_bm.usb_type_at = now; }\n'
            '\t\t\t} else if (op == 0x30u /* BC_BATTERY_STATUS_GET */) {\n'
            '\t\t\t\tif (prop == 0u) { plq_bm.batt_status = val; plq_bm.batt_status_at = now; }\n'
            '\t\t\t} else if (op == 0x33u /* BC_USB_STATUS_SET */) {\n'
            '\t\t\t\tplq_bm.set_icl_rc = rc;\n'
            '\t\t\t}\n'
            '\t\t} else if (op == 0x33u) {\n'
            '\t\t\tplq_bm.set_icl_rc = rc;\n'
            '\t\t}\n'
            '\t\tlck_mtx_unlock(&pmic_glink_lock);\n'
            '\t\treturn;\n'
            '\t}\n'
            '\tif (len >= sizeof(header)) {\n\t\tuint32_t type = header[1];',
        )
        bat_src = resident.one(
            bat_src,
            'static void\npmic_glink_poll_and_control(const struct charge_limits *limits)\n{\n\tstatic uint32_t poll_tick = 0;\n\tbool voltage = false, changed = false;\n\n\tlck_mtx_lock(&pmic_glink_lock);',
            'static void\nplq_bm_send(int (*tx_fn)(const void *, uint32_t), uint32_t opcode, uint32_t prop_id, uint32_t value)\n{\n'
            '\tstruct plq_bm_req req = { BATTMGR_OWNER, BATTMGR_TYPE_REQ, opcode, 0u, prop_id, value };\n'
            '\tif (tx_fn(&req, sizeof(req)) != 0) {\n'
            '\t\ttrace_refused++;\n'
            '\t}\n'
            '}\n\n'
            'static void\npmic_glink_poll_and_control(const struct charge_limits *limits)\n{\n'
            '\tstatic uint32_t poll_tick = 0;\n'
            '\tbool voltage = false, changed = false;\n'
            '\tif (plq110_board_profile()) {\n'
            '\t\tint (*tx_fn)(const void *, uint32_t) = NULL;\n'
            '\t\tbool need_notify = false, online = false;\n'
            '\t\tint32_t utype = 0, vbus = 0;\n'
            '\t\tuint32_t prev_icl = 0;\n'
            '\t\tlck_mtx_lock(&pmic_glink_lock);\n'
            '\t\ttx_fn = pmic_glink_state.tx_fn;\n'
            '\t\tif (tx_fn != NULL) {\n'
            '\t\t\tneed_notify = !plq_bm.notify_sent;\n'
            '\t\t\tplq_bm.notify_sent = true;\n'
            '\t\t\tonline = (plq_bm.usb_online_at != 0 && plq_bm.usb_online > 0) ||\n'
            '\t\t\t    (plq_bm.vbus_at != 0 && plq_bm.vbus_uv > VBUS_PRESENT_UV);\n'
            '\t\t\tutype = plq_bm.usb_type;\n'
            '\t\t\tvbus = plq_bm.vbus_uv;\n'
            '\t\t\tprev_icl = plq_bm.applied_icl_ua;\n'
            '\t\t}\n'
            '\t\tlck_mtx_unlock(&pmic_glink_lock);\n'
            '\t\tif (tx_fn == NULL) {\n'
            '\t\t\treturn;\n'
            '\t\t}\n'
            '\t\tpoll_tick++;\n'
            '\t\tif (need_notify) {\n'
            '\t\t\tuint32_t nmsg[7] = { BATTMGR_OWNER, BATTMGR_TYPE_NOTIFY, 0x04u, 0u, 0u, 0u, 0u };\n'
            '\t\t\t(void)tx_fn(nmsg, sizeof(nmsg));\n'
            '\t\t}\n'
            '\t\t/* Safe Ace 6 DT JEITA + standard USB/PD/QC control via BC_USB_STATUS_SET (0x33) & BC_BATTERY_STATUS_SET (0x31) */\n'
            '\t\tif (limits != NULL && online) {\n'
            '\t\t\tuint32_t jeita_fcc = plq_jeita_fcc_ma(plq_bm.temp_c100, plq_bm.cell_mv);\n'
            '\t\t\tbool allow_chg = (jeita_fcc > 0u);\n'
            '\t\t\tuint32_t target_ua = !allow_chg ? 100000u : (utype == 0 ? 1000000u : 2000000u);\n'
            '\t\t\tuint32_t fcc_ma = !allow_chg ? 0u : (utype == 0 && jeita_fcc > 1000u ? 1000u : jeita_fcc);\n'
            '\t\t\tuint32_t target_fcc_ua = fcc_ma * 1000u;\n'
            '\t\t\tuint32_t chg_en = allow_chg ? 1u : 0u;\n'
            '\t\t\tbool is_pd = (utype == 10 || utype == 11);\n'
            '\t\t\tbool is_qc = (utype >= 5 && utype <= 7);\n'
            '\t\t\tuint32_t target_hv_mv = (allow_chg && jeita_fcc >= 2200u && (is_pd || is_qc)) ? 9000u : 5000u;\n'
            '\t\t\tif (target_ua != prev_icl || target_fcc_ua != plq_bm.applied_fcc_ua ||\n'
            '\t\t\t    target_hv_mv != plq_bm.applied_hv_mv || (poll_tick % 4u) == 1u) {\n'
            '\t\t\t\tif (is_pd && (target_hv_mv != plq_bm.applied_hv_mv || (poll_tick % 4u) == 1u)) {\n'
            '\t\t\t\t\tplq_bm_send(tx_fn, 0x31u, 25u, target_hv_mv); /* BATT_PD_CONFIG (5000/9000 mV) */\n'
            '\t\t\t\t} else if (is_qc && (target_hv_mv != plq_bm.applied_hv_mv || (poll_tick % 4u) == 1u)) {\n'
            '\t\t\t\t\tplq_bm_send(tx_fn, 0x31u, 26u, target_hv_mv); /* BATT_QC_CONFIG (5000/9000 mV) */\n'
            '\t\t\t\t}\n'
            '\t\t\t\tplq_bm_send(tx_fn, 0x33u, 5u, target_ua);      /* USB_INPUT_CURR_LIMIT (uA) */\n'
            '\t\t\t\tplq_bm_send(tx_fn, 0x31u, 10u, target_fcc_ua); /* BATT_CHG_CTRL_LIM / FCC (uA) */\n'
            '\t\t\t\tplq_bm_send(tx_fn, 0x31u, 24u, chg_en);        /* BATT_CHG_EN (1=enable, 0=suspend) */\n'
            '\t\t\t\tif (target_ua != prev_icl || target_fcc_ua != plq_bm.applied_fcc_ua || target_hv_mv != plq_bm.applied_hv_mv) {\n'
            '\t\t\t\t\tlck_mtx_lock(&pmic_glink_lock);\n'
            '\t\t\t\t\tplq_bm.applied_icl_ua = target_ua;\n'
            '\t\t\t\t\tplq_bm.applied_fcc_ua = target_fcc_ua;\n'
            '\t\t\t\t\tplq_bm.applied_hv_mv = target_hv_mv;\n'
            '\t\t\t\t\tlck_mtx_unlock(&pmic_glink_lock);\n'
            '\t\t\t\t\tprintf("battery: qcom_battmgr set ICL=%u mA FCC=%u mA HV=%u mV EN=%u (type=%d vbus=%d mV T=%d.%02dC)\\n",\n'
            '\t\t\t\t\t    target_ua / 1000u, target_fcc_ua / 1000u, target_hv_mv, chg_en, utype, vbus / 1000,\n'
            '\t\t\t\t\t    plq_bm.temp_c100 / 100, (plq_bm.temp_c100 < 0 ? -plq_bm.temp_c100 : plq_bm.temp_c100) % 100);\n'
            '\t\t\t\t}\n'
            '\t\t\t}\n'
            '\t\t} else if (!online && (prev_icl != 0 || plq_bm.applied_hv_mv != 0)) {\n'
            '\t\t\tlck_mtx_lock(&pmic_glink_lock);\n'
            '\t\t\tplq_bm.applied_icl_ua = 0;\n'
            '\t\t\tplq_bm.applied_fcc_ua = 0;\n'
            '\t\t\tplq_bm.applied_hv_mv = 0;\n'
            '\t\t\tlck_mtx_unlock(&pmic_glink_lock);\n'
            '\t\t}\n'
            '\t\t/* Poll standard USB & battery status (VBUS last so mca_since(MCA_VBUS) sees it fresh) */\n'
            '\t\tplq_bm_send(tx_fn, 0x30u, 0u, 0u); /* BATT_STATUS */\n'
            '\t\tplq_bm_send(tx_fn, 0x32u, 7u, 0u); /* USB_ADAP_TYPE */\n'
            '\t\tplq_bm_send(tx_fn, 0x32u, 5u, 0u); /* USB_INPUT_CURR_LIMIT */\n'
            '\t\tplq_bm_send(tx_fn, 0x32u, 3u, 0u); /* USB_CURR_NOW */\n'
            '\t\tplq_bm_send(tx_fn, 0x32u, 0u, 0u); /* USB_ONLINE */\n'
            '\t\tplq_bm_send(tx_fn, 0x32u, 1u, 0u); /* USB_VOLT_NOW */\n'
            '\t\treturn;\n'
            '\t}\n\n\tlck_mtx_lock(&pmic_glink_lock);',
        )
        bat_src = resident.one(
            bat_src,
            '\tDTEntry entry;\n'
            '\tconst void *property;\n'
            '\tunsigned size;\n'
            '\tif (pe_arm_get_soc_base_phys() != 0x400000 ||\n'
            '\t    SecureDTLookupEntry(NULL, "/arm-io/gic", &entry) != kSuccess ||\n'
            '\t    SecureDTGetProperty(entry, "reg", &property, &size) != kSuccess || size != 4 * sizeof(uint64_t)) { return; }\n'
            '\tconst uint64_t *reg = property;\n'
            '\tif (reg[0] != 0x15c00000 || reg[2] != 0x15c80000 || reg[3] != 0x200000) { return; }\n'
            '\tannibale_ipa_init();\n'
            '\tannibale_modem_init();',
            '\tif (!plq110_board_profile()) { return; }\n'
            '\tannibale_ipa_init();\n'
            '\tannibale_modem_init();',
        )
        bat_src = resident.one(
            bat_src,
            'static bool\n'
            'clock_high(void)\n'
            '{\n'
            '\tline(SCL, true);\n'
            '\t/* The gauge may stretch SCL for 40.08 ms during its own flash update. */\n'
            '\tfor (unsigned i = 0; i < 10000; i++) {\n'
            '\t\tif (rd(SCL, 4) & 1) { return true; }\n'
            '\t\tpause_bus();\n'
            '\t}\n'
            '\tbus_ok = false;\n'
            '\treturn false;\n'
            '}',
            'static bool\n'
            'clock_high(void)\n'
            '{\n'
            '\tline(SCL, true);\n'
            '\t/* Bound SCL stretch wait to ~2 ms while local interrupts are masked for atomic word reads. */\n'
            '\tfor (unsigned i = 0; i < 400; i++) {\n'
            '\t\tif (rd(SCL, 4) & 1) { return true; }\n'
            '\t\tpause_bus();\n'
            '\t}\n'
            '\tbus_ok = false;\n'
            '\treturn false;\n'
            '}',
        )
        bat_src = resident.one(
            bat_src,
            'static bool\n'
            'gauge_word(uint8_t reg, uint16_t *value)\n'
            '{\n'
            '\tif (!read_word(reg, value)) {\n'
            '\t\treturn false;\n'
            '\t}\n'
            '\tif (*value != 0xffff) {\n'
            '\t\treturn true;\n'
            '\t}\n'
            '\tgauge_ffff++;\n'
            '\treturn read_word(reg, value);\n'
            '}',
            'static bool\n'
            'gauge_word(uint8_t reg, uint16_t *value)\n'
            '{\n'
            '\t/* Ace 6 SN28Z729 requires ~100 us bus-free turnaround between commands; mask IRQs per word. */\n'
            '\tfor (unsigned attempt = 0; attempt < 3u; attempt++) {\n'
            '\t\tif (attempt > 0u) {\n'
            '\t\t\tdelay_for_interval(200, NSEC_PER_USEC);\n'
            '\t\t}\n'
            '\t\tboolean_t intr = ml_set_interrupts_enabled(FALSE);\n'
            '\t\tbool ok = read_word(reg, value);\n'
            '\t\tml_set_interrupts_enabled(intr);\n'
            '\t\tif (!ok) {\n'
            '\t\t\tcontinue;\n'
            '\t\t}\n'
            '\t\tdelay_for_interval(100, NSEC_PER_USEC);\n'
            '\t\tif (*value == 0xffffu && attempt < 2u) {\n'
            '\t\t\tgauge_ffff++;\n'
            '\t\t\tcontinue;\n'
            '\t\t}\n'
            '\t\treturn true;\n'
            '\t}\n'
            '\treturn false;\n'
            '}',
        )
        bat_src = resident.one(
            bat_src,
            '\tif (values[0] > 100 || values[1] < 2500 || values[1] > 5000 ||',
            '\tif (values[0] > 100 || values[1] < 2500 || values[1] > 9600 ||',
        )
        bat_src = resident.one(
            bat_src,
            '\tstate.voltage_uv = values[1] * 1000;',
            '\tuint32_t cell_mv = values[1] > 5000 ? (values[1] / 2) : values[1];\n\tstate.voltage_uv = cell_mv * 1000;',
        )
        bat_src = resident.one(
            bat_src,
            '\tcharge_limits_for(state.temperature_hundredths, (int32_t)values[1], type, pdo_ma, &latch, &limits);',
            '\tcharge_limits_for(state.temperature_hundredths, (int32_t)cell_mv, type, pdo_ma, &latch, &limits);\n'
            '\tplq_bm.temp_c100 = state.temperature_hundredths;\n'
            '\tplq_bm.cell_mv = cell_mv;',
        )
        bat_src = resident.one(
            bat_src,
            '\tif (!chgr_now && !mca_recent(MCA_CHG_STATUS, &chgr)) {\n\t\tchgr = -1;\n\t}',
            '\tif (!chgr_now && !mca_recent(MCA_CHG_STATUS, &chgr)) {\n'
            '\t\tchgr = -1;\n'
            '\t}\n'
            '\tif (plq110_board_profile()) {\n'
            '\t\tstatic uint32_t bm_log_cnt = 0;\n'
            '\t\tint32_t bm_on = 0, bm_v = 0, bm_i = 0, bm_icl = 0, bm_tp = 0, bm_bst = 0;\n'
            '\t\tbool bm_has_v = false, bm_has_on = false;\n'
            '\t\tlck_mtx_lock(&pmic_glink_lock);\n'
            '\t\tbm_has_on = (plq_bm.usb_online_at != 0);\n'
            '\t\tbm_has_v = (plq_bm.vbus_at != 0);\n'
            '\t\tbm_on = plq_bm.usb_online; bm_v = plq_bm.vbus_uv; bm_i = plq_bm.ibus_ua;\n'
            '\t\tbm_icl = plq_bm.icl_ua; bm_tp = plq_bm.usb_type; bm_bst = plq_bm.batt_status;\n'
            '\t\tlck_mtx_unlock(&pmic_glink_lock);\n'
            '\t\tif (bm_has_v && bm_v > VBUS_PRESENT_UV) {\n'
            '\t\t\tvbus_now = vbus_known = true;\n'
            '\t\t\tvbus_uv = bm_v;\n'
            '\t\t}\n'
            '\t\tif (chgr_mod.found) {\n'
            '\t\t\tuint8_t st1 = 0;\n'
            '\t\t\tif (spmi_read_reg(&chgr_mod, CHGR_STATUS_1, &st1)) {\n'
            '\t\t\t\tchgr = (int32_t)(st1 & CHGR_STATE_MASK);\n'
            '\t\t\t\tchgr_now = true;\n'
            '\t\t\t\tif (!bm_has_v && ((st1 & 0x80u) != 0 || (chgr >= CHGR_TRICKLE && chgr <= CHGR_TAPER))) {\n'
            '\t\t\t\t\tvbus_now = vbus_known = true;\n'
            '\t\t\t\t\tvbus_uv = 5000000;\n'
            '\t\t\t\t}\n'
            '\t\t\t}\n'
            '\t\t}\n'
            '\t\tif ((bm_has_on || bm_has_v) && (bm_log_cnt < 10u || (bm_log_cnt % 6u) == 0u)) {\n'
            '\t\t\tprintf("battery: qcom_battmgr online=%d type=%d vbus=%d mV ibus=%d mA icl=%d mA bst=%d chgr=%d\\n",\n'
            '\t\t\t    bm_on, bm_tp, bm_v / 1000, bm_i / 1000, bm_icl / 1000, bm_bst, chgr);\n'
            '\t\t}\n'
            '\t\tbm_log_cnt++;\n'
            '\t}',
        )
        bat_src = bat_src.replace('battery: BQ27Z561 ', 'battery: SN28Z729 ')
        (bsd_dir / 'annibale_battery.c').write_text(bat_src)
        bat_orig, bat_cwd, bat_args = launchd._recipe(db, cc, bat_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        bat_cmd = list(bat_args)
        bat_cmd[bat_cmd.index(bat_orig)] = str(bsd_dir / 'annibale_battery.c')
        bat_cmd[bat_cmd.index('-o') + 1] = str(out / 'annibale_battery.o')
        bat_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / bat_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(bat_cmd, bat_cwd, env, out / 'annibale_battery.o.log')
        old_bat = anchors['annibale_battery.o']
        e.require(lines.count(old_bat) == 1, 'legacy annibale_battery.o missing from kernel')
        lines[lines.index(old_bat)] = str(out / 'annibale_battery.o')

        # Ace 6 SM8750 modem: allow annibale_modem_init() on plq110_board_profile() and expose Oplus LUN 5 NVBK partitions to rmtfs
        mod_svc_rel = Path('bsd/dev/annibale/annibale_modem_svc.inc')
        mod_svc_src = (witness.SOURCE / mod_svc_rel).read_text()
        mod_svc_src = resident.one(
            mod_svc_src,
            '#define RMTFS_PART_COUNT                4u',
            '#define RMTFS_PART_COUNT                6u',
        )
        mod_svc_src = resident.one(
            mod_svc_src,
            '\t{ "/boot/modem_fsc", "modem_fsc", "fsc",      0x00100000u, NULL, false },\n};',
            '\t{ "/boot/modem_fsc",   "modem_fsc",    "fsc",            0x00100000u, NULL, false },\n'
            '\t{ "/oem/nvbk/static",  "nvbk_static",  "oplusstanvbk_a", 0x01400000u, NULL, false },\n'
            '\t{ "/oem/nvbk/dynamic", "nvbk_dynamic", "oplusdycnvbk",   0x01400000u, NULL, false },\n'
            '};',
        )
        (bsd_dir / 'annibale_modem_svc.inc').write_text(mod_svc_src)

        mod_rel = Path('bsd/dev/annibale/annibale_modem.c')
        mod_src = (witness.SOURCE / mod_rel).read_text()
        mod_src = resident.one(
            mod_src,
            '\tif (!annibale_platform_is_annibale() || modem_inited) {',
            '\textern bool plq110_board_profile(void);\n'
            '\tif ((!annibale_platform_is_annibale() && !plq110_board_profile()) || modem_inited) {',
        )
        (bsd_dir / 'annibale_modem.c').write_text(mod_src)
        mod_orig, mod_cwd, mod_args = launchd._recipe(db, cc, mod_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        mod_cmd = list(mod_args)
        mod_cmd[mod_cmd.index(mod_orig)] = str(bsd_dir / 'annibale_modem.c')
        mod_cmd[mod_cmd.index('-o') + 1] = str(out / 'annibale_modem.o')
        mod_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / mod_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(mod_cmd, mod_cwd, env, out / 'annibale_modem.o.log')
        old_mod = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_modem.o')
        e.require(lines.count(old_mod) == 1, 'legacy annibale_modem.o missing from kernel')
        lines[lines.index(old_mod)] = str(out / 'annibale_modem.o')

        # Ace 6 SM8750 IPA: allow annibale_ipa_init() on plq110_board_profile() (hardware & memory regions identical to K90)
        ipa_rel = Path('bsd/dev/annibale/annibale_ipa.c')
        ipa_src = (witness.SOURCE / ipa_rel).read_text()
        ipa_src = resident.one(
            ipa_src,
            '\tif (!annibale_platform_is_annibale() || ipa_inited) {',
            '\textern bool plq110_board_profile(void);\n'
            '\tif ((!annibale_platform_is_annibale() && !plq110_board_profile()) || ipa_inited) {',
        )
        (bsd_dir / 'annibale_ipa.c').write_text(ipa_src)
        ipa_orig, ipa_cwd, ipa_args = launchd._recipe(db, cc, ipa_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        ipa_cmd = list(ipa_args)
        ipa_cmd[ipa_cmd.index(ipa_orig)] = str(bsd_dir / 'annibale_ipa.c')
        ipa_cmd[ipa_cmd.index('-o') + 1] = str(out / 'annibale_ipa.o')
        ipa_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / ipa_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(ipa_cmd, ipa_cwd, env, out / 'annibale_ipa.o.log')
        old_ipa = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_ipa.o')
        e.require(lines.count(old_ipa) == 1, 'legacy annibale_ipa.o missing from kernel')
        lines[lines.index(old_ipa)] = str(out / 'annibale_ipa.o')

        # Ace 6 SSC ALS: subscribe to front wise_rgb + rear ambient_light_rear (6 SUIDs + retry)
        sns_rel = Path('bsd/dev/annibale/annibale_sensors.c')
        (bsd_dir / 'annibale_sensors.c').write_text((witness.SOURCE / sns_rel).read_text())
        sns_ssc_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_sensors_ssc.inc').read_text()
        sns_ssc_src = resident.one(
            sns_ssc_src,
            'static bool ssc_need_suid_lookup, ssc_als_sub_pending, ssc_prox_sub_pending, ssc_accel_sub_pending;\n'
            'static uint16_t ssc_txn_id;\n'
            'static struct ssc_suid ssc_als_suid, ssc_prox_suid, ssc_accel_suid;\n'
            'static uint32_t ssc_resp_logs, ssc_als_logs, ssc_prox_logs, ssc_ind_count, ssc_rx_diag_logs;',
            'static bool ssc_need_suid_lookup, ssc_als_sub_pending, ssc_prox_sub_pending, ssc_accel_sub_pending;\n'
            'static bool ssc_wise_sub_pending;\n'
            'static uint16_t ssc_txn_id;\n'
            'static struct ssc_suid ssc_als_suid, ssc_prox_suid, ssc_accel_suid, ssc_wise_suid, ssc_ois_suid;\n'
            'static struct annibale_qrtr_port *ssc_ois_port;\n'
            'static uint32_t ssc_ois_resp_logs, ssc_ois_ind_logs;\n'
            'static uint32_t ssc_resp_logs, ssc_als_logs, ssc_prox_logs, ssc_ind_count, ssc_rx_diag_logs;\n'
            'static uint32_t ssc_wise_logs, ssc_rear_lux, ssc_front_lux, ssc_retry_ticks;',
        )
        sns_ssc_src = resident.one(
            sns_ssc_src,
            '\tif (strcmp(dtype, "ambient_light") == 0 && !ssc_als_suid.valid) {\n'
            '\t\tssc_als_suid = first;\n'
            '\t\tssc_als_sub_pending = true;\n'
            '\t} else if (strcmp(dtype, "proximity") == 0 && !ssc_prox_suid.valid) {',
            '\tif ((strcmp(dtype, "ambient_light") == 0 || strcmp(dtype, "ambient_light_rear") == 0) &&\n'
            '\t    !ssc_als_suid.valid) {\n'
            '\t\tssc_als_suid = first;\n'
            '\t\tssc_als_sub_pending = true;\n'
            '\t} else if (strcmp(dtype, "wise_rgb") == 0 && !ssc_wise_suid.valid) {\n'
            '\t\tssc_wise_suid = first;\n'
            '\t\tssc_wise_sub_pending = true;\n'
            '\t} else if (strcmp(dtype, "ois_system") == 0 && !ssc_ois_suid.valid) {\n'
            '\t\tssc_ois_suid = first;\n'
            '\t} else if (strcmp(dtype, "proximity") == 0 && !ssc_prox_suid.valid) {',
        )
        sns_ssc_src = resident.one(
            sns_ssc_src,
            '\tuint32_t f32[4] = { 0 };\n'
            '\tuint32_t n = 0;\n'
            '\tuint64_t status = 0;\n\n'
            '\twhile (r.pos < r.len) {\n'
            '\t\tuint64_t tag = 0, plen = 0;\n'
            '\t\tif (!pb_get_varint(&r, &tag)) break;\n'
            '\t\tuint32_t field = (uint32_t)(tag >> 3), wire = (uint32_t)(tag & 7u);\n'
            '\t\tif (field == 1u && wire == 5u) {\n'
            '\t\t\tuint32_t v = 0;\n'
            '\t\t\tif (!pb_get_fixed32(&r, &v)) break;\n'
            '\t\t\tif (n < 4u) f32[n++] = v;\n'
            '\t\t} else if (field == 1u && wire == 2u) {\n'
            '\t\t\tif (!pb_get_varint(&r, &plen) || plen > r.len - r.pos) break;\n'
            '\t\t\tsize_t end = r.pos + (size_t)plen;\n'
            '\t\t\twhile (r.pos + 4u <= end) {\n'
            '\t\t\t\tuint32_t v = 0;\n'
            '\t\t\t\t(void)pb_get_fixed32(&r, &v);\n'
            '\t\t\t\tif (n < 4u) f32[n++] = v;\n'
            '\t\t\t}\n'
            '\t\t\tr.pos = end;',
            '\tuint32_t f32[12] = { 0 };\n'
            '\tuint32_t n = 0;\n'
            '\tuint64_t status = 0;\n\n'
            '\twhile (r.pos < r.len) {\n'
            '\t\tuint64_t tag = 0, plen = 0;\n'
            '\t\tif (!pb_get_varint(&r, &tag)) break;\n'
            '\t\tuint32_t field = (uint32_t)(tag >> 3), wire = (uint32_t)(tag & 7u);\n'
            '\t\tif (field == 1u && wire == 5u) {\n'
            '\t\t\tuint32_t v = 0;\n'
            '\t\t\tif (!pb_get_fixed32(&r, &v)) break;\n'
            '\t\t\tif (n < 12u) f32[n++] = v;\n'
            '\t\t} else if (field == 1u && wire == 2u) {\n'
            '\t\t\tif (!pb_get_varint(&r, &plen) || plen > r.len - r.pos) break;\n'
            '\t\t\tsize_t end = r.pos + (size_t)plen;\n'
            '\t\t\twhile (r.pos + 4u <= end) {\n'
            '\t\t\t\tuint32_t v = 0;\n'
            '\t\t\t\t(void)pb_get_fixed32(&r, &v);\n'
            '\t\t\t\tif (n < 12u) f32[n++] = v;\n'
            '\t\t\t}\n'
            '\t\t\tr.pos = end;',
        )
        sns_ssc_src = resident.one(
            sns_ssc_src,
            '\t} else if (ssc_suid_is(uid, &ssc_als_suid)) {\n'
            '\t\tuint32_t lux = ssc_f32_bits_to_u32(f32[0], 100000u);\n'
            '\t\tuint32_t raw = n >= 2u ? ssc_f32_bits_to_u32(f32[1], 1000000u) : lux * 4u;\n'
            '\t\tlck_mtx_lock(&sensors_lck);\n'
            '\t\tsensor_state.sample.als_lux = lux;\n'
            '\t\tsensor_state.sample.clear_raw = raw;\n'
            '\t\tsensor_state.sample.source_flags |= ANNIBALE_SENSOR_SRC_ADSP_SSC | ANNIBALE_SENSOR_SRC_FRONT_OK;\n'
            '\t\tsensor_state.sample.timestamp = mach_absolute_time();\n'
            '\t\tlck_mtx_unlock(&sensors_lck);\n'
            '\t\tif (ssc_als_logs < 8u) {\n'
            '\t\t\tssc_als_logs++;\n'
            '\t\t\tsay("sensors-ssc: ambient_light lux=%u raw=%u status=%llu (n=%u)\\n",\n'
            '\t\t\t    lux, raw, (unsigned long long)status, n);\n'
            '\t\t}\n'
            '\t}\n'
            '}',
            '\t} else if (ssc_suid_is(uid, &ssc_als_suid)) {\n'
            '\t\tuint32_t lux = ssc_f32_bits_to_u32(f32[0], 100000u);\n'
            '\t\tuint32_t raw = n >= 2u ? ssc_f32_bits_to_u32(f32[1], 1000000u) : lux * 4u;\n'
            '\t\tlck_mtx_lock(&sensors_lck);\n'
            '\t\tssc_rear_lux = lux;\n'
            '\t\tsensor_state.back_als_lux = lux;\n'
            '\t\tsensor_state.sample.als_lux = ssc_front_lux > ssc_rear_lux ? ssc_front_lux : ssc_rear_lux;\n'
            '\t\tsensor_state.sample.clear_raw = raw;\n'
            '\t\tsensor_state.sample.source_flags |= ANNIBALE_SENSOR_SRC_ADSP_SSC | ANNIBALE_SENSOR_SRC_BACK_OK;\n'
            '\t\tsensor_state.sample.timestamp = mach_absolute_time();\n'
            '\t\tlck_mtx_unlock(&sensors_lck);\n'
            '\t\tif (ssc_als_logs < 8u) {\n'
            '\t\t\tssc_als_logs++;\n'
            '\t\t\tsay("sensors-ssc: ambient_light_rear lux=%u raw=%u fused=%u status=%llu (n=%u)\\n",\n'
            '\t\t\t    lux, raw, sensor_state.sample.als_lux, (unsigned long long)status, n);\n'
            '\t\t}\n'
            '\t} else if (ssc_suid_is(uid, &ssc_wise_suid)) {\n'
            '\t\tint32_t m0 = ssc_f32_bits_to_milli(f32[0]);\n'
            '\t\tint32_t m1 = n >= 2u ? ssc_f32_bits_to_milli(f32[1]) : 0;\n'
            '\t\tint32_t m2 = n >= 3u ? ssc_f32_bits_to_milli(f32[2]) : 0;\n'
            '\t\tint32_t m3 = n >= 4u ? ssc_f32_bits_to_milli(f32[3]) : 0;\n'
            '\t\tuint32_t fl = n >= 2u ? ssc_f32_bits_to_u32(f32[1], 100000u) : 0u;\n'
            '\t\tif (fl == 0u && n >= 5u) {\n'
            '\t\t\tfl = ssc_f32_bits_to_u32(f32[4], 100000u);\n'
            '\t\t}\n'
            '\t\tlck_mtx_lock(&sensors_lck);\n'
            '\t\tssc_front_lux = fl;\n'
            '\t\tsensor_state.sample.als_lux = ssc_front_lux > ssc_rear_lux ? ssc_front_lux : ssc_rear_lux;\n'
            '\t\tsensor_state.sample.source_flags |= ANNIBALE_SENSOR_SRC_ADSP_SSC | ANNIBALE_SENSOR_SRC_FRONT_OK;\n'
            '\t\tsensor_state.sample.timestamp = mach_absolute_time();\n'
            '\t\tlck_mtx_unlock(&sensors_lck);\n'
            '\t\tif (ssc_wise_logs < 12u) {\n'
            '\t\t\tssc_wise_logs++;\n'
            '\t\t\tsay("sensors-ssc: wise_rgb n=%u m=%d,%d,%d,%d fl=%u fused=%u st=%llu\\n",\n'
            '\t\t\t    n, m0, m1, m2, m3, fl, sensor_state.sample.als_lux, (unsigned long long)status);\n'
            '\t\t}\n'
            '\t}\n'
            '}',
        )
        sns_ssc_src = resident.one(
            sns_ssc_src,
            '\t\tssc_als_suid.valid = ssc_prox_suid.valid = ssc_accel_suid.valid = false;\n'
            '\t\tssc_als_sub_pending = ssc_prox_sub_pending = ssc_accel_sub_pending = false;',
            '\t\tssc_als_suid.valid = ssc_prox_suid.valid = ssc_accel_suid.valid = ssc_wise_suid.valid = ssc_ois_suid.valid = false;\n'
            '\t\tssc_als_sub_pending = ssc_prox_sub_pending = ssc_accel_sub_pending = ssc_wise_sub_pending = false;',
        )
        sns_ssc_src = resident.one(
            sns_ssc_src,
            '\tbool up, do_lookup, do_als, do_prox, do_accel;\n'
            '\tstruct ssc_suid als_suid, prox_suid, accel_suid;',
            '\tbool up, do_lookup, do_als, do_prox, do_accel, do_wise;\n'
            '\tstruct ssc_suid als_suid, prox_suid, accel_suid, wise_suid;',
        )
        sns_ssc_src = resident.one(
            sns_ssc_src,
            '\tdo_accel = ssc_srv_up && ssc_accel_sub_pending && ssc_accel_suid.valid;\n'
            '\tssc_accel_sub_pending = false;\n'
            '\taccel_suid = ssc_accel_suid;\n'
            '\tlck_mtx_unlock(&sensors_lck);\n\n'
            '\tif (do_lookup) {\n'
            '\t\tssc_send_suid_lookup("ambient_light");\n'
            '\t\tssc_send_suid_lookup("proximity");\n'
            '\t\tssc_send_suid_lookup("registry");\n'
            '\t\tssc_send_suid_lookup("accel");\n'
            '\t}',
            '\tdo_accel = ssc_srv_up && ssc_accel_sub_pending && ssc_accel_suid.valid;\n'
            '\tssc_accel_sub_pending = false;\n'
            '\taccel_suid = ssc_accel_suid;\n'
            '\tdo_wise = ssc_srv_up && ssc_wise_sub_pending && ssc_wise_suid.valid;\n'
            '\tssc_wise_sub_pending = false;\n'
            '\twise_suid = ssc_wise_suid;\n'
            '\tif (ssc_srv_up && !do_lookup && (!ssc_als_suid.valid || !ssc_ois_suid.valid) && ++ssc_retry_ticks >= 20u && ssc_retry_ticks <= 600u && (ssc_retry_ticks % 30u) == 0u) {\n'
            '\t\tdo_lookup = true;\n'
            '\t}\n'
            '\tlck_mtx_unlock(&sensors_lck);\n\n'
            '\tif (do_lookup) {\n'
            '\t\tssc_send_suid_lookup("ambient_light");\n'
            '\t\tssc_send_suid_lookup("ambient_light_rear");\n'
            '\t\tssc_send_suid_lookup("wise_rgb");\n'
            '\t\tssc_send_suid_lookup("proximity");\n'
            '\t\tssc_send_suid_lookup("registry");\n'
            '\t\tssc_send_suid_lookup("accel");\n'
            '\t\tssc_send_suid_lookup("ois_system");\n'
            '\t\tssc_send_suid_lookup("ois_system_gyro");\n'
            '\t}',
        )
        sns_ssc_src = resident.one(
            sns_ssc_src,
            '\tif (do_als) {\n'
            '\t\tint err = ssc_send_pb(als_suid.low, als_suid.high, SNS_STD_SENSOR_MSGID_ON_CHANGE, NULL, 0);\n'
            '\t\tsay("sensors-ssc: subscribed ambient_light (on-change) err=%d\\n", err);\n'
            '\t}',
            '\tif (do_als) {\n'
            '\t\tint err = ssc_send_pb(als_suid.low, als_suid.high, SNS_STD_SENSOR_MSGID_ON_CHANGE, NULL, 0);\n'
            '\t\tsay("sensors-ssc: subscribed ambient_light_rear (on-change) err=%d\\n", err);\n'
            '\t}\n'
            '\tif (do_wise) {\n'
            '\t\tint err = ssc_send_pb(wise_suid.low, wise_suid.high, SNS_STD_SENSOR_MSGID_ON_CHANGE, NULL, 0);\n'
            '\t\tsay("sensors-ssc: subscribed wise_rgb (on-change) err=%d\\n", err);\n'
            '\t}',
        )
        sns_ois_helper = '''
static void
ssc_ois_qrtr_rx(void *context __unused, uint32_t node __unused, uint32_t port __unused,
    const void *data, size_t length)
{
\tconst uint8_t *p = (const uint8_t *)data;
\tif (length < QMI_HDR_LEN) {
\t\treturn;
\t}
\tuint8_t type = p[0];
\tuint16_t txn = 0, msg_id = 0, body_len = 0;
\tmemcpy(&txn, p + 1, 2u);
\tmemcpy(&msg_id, p + 3, 2u);
\tmemcpy(&body_len, p + 5, 2u);
\tif ((size_t)QMI_HDR_LEN + body_len > length) {
\t\treturn;
\t}
\tsize_t at = QMI_HDR_LEN, end = QMI_HDR_LEN + body_len;
\tif (type == QMI_HDR_TYPE_RESP && msg_id == QMI_SNS_CLIENT_RESP) {
\t\tuint16_t qres = 0, qerr = 0;
\t\tuint32_t sns_err = 0;
\t\twhile (at + 3u <= end) {
\t\t\tuint8_t t = p[at];
\t\t\tuint16_t l = 0;
\t\t\tmemcpy(&l, p + at + 1, 2u);
\t\t\tat += 3u;
\t\t\tif (at + l > end) break;
\t\t\tif (t == 0x02u && l >= 4u) {
\t\t\t\tmemcpy(&qres, p + at, 2u);
\t\t\t\tmemcpy(&qerr, p + at + 2, 2u);
\t\t\t} else if (t == 0x11u && l >= 4u) {
\t\t\t\tmemcpy(&sns_err, p + at, 4u);
\t\t\t}
\t\t\tat += l;
\t\t}
\t\tif (ssc_ois_resp_logs < 16u) {
\t\t\tssc_ois_resp_logs++;
\t\t\tsay("sensors-ssc: ois_system QMI resp txn=%u res=%u err=%u sns_err=%u\\n", txn, qres, qerr, sns_err);
\t\t}
\t} else if (type == QMI_HDR_TYPE_IND && ssc_ois_ind_logs < 8u) {
\t\tssc_ois_ind_logs++;
\t\tsay("sensors-ssc: ois_system QMI ind #%u msg=0x%04x len=%u\\n", ssc_ois_ind_logs, msg_id, body_len);
\t}
}

void annibale_ois_set(bool on);

void
annibale_ois_set(bool on)
{
\tif (!on) {
\t\tstruct annibale_qrtr_port *p = ssc_ois_port;
\t\tssc_ois_port = NULL;
\t\tif (p != NULL) {
\t\t\tannibale_qrtr.close(p);
\t\t\tsay("sensors-ssc: ois_system stopped\\n");
\t\t}
\t\treturn;
\t}
\tlck_mtx_lock(&sensors_lck);
\tbool up = ssc_srv_up;
\tuint32_t node = ssc_srv_node, port = ssc_srv_port;
\tstruct ssc_suid ois_suid = ssc_ois_suid;
\tlck_mtx_unlock(&sensors_lck);
\tif (!up || !ois_suid.valid) {
\t\tsay("sensors-ssc: ois_system not ready (srv=%d suid=%d)\\n", up ? 1 : 0, ois_suid.valid ? 1 : 0);
\t\treturn;
\t}
\tif (ssc_ois_port == NULL) {
\t\tssc_ois_port = annibale_qrtr.open(ssc_ois_qrtr_rx, NULL, NULL);
\t\tif (ssc_ois_port == NULL) {
\t\t\tsay("sensors-ssc: ois_system qrtr open failed\\n");
\t\t\treturn;
\t\t}
\t}
\t/* SNS_OIS_SYSTEM_MSGID_START (512): 34 required varint fields (tags 1..34). */
\tuint8_t inner[160];
\tstruct pb_writer iw = { inner, sizeof(inner), 0, false };
\tstatic const uint32_t vals[34] = {
\t\t2u,     /* 1: mode (2 = OIS_WORK_MODE from self_ois.ocfg) */
\t\t0u,     /* 2 */
\t\t0u,     /* 3: delay_x */
\t\t0u,     /* 4: delay_y */
\t\t10000u, /* 5: gain_x (1.0x) */
\t\t10000u, /* 6: gain_y (1.0x) */
\t\t0u, 0u, 0u, 0u, 0u, /* 7..11: offset_x/y/z, focus_distance, object_distance */
\t\t1000u,  /* 12: work_frequency (Hz) */
\t\t200u,   /* 13: report_frequency (Hz) */
\t\t0u,     /* 14: ois_algo_vendor */
\t\t0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, /* 15..24 */
\t\t0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u  /* 25..34 */
\t};
\tfor (uint32_t tag = 1u; tag <= 34u; tag++) {
\t\tpb_put_tag(&iw, tag, 0u);
\t\tpb_put_varint(&iw, vals[tag - 1u]);
\t}
\tuint8_t suid_buf[24], susp_buf[8], std_buf[192], pb[256], qmi[320];
\tstruct pb_writer sw = { suid_buf, sizeof(suid_buf), 0, false };
\tpb_put_fixed64(&sw, 1u, ois_suid.low);
\tpb_put_fixed64(&sw, 2u, ois_suid.high);
\tstruct pb_writer cw = { susp_buf, sizeof(susp_buf), 0, false };
\tpb_put_tag(&cw, 1u, 0u); pb_put_varint(&cw, SNS_STD_CLIENT_PROCESSOR_APSS);
\tpb_put_tag(&cw, 2u, 0u); pb_put_varint(&cw, SNS_CLIENT_DELIVERY_WAKEUP);
\tstruct pb_writer rw = { std_buf, sizeof(std_buf), 0, false };
\tpb_put_len_delim(&rw, 2u, inner, iw.pos);
\tstruct pb_writer mw = { pb, sizeof(pb), 0, false };
\tpb_put_len_delim(&mw, 1u, suid_buf, sw.pos);
\tpb_put_fixed32(&mw, 2u, 512u); /* SNS_OIS_SYSTEM_MSGID_START */
\tpb_put_len_delim(&mw, 3u, susp_buf, cw.pos);
\tpb_put_len_delim(&mw, 4u, std_buf, rw.pos);
\tif (iw.overflow || sw.overflow || cw.overflow || rw.overflow || mw.overflow) {
\t\tsay("sensors-ssc: ois_system pb encode overflow\\n");
\t\treturn;
\t}
\tuint16_t txn = ++ssc_txn_id;
\tsize_t qmi_len = ssc_encode_qmi_req(qmi, sizeof(qmi), txn, pb, mw.pos);
\tif (qmi_len == 0) {
\t\tsay("sensors-ssc: ois_system qmi encode failed\\n");
\t\treturn;
\t}
\tint err = annibale_qrtr.send(ssc_ois_port, node, port, qmi, qmi_len);
\tsay("sensors-ssc: ois_system START sent (pb=%zu err=%d)\\n", mw.pos, err);
}
'''
        sns_ssc_src = sns_ssc_src + sns_ois_helper
        (bsd_dir / 'annibale_sensors_ssc.inc').write_text(sns_ssc_src)
        sns_orig, sns_cwd, sns_args = launchd._recipe(db, cc, sns_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        sns_cmd = list(sns_args)
        sns_cmd[sns_cmd.index(sns_orig)] = str(bsd_dir / 'annibale_sensors.c')
        sns_cmd[sns_cmd.index('-o') + 1] = str(out / 'annibale_sensors.o')
        sns_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / sns_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(sns_cmd, sns_cwd, env, out / 'annibale_sensors.o.log')
        old_sns = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_sensors.o')
        e.require(lines.count(old_sns) == 1, 'legacy annibale_sensors.o missing from kernel')
        lines[lines.index(old_sns)] = str(out / 'annibale_sensors.o')

        # Per-process V57AP (iPhone18,3) identity view for camera stack only,
        # keeping SpringBoard / backboardd / rest of iOS on V54AP (1320x2868).
        mib_rel = Path('bsd/kern/kern_mib.c')
        mib_dir = out / 'src/bsd/kern'
        mib_dir.mkdir(parents=True, exist_ok=True)
        mib_src = (witness.SOURCE / mib_rel).read_text()
        mib_helper = '''static bool
ace6_cam_v57_proc(void)
{
\tchar pname[32] = "";
\tproc_selfname(pname, sizeof(pname));
\treturn strcmp(pname, "cameracaptured") == 0 ||
\t       strcmp(pname, "mediaserverd") == 0 ||
\t       strcmp(pname, "deferredmediad") == 0 ||
\t       strcmp(pname, "Camera") == 0 ||
\t       strcmp(pname, "camera_avtest") == 0;
}

'''
        mib_src = resident.one(
            mib_src,
            'static int\nsysctl_hw_generic(',
            mib_helper + 'static int\nsysctl_hw_generic(',
        )
        mib_src = resident.one(
            mib_src,
            '\tcase HW_TARGET:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (!PEGetTargetName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);\n'
            '\tcase HW_PRODUCT:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (!PEGetProductName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);',
            '\tcase HW_TARGET:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (ace6_cam_v57_proc()) {\n'
            '\t\t\tstrlcpy(dummy, "V57AP", sizeof(dummy));\n'
            '\t\t} else if (!PEGetTargetName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);\n'
            '\tcase HW_PRODUCT:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (ace6_cam_v57_proc()) {\n'
            '\t\t\tstrlcpy(dummy, "iPhone18,3", sizeof(dummy));\n'
            '\t\t} else if (!PEGetProductName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);',
        )
        mib_src = resident.one(
            mib_src,
            '#else\n'
            '\tcase HW_MACHINE:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (!PEGetMachineName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);\n'
            '\tcase HW_MODEL:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (!PEGetModelName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);\n'
            '#endif',
            '#else\n'
            '\tcase HW_MACHINE:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (ace6_cam_v57_proc()) {\n'
            '\t\t\tstrlcpy(dummy, "iPhone18,3", sizeof(dummy));\n'
            '\t\t} else if (!PEGetMachineName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);\n'
            '\tcase HW_MODEL:\n'
            '\t\tbzero(dummy, sizeof(dummy));\n'
            '\t\tif (ace6_cam_v57_proc()) {\n'
            '\t\t\tstrlcpy(dummy, "V57AP", sizeof(dummy));\n'
            '\t\t} else if (!PEGetModelName(dummy, 64)) {\n'
            '\t\t\treturn EINVAL;\n'
            '\t\t}\n'
            '\t\tdummy[64] = 0;\n'
            '\t\treturn SYSCTL_OUT(req, dummy, strlen(dummy) + 1);\n'
            '#endif',
        )
        (mib_dir / 'kern_mib.c').write_text(mib_src)
        mib_orig, mib_cwd, mib_args = launchd._recipe(db, cc, mib_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        mib_cmd = list(mib_args)
        mib_cmd[mib_cmd.index(mib_orig)] = str(mib_dir / 'kern_mib.c')
        mib_cmd[mib_cmd.index('-o') + 1] = str(out / 'kern_mib.o')
        mib_cmd += ['-iquote', str((witness.SOURCE / mib_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(mib_cmd, mib_cwd, env, out / 'kern_mib.o.log')
        old_mib = str(witness.DB.parent / 'bsd/DEVELOPMENT/kern_mib.o')
        e.require(lines.count(old_mib) == 1, 'legacy kern_mib.o missing from kernel')
        lines[lines.index(old_mib)] = str(out / 'kern_mib.o')

        iouc_rel = Path('iokit/Kernel/IOUserClient.cpp')
        iouc_src = (witness.SOURCE / iouc_rel).read_text()
        iouc_helper = '''static bool
ace6_cam_v57_proc(void)
{
\tchar pname[32] = "";
\tproc_selfname(pname, sizeof(pname));
\treturn strcmp(pname, "cameracaptured") == 0 ||
\t       strcmp(pname, "mediaserverd") == 0 ||
\t       strcmp(pname, "deferredmediad") == 0 ||
\t       strcmp(pname, "Camera") == 0 ||
\t       strcmp(pname, "camera_avtest") == 0;
}

static int
ace6_cam_v57_node_kind(IORegistryEntry *entry)
{
\tif (!entry) {
\t\treturn 0;
\t}
\tif (entry->getProperty("target-sub-type") != NULL) {
\t\treturn 1; /* IODeviceTree:/ */
\t}
\tif (entry->getProperty("unique-model") != NULL) {
\t\treturn 2; /* IODeviceTree:/product */
\t}
\tif (entry->getProperty("rear-cam-telephoto-capability") != NULL ||
\t    entry->getProperty("jasper-camera") != NULL ||
\t    entry->getProperty("rear-max-video-fps-4k") != NULL) {
\t\treturn 3; /* IODeviceTree:/product/camera */
\t}
\treturn 0;
}

static OSObject *
ace6_cam_v57_override_prop(IORegistryEntry *entry, const char *name, bool *handled)
{
\tstatic const unsigned char kV57Compat[] = "V57AP\\0iPhone18,3\\0AppleARM";
\tstatic const unsigned char kV57ProductId[20] = {
\t\t0x17, 0xaf, 0x4e, 0x7f, 0xd5, 0xdb, 0x10, 0xae, 0xff, 0x27,
\t\t0x2d, 0x7e, 0x6f, 0x43, 0xe9, 0xe8, 0xcb, 0x96, 0xc1, 0xad,
\t};
\tstatic const uint32_t kMemClass8 = 8;
\tstatic const uint32_t kZero32 = 0;
\tstatic const uint32_t kSubtypeV57 = 0x0a3e;
\tstatic const uint32_t kFps60 = 60;
\t*handled = false;
\tif (!name || !ace6_cam_v57_proc()) {
\t\treturn NULL;
\t}
\tint kind = ace6_cam_v57_node_kind(entry);
\tif (kind == 1) {
\t\tif (strcmp(name, "target-type") == 0) { *handled = true; return OSData::withBytes("V57", 4); }
\t\tif (strcmp(name, "target-sub-type") == 0) { *handled = true; return OSData::withBytes("V57AP", 6); }
\t\tif (strcmp(name, "model") == 0) { *handled = true; return OSData::withBytes("iPhone18,3", 11); }
\t\tif (strcmp(name, "compatible") == 0) { *handled = true; return OSData::withBytes(kV57Compat, 26); }
\t} else if (kind == 2) {
\t\tif (strcmp(name, "unique-model") == 0) { *handled = true; return OSData::withBytes("V57AP", 6); }
\t\tif (strcmp(name, "sub-product-type") == 0) { *handled = true; return OSData::withBytes("iPhone18,3", 11); }
\t\tif (strcmp(name, "fdr-product-type") == 0) { *handled = true; return OSData::withBytes("iPhone18,3", 11); }
\t\tif (strcmp(name, "compatible-device-fallback") == 0) { *handled = true; return OSData::withBytes("iPhone17,1", 11); }
\t\tif (strcmp(name, "product-description") == 0) { *handled = true; return OSData::withBytes("iPhone 17", 10); }
\t\tif (strcmp(name, "product-name") == 0) { *handled = true; return OSData::withBytes("iPhone 17", 10); }
\t\tif (strcmp(name, "device-perf-memory-class") == 0) { *handled = true; return OSData::withBytes(&kMemClass8, 4); }
\t\tif (strcmp(name, "large-format-phone") == 0) { *handled = true; return OSData::withBytes(&kZero32, 4); }
\t\tif (strcmp(name, "artwork-device-subtype") == 0) { *handled = true; return OSData::withBytes(&kSubtypeV57, 4); }
\t\tif (strcmp(name, "product-id") == 0) { *handled = true; return OSData::withBytes(kV57ProductId, sizeof(kV57ProductId)); }
\t} else if (kind == 3) {
\t\tif (strcmp(name, "jasper-camera") == 0 ||
\t\t    strcmp(name, "rear-cam-telephoto-capability") == 0) {
\t\t\t*handled = true;
\t\t\treturn NULL;
\t\t}
\t\tif (strcmp(name, "rear-max-video-fps-1080p") == 0 ||
\t\t    strcmp(name, "rear-max-video-fps-4k") == 0) {
\t\t\t*handled = true;
\t\t\treturn OSData::withBytes(&kFps60, 4);
\t\t}
\t}
\treturn NULL;
}

static void
ace6_cam_v57_patch_dict(IORegistryEntry *entry, OSDictionary *dict)
{
\tstatic const char *const kRootKeys[] = { "target-type", "target-sub-type", "model", "compatible" };
\tstatic const char *const kProdKeys[] = {
\t\t"unique-model", "sub-product-type", "fdr-product-type", "compatible-device-fallback",
\t\t"product-description", "product-name", "device-perf-memory-class",
\t\t"large-format-phone", "artwork-device-subtype", "product-id",
\t};
\tstatic const char *const kCamKeys[] = {
\t\t"jasper-camera", "rear-cam-telephoto-capability",
\t\t"rear-max-video-fps-1080p", "rear-max-video-fps-4k",
\t};
\tint kind = ace6_cam_v57_node_kind(entry);
\tconst char *const *keys = NULL;
\tsize_t n = 0;
\tif (kind == 1) { keys = kRootKeys; n = sizeof(kRootKeys) / sizeof(kRootKeys[0]); }
\telse if (kind == 2) { keys = kProdKeys; n = sizeof(kProdKeys) / sizeof(kProdKeys[0]); }
\telse if (kind == 3) { keys = kCamKeys; n = sizeof(kCamKeys) / sizeof(kCamKeys[0]); }
\tfor (size_t i = 0; i < n; i++) {
\t\tbool handled = false;
\t\tOSObject *v = ace6_cam_v57_override_prop(entry, keys[i], &handled);
\t\tif (!handled) {
\t\t\tcontinue;
\t\t}
\t\tif (v) {
\t\t\tdict->setObject(keys[i], v);
\t\t\tv->release();
\t\t} else {
\t\t\tdict->removeObject(keys[i]);
\t\t}
\t}
}

'''
        iouc_src = resident.one(
            iouc_src,
            'static OSObject *\n'
            'IOCopyPropertyCompatible(IORegistryEntry * regEntry, const char * name)\n'
            '{\n'
            '\tOSObject     * obj;\n'
            '\tOSObject     * compatProperties;\n'
            '\tOSDictionary * props;\n'
            '\n'
            '\tobj = regEntry->copyProperty(name);',
            iouc_helper +
            'static OSObject *\n'
            'IOCopyPropertyCompatible(IORegistryEntry * regEntry, const char * name)\n'
            '{\n'
            '\tOSObject     * obj;\n'
            '\tOSObject     * compatProperties;\n'
            '\tOSDictionary * props;\n'
            '\tbool           cam_v57_handled = false;\n'
            '\n'
            '\tobj = ace6_cam_v57_override_prop(regEntry, name, &cam_v57_handled);\n'
            '\tif (cam_v57_handled) {\n'
            '\t\treturn obj;\n'
            '\t}\n'
            '\tobj = regEntry->copyProperty(name);',
        )
        iouc_src = resident.one(
            iouc_src,
            '\tif (compatProperties) {\n'
            '\t\tOSDictionary * dict;\n'
            '\n'
            '\t\tdict = entry->dictionaryWithProperties();\n'
            '\t\tif (!dict) {\n'
            '\t\t\terr = kIOReturnNoMemory;\n'
            '\t\t} else {\n'
            '\t\t\tdict->removeObject(gIOUserServicePropertiesKey);\n'
            '\t\t\tdict->removeObject(gIOCompatibilityPropertiesKey);\n'
            '\t\t\tdict->merge(OSDynamicCast(OSDictionary, compatProperties));\n'
            '\t\t\tif (!dict->serialize(s)) {\n'
            '\t\t\t\terr = kIOReturnUnsupported;\n'
            '\t\t\t}\n'
            '\t\t\tdict->release();\n'
            '\t\t}\n'
            '\t\tcompatProperties->release();\n'
            '\t} else if (!entry->serializeProperties(s)) {\n'
            '\t\terr = kIOReturnUnsupported;\n'
            '\t}',
            '\tif (compatProperties || (ace6_cam_v57_proc() && ace6_cam_v57_node_kind(entry) != 0)) {\n'
            '\t\tOSDictionary * dict;\n'
            '\n'
            '\t\tdict = entry->dictionaryWithProperties();\n'
            '\t\tif (!dict) {\n'
            '\t\t\terr = kIOReturnNoMemory;\n'
            '\t\t} else {\n'
            '\t\t\tif (compatProperties) {\n'
            '\t\t\t\tdict->removeObject(gIOUserServicePropertiesKey);\n'
            '\t\t\t\tdict->removeObject(gIOCompatibilityPropertiesKey);\n'
            '\t\t\t\tdict->merge(OSDynamicCast(OSDictionary, compatProperties));\n'
            '\t\t\t}\n'
            '\t\t\tif (ace6_cam_v57_proc() && ace6_cam_v57_node_kind(entry) != 0) {\n'
            '\t\t\t\tace6_cam_v57_patch_dict(entry, dict);\n'
            '\t\t\t}\n'
            '\t\t\tif (!dict->serialize(s)) {\n'
            '\t\t\t\terr = kIOReturnUnsupported;\n'
            '\t\t\t}\n'
            '\t\t\tdict->release();\n'
            '\t\t}\n'
            '\t\tif (compatProperties) {\n'
            '\t\t\tcompatProperties->release();\n'
            '\t\t}\n'
            '\t} else if (!entry->serializeProperties(s)) {\n'
            '\t\terr = kIOReturnUnsupported;\n'
            '\t}',
        )
        (src / 'IOUserClient.cpp').write_text(iouc_src)
        iouc_orig, iouc_cwd, iouc_args = launchd._recipe(db, cc, iouc_rel, witness.DB.parent / 'iokit/DEVELOPMENT')
        iouc_cmd = list(iouc_args)
        iouc_cmd[iouc_cmd.index(iouc_orig)] = str(src / 'IOUserClient.cpp')
        iouc_cmd[iouc_cmd.index('-o') + 1] = str(out / 'IOUserClient.cpo')
        iouc_cmd += ['-iquote', str((witness.SOURCE / iouc_rel).parent),
                     '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(iouc_cmd, iouc_cwd, env, out / 'IOUserClient.cpo.log')
        old_iouc = str(witness.DB.parent / 'iokit/DEVELOPMENT/IOUserClient.cpo')
        e.require(lines.count(old_iouc) == 1, 'legacy IOUserClient.cpo missing from kernel')
        lines[lines.index(old_iouc)] = str(out / 'IOUserClient.cpo')

        surf_rel = Path('iokit/Kernel/MiniIOSurface.cpp')
        surf_orig, surf_cwd, surf_args = launchd._recipe(db, cc, surf_rel, witness.DB.parent / 'iokit/DEVELOPMENT')
        surf_cmd = list(surf_args)
        surf_cmd[surf_cmd.index(surf_orig)] = str(witness.SOURCE / surf_rel)
        surf_cmd[surf_cmd.index('-o') + 1] = str(out / 'MiniIOSurface.cpo')
        surf_cmd += ['-iquote', str((witness.SOURCE / surf_rel).parent),
                     '-ffile-prefix-map=' + str(witness.SOURCE) + '=/PLQ110-K90']
        entry.ck.run_logged(surf_cmd, surf_cwd, env, out / 'MiniIOSurface.cpo.log')
        surf_matches = [i for i, p in enumerate(lines) if Path(p).name == 'MiniIOSurface.cpo']
        e.require(len(surf_matches) == 1, 'legacy MiniIOSurface.cpo missing or ambiguous in kernel')
        lines[surf_matches[0]] = str(out / 'MiniIOSurface.cpo')

        vfs_rel = Path('bsd/vfs/vfs_lookup.c')
        vfs_dir = out / 'src/bsd/vfs'
        vfs_dir.mkdir(parents=True, exist_ok=True)
        vfs_src = (witness.SOURCE / vfs_rel).read_text()
        vfs_src = resident.one(
            vfs_src,
            '\tassert(bytes_copied <= cnp->cn_pnlen);\n'
            '\tndp->ni_pathlen = (u_int)bytes_copied;\n'
            '\tbytes_copied = 0;',
            '\tassert(bytes_copied <= cnp->cn_pnlen);\n'
            '\tndp->ni_pathlen = (u_int)bytes_copied;\n'
            '\tbytes_copied = 0;\n'
            '\tif (ndp->ni_pathlen >= 20 && cnp->cn_pnbuf != NULL &&\n'
            '\t    strnstr(cnp->cn_pnbuf, "MobileGestalt.plist", ndp->ni_pathlen) != NULL) {\n'
            '\t\tchar cam_pname[32] = "";\n'
            '\t\tproc_selfname(cam_pname, sizeof(cam_pname));\n'
            '\t\tif (strcmp(cam_pname, "cameracaptured") == 0 ||\n'
            '\t\t    strcmp(cam_pname, "mediaserverd") == 0 ||\n'
            '\t\t    strcmp(cam_pname, "deferredmediad") == 0 ||\n'
            '\t\t    strcmp(cam_pname, "Camera") == 0 ||\n'
            '\t\t    strcmp(cam_pname, "camera_avtest") == 0) {\n'
            '\t\t\terror = ENOENT;\n'
            '\t\t\tgoto error_out;\n'
            '\t\t}\n'
            '\t}',
        )
        (vfs_dir / 'vfs_lookup.c').write_text(vfs_src)
        vfs_orig, vfs_cwd, vfs_args = launchd._recipe(db, cc, vfs_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        vfs_cmd = list(vfs_args)
        vfs_cmd[vfs_cmd.index(vfs_orig)] = str(vfs_dir / 'vfs_lookup.c')
        vfs_cmd[vfs_cmd.index('-o') + 1] = str(out / 'vfs_lookup.o')
        vfs_cmd += ['-iquote', str((witness.SOURCE / vfs_rel).parent),
                    '-ffile-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(vfs_cmd, vfs_cwd, env, out / 'vfs_lookup.o.log')
        old_vfs = str(witness.DB.parent / 'bsd/DEVELOPMENT/vfs_lookup.o')
        e.require(lines.count(old_vfs) == 1, 'legacy vfs_lookup.o missing from kernel')
        lines[lines.index(old_vfs)] = str(out / 'vfs_lookup.o')

        (out / 'os.filelist').write_text('\n'.join(lines) + '\n')
        flags = shlex.split(recipes['.LDFLAGS'].decode().strip('\0\n'))
        libs = shlex.split(recipes[entry.ck.ARCHIVES].decode())
        if any(Path(line).name == 'ath12k.o' for line in lines):
            libs = [item for item in libs if Path(item).name != 'ath12k.o']
        link = flags[:-1] + ['-Wl,-reproducible', '-Wl,-oso_prefix,.', '-filelist', str(out / 'os.filelist')]
        link += [str(witness.DB.parent / n) for n in
                 ('lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o', 'version.o')]
        md1 = 0x908000000
        for attempt in range(4):
            cmd = list(args)
            cmd[cmd.index(orig)] = str(src / 'GenericARMPE.cpp')
            cmd[cmd.index('-o') + 1] = str(out / 'GenericARMPE.cpo')
            cmd += ['-iquote', str(src), '-iquote', str((witness.SOURCE / SOURCE).parent), '-DPLQ_STEP2_LIVE_USB=1', '-DPLQ_STEP2_MD0_PA=0x908000000ULL',
                    f'-DPLQ_STEP2_MD1_PA=0x{md1:x}ULL', '-DPLQ_STEP2_MD1_SIZE=0x1200000ULL',
                    '-DPLQ_STEP2_TOP_PA=0x908414000ULL']
            entry.ck.run_logged(cmd, cwd, env, out / f'board-{attempt}.log')
            entry.ck.run_logged(link + ['-o', 'mach.unstripped'] + flags[-1:] + libs, out, env, out / f'link-{attempt}.log')
            entry.ck.run_logged(['/usr/bin/xcrun', 'strip', '-S', 'mach.unstripped', '-o', 'mach.k90-board.bin'],
                                out, env, out / f'strip-{attempt}.log')
            geometry = entry.geometry(MachO(out / 'mach.k90-board.bin'))
            new_md1 = int(geometry['root'], 16)
            if new_md1 == md1:
                break
            md1 = new_md1
        else:
            raise RuntimeError('kernel and helper disk layout did not converge')
    report = {'kernel_sha256': resident.digest(out / 'mach.k90-board.bin'), 'geometry': geometry,
              'md0': '0x908000000', 'md1': hex(md1), 'md1_size': '0x1200000', 'top': '0x908414000',
              'device_tested': False}
    (out / 'review.json').write_text(json.dumps(report, indent=2) + '\n')
    return out


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--standalone', action='store_true',
                    help='Build all 44 PLQ110 objects from upstream xnu-12377.121.6 without historical mac-build caches')
    ap.add_argument('--ath12k', type=Path, default=None,
                    help='Optional path to compiled ath12k.o (default: auto-detect)')
    args = ap.parse_args()
    build(standalone=args.standalone, ath12k_obj=args.ath12k)
