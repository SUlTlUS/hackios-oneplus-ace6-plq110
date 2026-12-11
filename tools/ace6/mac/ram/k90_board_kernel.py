"""Build the Ace 6 board overlay for the resident K90 loader contract."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

import entry_kernel as entry
import launchd_kernel as launchd
import k90_resident_kernel as resident
import userspace_evidence as e
import userspace_evidence_witness as witness
from verify import MachO

BASE = e.BUILD / 'k90-resident-kernel-7_9cjm43'
PLQ = e.BUILD / 'launchd-kernel-tf71qzdc'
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


def build():
    os.umask(0o077)
    e.require(resident.digest(BASE / 'mach.k90-plq110.bin') ==
              'ea2c08b61df66a2c4a0f5dd54efd5cb8631861aa5ad1b7e5c29dcea92ea862cb', 'kernel baseline changed')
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
    staged = (PLQ / 'src/iokit/Kernel/GenericARMPE.cpp').read_text()
    upstream = (witness.SOURCE / SOURCE).read_text()
    marker = 'extern "C" {\nvoid hv_wdt_pet_NOW(void);'
    e.require(staged.count(marker) == upstream.count(marker) == 1, 'haltRestart anchor changed')
    staged = staged[:staged.index(marker)] + upstream[upstream.index(marker):]
    (src / 'GenericARMPE.cpp').write_text(staged)
    print(out, flush=True)
    env = dict(os.environ, ZERO_AR_DATE='1', TMPDIR=str(out / 'tmp'))
    with entry.ram.source_lock(witness.SOURCE):
        recipes = entry.ck.named_recipes(witness.DB.parent)
        db = json.loads(recipes['compile_commands.json'])
        cc = subprocess.check_output(['/usr/bin/xcrun', '--find', 'clang'], text=True).strip()
        orig, cwd, args = launchd._recipe(db, cc, SOURCE, witness.DB.parent / 'iokit/DEVELOPMENT')
        lines = (BASE / 'os.filelist').read_text().splitlines()
        old = str(PLQ / 'GenericARMPE.cpo')
        e.require(lines.count(old) == 1, 'board object missing from kernel')
        lines[lines.index(old)] = str(out / 'GenericARMPE.cpo')

        mr_rel = Path('osfmk/arm64/machine_routines.c')
        mr_orig, mr_cwd, mr_args = launchd._recipe(db, cc, mr_rel, witness.DB.parent / 'osfmk/DEVELOPMENT')
        mr_cmd = list(mr_args)
        mr_cmd[mr_cmd.index(mr_orig)] = str(witness.SOURCE / mr_rel)
        mr_cmd[mr_cmd.index('-o') + 1] = str(out / 'machine_routines.o')
        entry.ck.run_logged(mr_cmd, mr_cwd, env, out / 'machine_routines.o.log')
        old_mr = str(e.BUILD / 'userspace-os-rftt6wj7/machine_routines.o')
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
                   '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(fb_cmd, fb_cwd, env, out / 'MiniIOMobileFramebuffer.cpo.log')
        old_fb = str(PLQ / 'MiniIOMobileFramebuffer.cpo')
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
                   '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        pb_cmd += [f'-D{name}=plq_legacy_{name}' for name in resident.ALIAS]
        entry.ck.run_logged(pb_cmd, ufs_cwd, env, out / 'plq_board.o.log')
        old_pb = str(BASE / 'plq_board.o')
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
                   '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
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
                    '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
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
                    '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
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
                      '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(reach_cmd, reach_cwd, env, out / 'annibale_audio_reach.o.log')
        old_reach = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_audio_reach.o')
        e.require(lines.count(old_reach) == 1, 'legacy annibale_audio_reach.o missing from kernel')
        lines[lines.index(old_reach)] = str(out / 'annibale_audio_reach.o')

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
                    '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(hap_cmd, hap_cwd, env, out / 'annibale_haptic.o.log')
        old_hap = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_haptic.o')
        e.require(lines.count(old_hap) == 1, 'legacy annibale_haptic.o missing from kernel')
        lines[lines.index(old_hap)] = str(out / 'annibale_haptic.o')

        # Ace 6 LUN 0 + LUN 4 GPT read-only discovery in k90_ufs.o (exposes persist for RTC sync and modem_a/modem_b for ADSP)
        ufs_rw_rel = Path('bsd/dev/annibale/annibale_ufs_rw.inc')
        ufs_rw_src = (witness.SOURCE / ufs_rw_rel).read_text()
        lun4_helper = '''struct plq_ro_part {
\tchar name[36];
\tuint8_t lun;
\tuint64_t start_byte;
\tuint64_t size_byte;
};
static struct plq_ro_part plq_ro_parts[192];
static uint32_t plq_ro_part_count;

static void
plq_gpt_scan_lun(uint32_t lun)
{
\tif (!ufs_native_on) {
\t\treturn;
\t}
\tbool have_lun = false;
\tfor (uint32_t i = 0; i < ufs_parts; i++) {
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
\t\tfor (uint32_t e = 0; e < num_entries && plq_ro_part_count < 192u; e++) {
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
                   '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(ku_cmd, ufs_cwd, env, out / 'k90_ufs.o.log')
        old_ku = str(BASE / 'k90_ufs.o')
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
                     '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(adsp_cmd, adsp_cwd, env, out / 'annibale_adsp.o.log')
        old_adsp = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_adsp.o')
        e.require(lines.count(old_adsp) == 1, 'legacy annibale_adsp.o missing from kernel')
        lines[lines.index(old_adsp)] = str(out / 'annibale_adsp.o')

        # Ace 6 Stage 2 Camera: Front Sony IMX471 (ktmFront mode 1: 2304x1728@30fps, CSIPHY4 D-PHY)
        # + Rear Main Sony IMX906 (ktmMain mode 10: 1728x1296@30fps, CSIPHY5 C-PHY, CCI0 M1 0x1a reg 0x0016=0x0906,
        # PM8550VE@8 GPIO 5 SPMI ppid=0x088c reset, MCLK1 GPIO90, PM8010M ldom2/3/5/6/7)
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
            '\t\t/* Ace 6 Stage 2: CCI0 M1 (115/116), MCLK1 (90), MCLK4 (93), front reset (7). Rear reset is PM8550VE@8 GPIO5. */\n'
            '\t\ttlmm_config_pin(GPIO_CCI0_M1_SDA, 1, 3, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_CCI0_M1_SCL, 1, 3, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_FRONT_RESET, 0, 0, 2, true, false);\n'
            '\t\ttlmm_config_pin(GPIO_WIDE_MCLK1, 1, 0, 2, false, false);\n'
            '\t\ttlmm_config_pin(GPIO_FRONT_MCLK4, 1, 0, 2, false, false);\n'
            '\t}\n'
            '\t(void)cam_wide_pmic_reset(false);',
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
            '\t\ttlmm_set_out(GPIO_FRONT_RESET, false);\n'
            '\t}',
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
            '#define CSIPHY3_PHYS            0x0adb3000UL    /* Ace 6 rear IMX906 uses CSIPHY5 */',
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
            '\t/* Ace 6 Stage 2 PM8010M rails: front IMX471 (l1/l4/l5) + rear IMX906 (l2/l3/l5/l6/l7) */\n'
            '\t{ "ldom5",  1800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
            '\t{ "ldom1",  1050u, ANNIBALE_RPMH_MODE_HPM,  false },\n'
            '\t{ "ldom4",  2800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
            '\t{ "ldom2",  1100u, ANNIBALE_RPMH_MODE_HPM,  false },\n'
            '\t{ "ldom3",  2800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
            '\t{ "ldom6",  1800u, ANNIBALE_RPMH_MODE_NONE, false },\n'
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
            '\t}',
        )
        (bsd_dir / 'annibale_camera_hw.inc').write_text(cam_hw_src)

        cam_prof_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_profile.inc').read_text()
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
            '\t};',
        )
        (bsd_dir / 'annibale_camera_profile.inc').write_text(cam_prof_src)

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
            '#define CAMCC_PHY3_TIMER_CMD     0x100a4u /* Ace 6 CSIPHY5 */\n'
            '#define CAMCC_PHY3_TIMER_CBCR    0x100bcu /* Ace 6 CSIPHY5 */\n'
            '#define CAMCC_PHY3_RX_CBCR       0x100c0u /* Ace 6 CSIPHY5 */',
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
            '\t\t\tok = power[i].value == 0 || power[i].value == 1u || power[i].value == (back ? 1100000u : 1050000u);\n'
            '\t\t\tok = ok && annibale_rpmh_regulator(back ? "ldom2" : "ldom1", back ? 1100u : 1050u,\n'
            '\t\t\t    power[i].value != 0,\n'
            '\t\t\t    power[i].value != 0 ? ANNIBALE_RPMH_MODE_HPM : ANNIBALE_RPMH_MODE_NONE);\n'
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
            '\t\t\t\ttlmm_config_pin(GPIO_FRONT_RESET, 0, 0, 2, true, power[i].value != 0);\n'
            '\t\t\t\tok = (reg_rd(tlmm_base, GPIO_FRONT_RESET * 0x1000u + 4u) & 2u) ==\n'
            '\t\t\t\t    (power[i].value != 0 ? 2u : 0);\n'
            '\t\t\t}\n'
            '\t\t\tbreak;\n'
            '\t\t}',
        )
        cam_clk_src = resident.one(
            cam_clk_src,
            '\t/* OV20B40 0x3500..0x3502 stores integration lines in Q4 fixed-point ([3:0] fractional). */\n'
            '\tuint32_t raw_exp = cam_native_is_ov20b_m4(cam_profile) ? (lines << 4u) : lines;\n'
            '\tbool back = cam_profile->sensor == 1u;',
            '\tbool back = cam_profile->sensor == 1u;\n'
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
        (bsd_dir / 'annibale_camera_clock.inc').write_text(cam_clk_src)

        cam_nat_src = (witness.SOURCE / 'bsd/dev/annibale/annibale_camera_native.inc').read_text()
        cam_nat_src = resident.one(
            cam_nat_src,
            '\tuint32_t receive = (cam_profile->lane_count - 1u) | (cam_profile->lane_assign << 4) |\n'
            '\t    ((back ? 4u : 5u) << 20) | (back ? 1u << 24 : 0);',
            '\tuint32_t receive = (cam_profile->lane_count - 1u) | (cam_profile->lane_assign << 4) |\n'
            '\t    ((back ? 6u : 5u) << 20) | (back ? 1u << 24 : 0); /* Ace 6: CSIPHY5 -> phy_sel=6 */',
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
            '\t/* Ace 6 Stage 2: skip K90 GT24P128F EEPROM & GT9764V 0x0c lens probe so CCI0 stays online. */\n'
            '\t(void)cam_native_eeprom_load;\n'
            '\t(void)cam_native_lens_up;',
        )
        (bsd_dir / 'annibale_camera_native.inc').write_text(cam_nat_src)

        cam_orig, cam_cwd, cam_args = launchd._recipe(db, cc, cam_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        cam_cmd = list(cam_args)
        cam_cmd[cam_cmd.index(cam_orig)] = str(bsd_dir / 'annibale_camera.c')
        cam_cmd[cam_cmd.index('-o') + 1] = str(out / 'annibale_camera.o')
        cam_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / cam_rel).parent),
                    '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(cam_cmd, cam_cwd, env, out / 'annibale_camera.o.log')
        old_cam = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_camera.o')
        e.require(lines.count(old_cam) == 1, 'legacy annibale_camera.o missing from kernel')
        lines[lines.index(old_cam)] = str(out / 'annibale_camera.o')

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
            'static struct ssc_suid ssc_als_suid, ssc_prox_suid, ssc_accel_suid, ssc_wise_suid;\n'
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
            '\t\tssc_als_suid.valid = ssc_prox_suid.valid = ssc_accel_suid.valid = ssc_wise_suid.valid = false;\n'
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
            '\tif (ssc_srv_up && !do_lookup && !ssc_als_suid.valid && ++ssc_retry_ticks >= 20u && ssc_retry_ticks <= 200u && (ssc_retry_ticks % 20u) == 0u) {\n'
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
        (bsd_dir / 'annibale_sensors_ssc.inc').write_text(sns_ssc_src)
        sns_orig, sns_cwd, sns_args = launchd._recipe(db, cc, sns_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        sns_cmd = list(sns_args)
        sns_cmd[sns_cmd.index(sns_orig)] = str(bsd_dir / 'annibale_sensors.c')
        sns_cmd[sns_cmd.index('-o') + 1] = str(out / 'annibale_sensors.o')
        sns_cmd += ['-iquote', str(bsd_dir), '-iquote', str((witness.SOURCE / sns_rel).parent),
                    '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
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
                    '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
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
                     '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(iouc_cmd, iouc_cwd, env, out / 'IOUserClient.cpo.log')
        old_iouc = str(witness.DB.parent / 'iokit/DEVELOPMENT/IOUserClient.cpo')
        e.require(lines.count(old_iouc) == 1, 'legacy IOUserClient.cpo missing from kernel')
        lines[lines.index(old_iouc)] = str(out / 'IOUserClient.cpo')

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
                    '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
        entry.ck.run_logged(vfs_cmd, vfs_cwd, env, out / 'vfs_lookup.o.log')
        old_vfs = str(witness.DB.parent / 'bsd/DEVELOPMENT/vfs_lookup.o')
        e.require(lines.count(old_vfs) == 1, 'legacy vfs_lookup.o missing from kernel')
        lines[lines.index(old_vfs)] = str(out / 'vfs_lookup.o')

        (out / 'os.filelist').write_text('\n'.join(lines) + '\n')
        flags = shlex.split(recipes['.LDFLAGS'].decode().strip('\0\n'))
        libs = shlex.split(recipes[entry.ck.ARCHIVES].decode())
        link = flags[:-1] + ['-Wl,-reproducible', '-Wl,-oso_prefix,.', '-filelist', str(out / 'os.filelist')]
        link += [str(witness.DB.parent / n) for n in
                 ('lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o', 'version.o')]
        md1 = int(entry.geometry(MachO(BASE / 'mach.k90-plq110.bin'))['root'], 16)
        for attempt in range(4):
            cmd = list(args)
            cmd[cmd.index(orig)] = str(src / 'GenericARMPE.cpp')
            cmd[cmd.index('-o') + 1] = str(out / 'GenericARMPE.cpo')
            cmd += ['-iquote', str(src), '-iquote', str((witness.SOURCE / SOURCE).parent), '-DPLQ_STEP2_LIVE_USB=1', '-DPLQ_STEP2_MD0_PA=0x908000000ULL',
                    f'-DPLQ_STEP2_MD1_PA=0x{md1:x}ULL', '-DPLQ_STEP2_MD1_SIZE=0xf00000ULL',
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
              'md0': '0x908000000', 'md1': hex(md1), 'md1_size': '0xf00000', 'top': '0x908414000',
              'device_tested': False}
    (out / 'review.json').write_text(json.dumps(report, indent=2) + '\n')
    return out


if __name__ == '__main__':
    build()
