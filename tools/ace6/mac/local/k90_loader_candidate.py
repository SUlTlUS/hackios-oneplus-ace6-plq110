"""Build the PLQ110 K90-derived resident loader candidate on the host.

The ELF/PE application is a build input, not an Android boot image. Firmware
packaging and the PLQ110 XNU handoff still need their own validation.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import k90_loader_study as study

PROTOTYPE = '''
static efi_status plq_study_write_block(efi_block_io *, uint32_t, uint64_t, uint64_t, void *);
'''

POLICY = '''
static char loader_slot;

static efi_status
plq_study_write_block(efi_block_io *bio, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
    int allowed = (block_darwin_var_part >= 0 && bio == block_bios[block_darwin_var_part]) ||
        (block_darwin_nvram_part >= 0 && bio == block_bios[block_darwin_nvram_part]) ||
        (plq_k90_unit0_bio != NULL && bio == plq_k90_unit0_bio) ||
        (plq_k90_unit4_bio != NULL && bio == plq_k90_unit4_bio) ||
        (loader_slot == 'b' && plq_k90_boot_b_bio != NULL && bio == plq_k90_boot_b_bio);
    return allowed && bio && bio->write_blocks ? bio->write_blocks(bio, media_id, lba, size, buf) :
        (EFI_ERROR_BIT | 8ULL);
}
'''


def one(text, old, new):
    if text.count(old) != 1:
        raise ValueError('candidate source anchor changed: ' + old[:80])
    return text.replace(old, new, 1)


def prepare(destination):
    hashes = study.stage(destination)
    v54_data = (study.ROOT / 'devices/ace6/identity_v54.h').read_bytes()
    hashes['ace6/identity_v54.h'] = study.sha(v54_data)
    (destination / 'identity_v54.h').write_bytes(v54_data)

    path = destination / 'loader.c'
    text = path.read_text()
    text = one(text, study.STUB, PROTOTYPE)
    text = one(
        text,
        '#include "identity_v57.h"     /* ... or the iPhone 17 (iPhone18,3) for iOS 26: mkidentity.py --prefix v57_ */',
        '#include "identity_v57.h"     /* ... or the iPhone 17 (iPhone18,3) for iOS 26: mkidentity.py --prefix v57_ */\n'
        '#include "identity_v54.h"',
    )
    path.write_text(text)

    path = destination / 'loader_01_base_log_dt.inc'
    text = path.read_text()
    text = one(text, '#define PAYLOAD_BASE        0xF0000000ULL', '#define PAYLOAD_BASE        0xC0000000ULL')
    text = one(text, '#define PANIC_LOG_BASE      0xF3700000ULL', '#define PANIC_LOG_BASE      0xC3700000ULL')
    old_find = text[text.index('static efi_block_io *\nfind_partition_named('):
                    text.index('\n/* F09LW-BEGIN')]
    text = one(text, old_find,
               'static efi_block_io *find_partition_named(const char16 *want, unsigned want_len);\n')
    v57_entry = ('\t{ "v57", "t8150", 0x8150, 0x08, IDENTITY_TABLE(v57_identity_root), IDENTITY_TABLE(v57_identity_product),\n'
                 '\t  IDENTITY_TABLE(v57_identity_haptics), IDENTITY_TABLE(v57_identity_camera), IDENTITY_TABLE(v57_identity_buttons),\n'
                 '\t  IDENTITY_TABLE(v57_identity_audio) },')
    v54_entry = ('\t{ "v54", "t8150", 0x8150, 0x0e, IDENTITY_TABLE(v54_identity_root), IDENTITY_TABLE(v54_identity_product),\n'
                 '\t  IDENTITY_TABLE(v54_identity_haptics), IDENTITY_TABLE(v54_identity_camera), IDENTITY_TABLE(v54_identity_buttons),\n'
                 '\t  IDENTITY_TABLE(v57_identity_audio) },')
    text = one(text, v57_entry, v57_entry + '\n' + v54_entry)
    path.write_text(text)

    path = destination / 'slot_choice.h'
    text = path.read_text()
    old_detect = text[text.index('static int\nboot_image_is_loader('):
                      text.index('\n/*\n * Exactly one boot partition')]
    new_detect = '''static int
boot_image_is_loader(const uint8_t *head, uint64_t len)
{
\tif (len < 4096u + 3u || memcmp(head, "ANDROID!", 8) != 0) {
\t\treturn 0;
\t}
\tuint32_t ksize = *(const uint32_t *)(head + 8);
\tuint32_t rsize = *(const uint32_t *)(head + 12);
\tuint32_t hsize = *(const uint32_t *)(head + 20);
\tuint32_t version = *(const uint32_t *)(head + 40);
\tif (version != 4u || rsize != 0u || hsize != 1584u ||
\t    ksize < (4u << 20) || ksize >= (64u << 20)) {
\t\treturn 0;
\t}
\tif (memcmp(head + 44, "plq110.xnuloader=1", 19) != 0) {
\t\treturn 0;
\t}
\treturn head[4096] == 0x1f && head[4097] == 0x8b && head[4098] == 0x08;
}
'''
    path.write_text(one(text, old_detect, new_detect))

    path = destination / 'loader_03_ufs_block_watch.inc'
    text = path.read_text()
    anchor = '#include "ace6/loader-k90-ufs-uefi.h"'
    text = one(text, anchor, anchor + '\n' + POLICY)
    start = text.index('static void\nblock_start(void)')
    end = text.index('\n/*\n * Whether the storage could have more than one request', start)
    text = text[:start] + '''static efi_block_io *
find_partition_named(const char16 *want, unsigned want_len)
{
\tif (!want || want_len <= 1u || want_len > sizeof(block_shared.part[0].name)) return NULL;
\tfor (uint32_t i = 0; i < block_shared.parts && i < BLOCK_MAX_PARTS; i++) {
\t\tif (block_shared.part[i].flags & BLOCK_PART_UNIT) continue;
\t\tint match = 1;
\t\tfor (unsigned k = 0; k < want_len; k++) {
\t\t\tif (want[k] > 0x7fu || (uint8_t)want[k] != (uint8_t)block_shared.part[i].name[k]) {
\t\t\t\tmatch = 0;
\t\t\t\tbreak;
\t\t\t}
\t\t}
\t\tif (match) return block_bios[i];
\t}
\treturn NULL;
}

static void
block_start(void)
{
    if (block_enabled) return;\n    if (!plq_k90_storage_start()) print("PLQ110 UFS bootstrap failed; storage unavailable\\n");
}
''' + text[end:]
    path.write_text(text)

    path = destination / 'loader_slots.inc'
    text = path.read_text()
    old_guid = '''\tstatic const uint8_t inactive_guid[16] = {
\t\t0xd4, 0x6c, 0x03, 0x77, 0xd5, 0x03, 0xbb, 0x42,
\t\t0x8e, 0xd1, 0x37, 0xe5, 0xa8, 0x8b, 0xaa, 0x34
\t};'''
    new_guid = old_guid + '''
\tstatic const uint8_t inactive_guid0[16] = {
\t\t0x53, 0xb8, 0x3a, 0xfe, 0x66, 0x5b, 0x4a, 0x4d,
\t\t0xbf, 0x85, 0x8d, 0x90, 0xaf, 0x1c, 0x2c, 0x4a
\t};'''
    text = one(text, old_guid, new_guid)
    text = one(text,
               'if (len < 3 || pi[(len - 2) * 2] != \'_\' || pi[(len - 2) * 2 + 1] != 0 ||\n\t\t    pi[(len - 1) * 2] != \'a\' || pi[(len - 1) * 2 + 1] != 0) {\n\t\t\tcontinue;\n\t\t}',
               'if (len < 3 || pi[(len - 2) * 2] != \'_\' || pi[(len - 2) * 2 + 1] != 0 ||\n'
               '\t\t    pi[(len - 1) * 2] != \'a\' || pi[(len - 1) * 2 + 1] != 0) {\n\t\t\tcontinue;\n\t\t}\n'
               '\t\tif (len == 8 && pi[0] == \'s\' && pi[2] == \'p\' && pi[4] == \'l\' &&\n'
               '\t\t    pi[6] == \'a\' && pi[8] == \'s\' && pi[10] == \'h\') {\n\t\t\tcontinue;\n\t\t}')
    old_swap = '''\t\t\t\t/* Only swap A/B pairs where the target slot currently holds the inactive GUID. */
\t\t\t\tif (memcmp(et, inactive_guid, 16) == 0 && memcmp(eo, inactive_guid, 16) != 0) {
\t\t\t\t\tuint8_t tmp[16];
\t\t\t\t\tmemcpy(tmp, ei, 16);
\t\t\t\t\tmemcpy(ei, ej, 16);
\t\t\t\t\tmemcpy(ej, tmp, 16);
\t\t\t\t\tswapped++;
\t\t\t\t\tint is_boot = (len == 6 && pi[0] == 'b' && pi[2] == 'o' && pi[4] == 'o' && pi[6] == 't');
\t\t\t\t\tuint64_t keep_t = *(uint64_t *)(et + 48) & 0x1000000000000001ULL;
\t\t\t\t\tuint64_t keep_o = *(uint64_t *)(eo + 48) & 0x1000000000000001ULL;
\t\t\t\t\t*(uint64_t *)(et + 48) = is_boot ? 0x006f000000000000ULL : (keep_t | 0x007f000000000000ULL);
\t\t\t\t\t*(uint64_t *)(eo + 48) = is_boot ? 0x006a000000000000ULL : (keep_o | 0x00c4000000000000ULL);
\t\t\t\t}'''
    new_swap = '''\t\t\t\t/* Swap A/B pairs where target holds LUN4 or LUN0 inactive GUID and other holds an active GUID. */
\t\t\t\tint t_inact = (memcmp(et, inactive_guid, 16) == 0 || memcmp(et, inactive_guid0, 16) == 0);
\t\t\t\tint o_inact = (memcmp(eo, inactive_guid, 16) == 0 || memcmp(eo, inactive_guid0, 16) == 0);
\t\t\t\tif (t_inact && !o_inact) {
\t\t\t\t\tuint8_t tmp[16];
\t\t\t\t\tmemcpy(tmp, ei, 16);
\t\t\t\t\tmemcpy(ei, ej, 16);
\t\t\t\t\tmemcpy(ej, tmp, 16);
\t\t\t\t\tswapped++;
\t\t\t\t\tint is_boot = (len == 6 && pi[0] == 'b' && pi[2] == 'o' && pi[4] == 'o' && pi[6] == 't');
\t\t\t\t\tuint64_t attr_t = *(uint64_t *)(et + 48);
\t\t\t\t\tuint64_t attr_o = *(uint64_t *)(eo + 48);
\t\t\t\t\tuint64_t keep_t = attr_t & 0x1000000000000001ULL;
\t\t\t\t\tuint64_t keep_o = attr_o & 0x1000000000000001ULL;
\t\t\t\t\tif (is_boot) {
\t\t\t\t\t\t*(uint64_t *)(et + 48) = 0x007f000000000000ULL;
\t\t\t\t\t\t*(uint64_t *)(eo + 48) = 0x007a000000000000ULL;
\t\t\t\t\t} else if ((attr_o & 0x00ff000000000000ULL) == 0x0004000000000000ULL &&
\t\t\t\t\t    (attr_t & 0x00ff000000000000ULL) == 0ULL) {
\t\t\t\t\t\t*(uint64_t *)(et + 48) = keep_t | 0x0004000000000000ULL;
\t\t\t\t\t\t*(uint64_t *)(eo + 48) = keep_o;
\t\t\t\t\t} else {
\t\t\t\t\t\t*(uint64_t *)(et + 48) = keep_t | 0x007f000000000000ULL;
\t\t\t\t\t\t*(uint64_t *)(eo + 48) = keep_o | 0x007a000000000000ULL;
\t\t\t\t\t}
\t\t\t\t}'''
    text = one(text, old_swap, new_swap)
    text = one(text,
               'gpt_write_slot_entries(efi_block_io *bio, uint8_t *header, uint64_t num_blocks,\n    uint32_t entries_crc)',
               'gpt_write_slot_entries(efi_block_io *bio, uint8_t *header, uint64_t num_blocks,\n    uint64_t backup_entries_lba, uint32_t entries_crc)')
    text = one(text, 'uint64_t backup_entries_lba = backup_lba - num_blocks;\n', '')
    text = one(text,
               '\tuint64_t num_blocks = (total_bytes + bs - 1) / bs;\n',
               '\tuint64_t num_blocks = (total_bytes + bs - 1) / bs;\n'
               '\tif (EFI_ERROR(bio->read_blocks(bio, bio->media->media_id, backup_lba, bs, ufs_buffer)) ||\n'
               '\t    memcmp(ufs_buffer, "EFI PART", 8) != 0) return 0;\n'
               '\tuint64_t backup_entries_lba = *(uint64_t *)(ufs_buffer + 72);\n'
               '\tif (backup_entries_lba <= last_usable || backup_entries_lba + num_blocks > backup_lba) return 0;\n')
    text = one(text,
               '\t\t*(uint64_t *)(boot_a + 48) = target_slot == \'a\' ? 0x006f000000000000ULL : 0x006a000000000000ULL;\n'
               '\t\t*(uint64_t *)(boot_b + 48) = target_slot == \'b\' ? 0x006f000000000000ULL : 0x006a000000000000ULL;',
               '\t\t*(uint64_t *)(boot_a + 48) = target_slot == \'a\' ? 0x007f000000000000ULL : 0x007a000000000000ULL;\n'
               '\t\t*(uint64_t *)(boot_b + 48) = target_slot == \'b\' ? 0x007f000000000000ULL : 0x007a000000000000ULL;')
    text = one(text,
               '!gpt_write_slot_entries(bio, header, num_blocks, entries_crc)',
               '!gpt_write_slot_entries(bio, header, num_blocks, backup_entries_lba, entries_crc)')
    old_maint = '''\tif (loader_slot && !slot_apply_active(loader_slot))
\t\tprint("slot: could not maintain loader GPT\\n");'''
    new_maint = '''\tif (loader_slot) {
\t\tuint32_t lun = 0;
\t\tuint32_t expected_lun = (loader_slot == 'a') ? 1u : 2u;
\t\tif (!plq110_ro_hc_boot_lun_get(&plq_k90_host, &lun) || lun != expected_lun) {
\t\t\tprint("slot: loader GPT left as it is (lun=%d expected=%d)\\n",
\t\t\t    (uint64_t)lun, (uint64_t)expected_lun);
\t\t\treturn;
\t\t}
\t\tif (!slot_apply_active(loader_slot))
\t\t\tprint("slot: could not maintain loader GPT\\n");
\t}'''
    text = one(text, old_maint, new_maint)
    path.write_text(text)

    path = destination / 'loader_06b_android_slot.inc'
    text = path.read_text()
    old_slot_fn = text[text.index('static const char *\nslot_set_active_other(void)'):]
    new_slot_fn = '''static const char *
slot_set_active_other(void)
{
\tif (!android_slot) return NULL;
\tuint32_t lun = 0;
\tuint32_t target = (android_slot == 'a') ? 1u : 2u;
\tif (!plq110_ro_hc_boot_lun_get(&plq_k90_host, &lun))
\t\treturn "UFS Boot LUN read failed";
\tif (!slot_apply_active(android_slot))
\t\treturn "Android slot GPT update failed";
\tif (lun != target && !plq110_ro_hc_boot_lun_set(&plq_k90_host, target))
\t\treturn "UFS Boot LUN update failed";
\tprint("slot: PLQ110 Android Boot LUN %d verified\\n", (uint64_t)target);
\treturn NULL;
}
'''
    path.write_text(one(text, old_slot_fn, new_slot_fn))

    path = destination / 'loader_05_layout_run_kernel.inc'
    text = path.read_text()
    anchor = '''choose_window(const struct payload_info *pi)
{
'''
    text = one(text, anchor, anchor + '''
    if (win_size) return win_base == 0x900000000ULL && win_size == 0x180000000ULL;
    if ((pi->max_mem && pi->max_mem != 0x180000000ULL) || !plq_k90_reserved_window()) return 0;
    win_base = 0x900000000ULL;
    win_size = 0x180000000ULL;
    return 1;
''')
    anchor = '''run_kernel(int have_checkpoint, uint64_t checkpoint)
{
'''
    text = one(text, anchor, anchor + '''
    if (!block_enabled) { print("PLQ110 UFS unavailable: kernel not started\\n"); return 0; }
''')
    text = one(text, 'if (*q == 0x545352444C554E58ULL /* "XNULDRST" */) {',
               'if (*q == 0x545352444C554E58ULL && q + 3 < (uint64_t *)kern_hi &&\n'
               '            q[1] == 0 && q[2] == 0 && q[3] == 0) {')
    anchor = 'dt_prop_str(&w, "platform-name", id->platform);'
    text = one(text, anchor, anchor + '''
    static const char plq_compatible[] = "qcom,sun-mtp\\0qcom,sun\\0qcom,sunp-mtp\\0qcom,sunp\\0qcom,mtp";
    dt_prop_str(&w, "plq110-board", "OnePlus Ace 6 PLQ110");
    dt_prop(&w, "plq110-compatible", plq_compatible, sizeof(plq_compatible));''')
    text = one(text, 'dt_prop_padded(&w, "model-number", "MQAC2", 32);',
               'dt_prop_padded(&w, "model-number", str_eq(id->name, "v54") ? "MFY94" : "MQAC2", 32);')
    text = one(text, 'dt_prop_padded(&w, "regulatory-model-number", "A1865", 32);',
               'dt_prop_padded(&w, "regulatory-model-number", str_eq(id->name, "v54") ? "A3257" : "A1865", 32);')
    path.write_text(text)

    path = destination / 'loader_06a_screen_ui.inc'
    text = path.read_text()
    text = one(text, 'uint32_t opc = (count > 4) ? 1u : 13u, status = 0;',
               'uint32_t opc = 1u, status = 0;')
    text = one(text, 'if (ppid == 0x013u && ctx->pon_ch < 0) ctx->pon_ch = (int)n;\n\t\tif (ppid == 0x18du && ctx->pin_ch < 0) ctx->pin_ch = (int)n;',
               'uint32_t owner = *(volatile uint32_t *)(SPMI_ARB_CORE + 0x2d000u + 4u * n);\n'
               '\t\tif (ppid == 0x013u && (ctx->pon_ch < 0 || !(owner & 7u))) ctx->pon_ch = (int)n;\n'
               '\t\tif (ppid == 0x18du && (ctx->pin_ch < 0 || !(owner & 7u))) ctx->pin_ch = (int)n;')
    fallback = """if (boot_fallback_active &&
\t    READ_SYSREG(CNTVCT_EL0) - host_last_cmd > 120 * READ_SYSREG(CNTFRQ_EL0)) {
\t\treboot();
\t}"""
    text = one(text, fallback, '/* Keep the recovery console resident until the user chooses to restart. */')
    text = one(text, 'if (SCREEN.base != platform_annibale.fb_base) return;',
               'if (SCREEN.base != 0xfc800000ULL) return;')
    text = one(text, 'ctx->vol_down.usable = 1;\n\t\tctx->vol_down.last = (rt & 0x40u) != 0;\n\t\tctx->vol_down.live = !ctx->vol_down.last;',
               'ctx->vol_up.usable = 1;\n\t\tctx->vol_up.last = (rt & 0x40u) != 0;\n\t\tctx->vol_up.live = !ctx->vol_up.last;')
    text = one(text, 'ctx->vol_up.usable = 1;\n\t\tctx->vol_up.last = (rt & 0x01u) == 0;\n\t\tctx->vol_up.live = !ctx->vol_up.last;',
               'ctx->vol_down.usable = 1;\n\t\tctx->vol_down.last = (rt & 0x01u) == 0;\n\t\tctx->vol_down.live = !ctx->vol_down.last;')
    text = one(text, '(spmi_btns.pwr.usable || spmi_btns.vol_down.usable)', '(spmi_btns.pwr.usable || spmi_btns.vol_up.usable)')
    text = one(text, 'down_edge = spmi_btn_edge(&spmi_btns.vol_down, (rt & 0x40u) != 0);',
               'up_edge = spmi_btn_edge(&spmi_btns.vol_up, (rt & 0x40u) != 0);')
    text = one(text, 'if (spmi_btns.vol_up.usable &&\n\t\t\t    spmi_obsrv_read(spmi_btns.pin_ch',
               'if (spmi_btns.vol_down.usable &&\n\t\t\t    spmi_obsrv_read(spmi_btns.pin_ch')
    text = one(text, 'up_edge = spmi_btn_edge(&spmi_btns.vol_up, (rt & 0x01u) == 0);',
               'down_edge = spmi_btn_edge(&spmi_btns.vol_down, (rt & 0x01u) == 0);')
    text = one(text, 'const char *sub = "REDMI K90  -  Select Boot System";',
               'const char *sub = "ONEPLUS ACE 6  -  Select Boot System";')
    text = one(text, 'while (!usb_connected && boot_menu_active && ui_now() - start_time < (freq * 3) / 2) {',
               'while (USB != NULL && !usb_connected && boot_menu_active && ui_now() - start_time < (freq * 3) / 2) {')
    usb_diag_fn = '''struct plq_usb_report_hdr {
\tuint64_t magic;
\tuint64_t status;
\tuint32_t code, phase;
\tuint32_t clocks[5];
\tuint32_t gdsc, reset, phy_reset;
\tuint32_t phy_common, phy_utmi, phy_ctrl2;
\tuint32_t core_id, usb2_cfg, smmu_id0, smmu_cr0, matches, smr, s2cr, index;
\tuint32_t groups, scanned, valid;
\tuint32_t ctx_code;
\tuint32_t ctx_rest[14];
\tuint32_t ctx_pad;
\tuint64_t ctx_u64[3];
\tuint32_t wrap[6];
\tuint64_t events_seen;
\tuint32_t last_event;
};

static void
plq_append_str(char *buf, uint32_t cap, uint32_t *pos, const char *s)
{
\twhile (*s && *pos + 1u < cap) {
\t\tbuf[(*pos)++] = *s++;
\t}
\tbuf[*pos] = 0;
}

static void
plq_append_hex32(char *buf, uint32_t cap, uint32_t *pos, uint32_t v)
{
\tstatic const char hex[] = "0123456789abcdef";
\tfor (int sh = 28; sh >= 0 && *pos + 1u < cap; sh -= 4) {
\t\tbuf[(*pos)++] = hex[(v >> sh) & 0xfu];
\t}
\tbuf[*pos] = 0;
}

static void
plq_append_hex_u8(char *buf, uint32_t cap, uint32_t *pos, uint32_t v)
{
\tstatic const char hex[] = "0123456789abcdef";
\tif (*pos + 1u < cap) buf[(*pos)++] = hex[(v >> 4) & 0xfu];
\tif (*pos + 1u < cap) buf[(*pos)++] = hex[v & 0xfu];
\tbuf[*pos] = 0;
}

static void
plq110_usb_diag_format(char *buf, uint32_t cap)
{
\tstatic const efi_guid rep_guid = { 0xa3a94d3e, 0xb7a1, 0x4739, { 0x91, 0x49, 0x7a, 0x94, 0x37, 0x6f, 0x31, 0x63 } };
\tstruct plq_usb_report_hdr *rep = NULL;
\tuint32_t pos = 0;

\tif (cap == 0) return;
\tbuf[0] = 0;
\tif (USB != NULL) {
\t\tplq_append_str(buf, cap, &pos, "USB: READY");
\t\treturn;
\t}
\tif (EFI_ERROR(BS->locate_protocol(&rep_guid, NULL, (void **)&rep)) ||
\t    rep == NULL || rep->magic != 0x3154525052365341ULL) {
\t\tplq_append_str(buf, cap, &pos, "USB: NO REPORT");
\t\treturn;
\t}
\tplq_append_str(buf, cap, &pos, "USB P");
\tplq_append_hex_u8(buf, cap, &pos, rep->phase);
\tplq_append_str(buf, cap, &pos, " C");
\tplq_append_hex_u8(buf, cap, &pos, rep->code);
\tif (rep->phase == 1) {
\t\tfor (int i = 0; i < 5; i++) {
\t\t\tplq_append_str(buf, cap, &pos, " ");
\t\t\tplq_append_hex32(buf, cap, &pos, rep->clocks[i]);
\t\t}
\t} else if (rep->phase == 2) {
\t\tplq_append_str(buf, cap, &pos, " G=");
\t\tplq_append_hex32(buf, cap, &pos, rep->gdsc);
\t\tplq_append_str(buf, cap, &pos, " R=");
\t\tplq_append_hex32(buf, cap, &pos, rep->reset);
\t\tplq_append_str(buf, cap, &pos, " PR=");
\t\tplq_append_hex32(buf, cap, &pos, rep->phy_reset);
\t} else if (rep->phase == 3) {
\t\tplq_append_str(buf, cap, &pos, " PHY=");
\t\tplq_append_hex32(buf, cap, &pos, rep->phy_common);
\t\tplq_append_str(buf, cap, &pos, "/");
\t\tplq_append_hex32(buf, cap, &pos, rep->phy_utmi);
\t\tplq_append_str(buf, cap, &pos, "/");
\t\tplq_append_hex32(buf, cap, &pos, rep->phy_ctrl2);
\t} else if (rep->phase == 4) {
\t\tplq_append_str(buf, cap, &pos, " ID=");
\t\tplq_append_hex32(buf, cap, &pos, rep->core_id);
\t\tplq_append_str(buf, cap, &pos, " CFG=");
\t\tplq_append_hex32(buf, cap, &pos, rep->usb2_cfg);
\t} else if (rep->phase == 7) {
\t\tplq_append_str(buf, cap, &pos, " L");
\t\tplq_append_hex_u8(buf, cap, &pos, plq_usb_start_stage);
\t\tplq_append_str(buf, cap, &pos, " B");
\t\tplq_append_hex_u8(buf, cap, &pos, (uint32_t)rep->status);
\t\tplq_append_str(buf, cap, &pos, " E=");
\t\tplq_append_hex32(buf, cap, &pos, (uint32_t)(plq_usb_start_status >> 32));
\t\tplq_append_hex32(buf, cap, &pos, (uint32_t)plq_usb_start_status);
\t} else {
\t\tplq_append_str(buf, cap, &pos, " M=");
\t\tplq_append_hex32(buf, cap, &pos, rep->matches);
\t\tplq_append_str(buf, cap, &pos, " S2=");
\t\tplq_append_hex32(buf, cap, &pos, rep->s2cr);
\t\tplq_append_str(buf, cap, &pos, " CTX=");
\t\tplq_append_hex32(buf, cap, &pos, rep->ctx_code);
\t}
}

static void
plq110_usb_diag2_format(char *buf, uint32_t cap)
{
\tstatic const efi_guid rep_guid = { 0xa3a94d3e, 0xb7a1, 0x4739, { 0x91, 0x49, 0x7a, 0x94, 0x37, 0x6f, 0x31, 0x63 } };
\tstruct plq_usb_report_hdr *rep = NULL;
\tuint32_t pos = 0;

\tif (cap == 0) return;
\tbuf[0] = 0;
\tif (USB != NULL) return;
\tif (EFI_ERROR(BS->locate_protocol(&rep_guid, NULL, (void **)&rep)) ||
\t    rep == NULL || rep->magic != 0x3154525052365341ULL || rep->phase != 7) {
\t\treturn;
\t}
\tplq_append_str(buf, cap, &pos, "T=");
\tplq_append_hex32(buf, cap, &pos, rep->last_event);
\tplq_append_str(buf, cap, &pos, " Q=");
\tplq_append_hex32(buf, cap, &pos, *(volatile uint32_t *)0x0a6f8808ULL);
\tplq_append_str(buf, cap, &pos, " G2=");
\tplq_append_hex32(buf, cap, &pos, *(volatile uint32_t *)0x0a60c200ULL);
\tplq_append_str(buf, cap, &pos, " P3=");
\tplq_append_hex32(buf, cap, &pos, *(volatile uint32_t *)0x0a60c2c0ULL);
}

static void
ui_draw_menu(int choice, int countdown, int user_interacted)'''
    text = one(text, 'static void\nui_draw_menu(int choice, int countdown, int user_interacted)', usb_diag_fn)
    text = one(text, 'ui_draw_menu_note(menu_kernel_text, 1608);',
               'ui_draw_menu_note(menu_kernel_text, 1608);\n'
               '\tchar usb_line[80], usb_line2[80];\n'
               '\tplq110_usb_diag_format(usb_line, sizeof(usb_line));\n'
               '\tui_draw_menu_note(usb_line, 1656);\n'
               '\tplq110_usb_diag2_format(usb_line2, sizeof(usb_line2));\n'
               '\tif (usb_line2[0]) ui_draw_menu_note(usb_line2, 1704);')
    path.write_text(text)

    path = destination / 'loader_spmi_reboot_private.h'
    text = path.read_text()
    text = one(text, 'if (SCREEN.base != platform_annibale.fb_base) return 0;',
               'if (SCREEN.base != 0xfc800000ULL) return 0;')
    path.write_text(text)

    path = destination / 'loader_06_usb_entry.inc'
    text = path.read_text()
    text = one(text, 'static int\nusb_start(void)\n{',
               'static uint32_t plq_usb_start_stage;\nstatic efi_status plq_usb_start_status;\n\n'
               'static int\nusb_start(void)\n{')
    text = one(text, '\tif (EFI_ERROR(BS->locate_protocol(&usb_guid, NULL, &interface))) {',
               '\tplq_usb_start_stage = 1;\n'
               '\tplq_usb_start_status = BS->locate_protocol(&usb_guid, NULL, &interface);\n'
               '\tif (EFI_ERROR(plq_usb_start_status)) {')
    text = one(text, '\tefi_status s = device->start_ex(&set);',
               '\tplq_usb_start_stage = 2;\n'
               '\tefi_status s = device->start_ex(&set);\n'
               '\tplq_usb_start_status = s;')
    text = one(text, '\tif (EFI_ERROR(device->allocate_transfer_buffer(USB_CHUNK, &rx)) ||\n'
               '\t    EFI_ERROR(device->allocate_transfer_buffer(USB_CHUNK, &tx))) {',
               '\tplq_usb_start_stage = 3;\n'
               '\tplq_usb_start_status = device->allocate_transfer_buffer(USB_CHUNK, &rx);\n'
               '\tif (!EFI_ERROR(plq_usb_start_status)) {\n'
               '\t\tplq_usb_start_stage = 4;\n'
               '\t\tplq_usb_start_status = device->allocate_transfer_buffer(USB_CHUNK, &tx);\n'
               '\t}\n'
               '\tif (EFI_ERROR(plq_usb_start_status)) {')
    text = one(text, '\tUSB = device;\n\tprint("usb: started\\n");',
               '\tUSB = device;\n\tplq_usb_start_stage = 5;\n\tprint("usb: started\\n");')
    text = one(text, 'skip_ufs_arbitration = (PLAT == &platform_annibale);', 'skip_ufs_arbitration = 0;')
    text = one(text, '\twdt_arm();', '\t/* No K90 watchdog on PLQ110. */')
    text = one(text,
               '\t\tif (boot_fallback_active && (usb_out_lost || usb_in_lost)) {\n\t\t\treboot();\n\t\t}',
               '\t\t/* Keep recovery screen resident on USB fault; no automatic reboot. */')
    slotinfo = '''\t\t} else if (str_eq(cmd, "oem usbdiag")) {
\t\t\tchar usb_line[80];
\t\t\tplq110_usb_diag_format(usb_line, sizeof(usb_line));
\t\t\tfb_reply("INFO", usb_line);
\t\t\tfb_reply("OKAY", "");
\t\t} else if (str_eq(cmd, "oem slotinfo")) {
\t\t\tuint32_t mark = log_len, boot_lun = 0;
\t\t\tchar ls[2] = { loader_slot ? loader_slot : '-', 0 };
\t\t\tchar as[2] = { android_slot ? android_slot : '-', 0 };
\t\t\tint lun_ok = plq110_ro_hc_boot_lun_get(&plq_k90_host, &boot_lun);
\t\t\tprint("loader=%s android=%s parts=%d lun=%d", ls, as,
\t\t\t    (uint64_t)block_shared.parts, lun_ok ? (uint64_t)boot_lun : 99ULL);
\t\t\tlog_buf[log_len] = 0;
\t\t\tfb_reply("INFO", log_buf + mark);
\t\t\tlog_len = mark;
\t\t\tfb_reply("OKAY", "");
\t\t} else if (starts_with(cmd, "oem log")) {'''
    text = one(text, '\t\t} else if (starts_with(cmd, "oem log")) {', slotinfo)
    old_menu = '''\tint menu_choice = nvram_fastboot_consume() ? MENU_CHOICE_FASTBOOT : ui_boot_menu();
\tif (menu_choice == MENU_CHOICE_ANDROID) {
\t\tconst char *err = slot_set_active_other();
\t\tif (!err) reboot();
\t\tprint("slot: Android boot failed: %s\\n", err);
\t\tset_result("android-slot-failed", 0, 0);
\t}'''
    new_menu = '''\tint menu_choice;
\tfor (;;) {
\t\tmenu_choice = nvram_fastboot_consume() ? MENU_CHOICE_FASTBOOT : ui_boot_menu();
\t\tif (menu_choice == MENU_CHOICE_FASTBOOT && USB == NULL && !usb_start()) {
\t\t\tslot_maintain_current();
\t\t\tcontinue;
\t\t}
\t\tbreak;
\t}
\tif (menu_choice == MENU_CHOICE_ANDROID) {
\t\tconst char *err = slot_set_active_other();
\t\tif (!err) reboot();
\t\tprint("slot: Android boot failed: %s\\n", err);
\t\tset_result("android-slot-failed", 0, 0);
\t\tboot_fallback_enter();
\t}'''
    text = one(text, old_menu, new_menu)
    old_poweroff = '''\t\t\tstatus = psci_call(PSCI_SYSTEM_OFF, 0, 0, 0);
\t\t\tprint("PSCI SYSTEM_OFF returned %d\\n", (uint64_t)status);
\t\t\tset_result("poweroff-failed", (uint64_t)status, 0);'''
    new_poweroff = '''\t\t\tstatus = psci_call(PSCI_SYSTEM_OFF, 0, 0, 0);
\t\t\tprint("PSCI SYSTEM_OFF returned %d\\n", (uint64_t)status);
\t\t\tif (!kernel_resources_held && !firmware_fault && ST && ST->rt && ST->rt->reset_system) {
\t\t\t\thc_take_back("before poweroff");
\t\t\t\tST->rt->reset_system(2 /* EfiResetShutdown */, 0, 0, NULL);
\t\t\t}
\t\t\tset_result("poweroff-failed", (uint64_t)status, 0);'''
    text = one(text, old_poweroff, new_poweroff)
    path.write_text(text)
    return hashes


def main():
    study.BUILD.mkdir(parents=True, exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix='ace6-k90-loader-candidate-', dir=study.BUILD))
    hashes = prepare(destination)
    clang, linker = study.BIN / 'clang', study.BIN / 'lld-link'
    commands = [
        [str(clang), '--target=aarch64-unknown-windows', '-ffreestanding', '-fno-builtin',
         '-fno-stack-protector', '-fshort-wchar', '-mgeneral-regs-only', '-O1', '-Wall', '-Wextra',
         '-Wno-unused-parameter', '-DDIRECT_PHONE_PLAT', '-DLOADER_VERSION="ace6-candidate"',
         '-c', 'loader.c', '-o', 'loader.obj'],
        [str(linker), '/subsystem:efi_application', '/entry:efi_main', '/nodefaultlib',
         '/base:0xA1000000', '/out:loader-candidate.efi', 'loader.obj'],
    ]
    with (destination / 'build.log').open('w') as log:
        for command in commands:
            subprocess.run(command, cwd=destination, env=dict(os.environ, ZERO_AR_DATE='1'),
                           stdout=log, stderr=subprocess.STDOUT, check=True)
    artifact = destination / 'loader-candidate.efi'
    report = {'purpose': 'PLQ110 B-slot resident candidate; not a boot image', 'device_tested': False,
              'writes_limited_to': ['darwin_var', 'darwin_nvram', 'lun0_gpt', 'lun4_gpt', 'ufs_boot_lun', 'boot_b_when_loader'],
              'source_sha256': hashes, 'efi_sha256': hashlib.sha256(artifact.read_bytes()).hexdigest()}
    (destination / 'candidate.json').write_text(json.dumps(report, indent=2) + '\n')
    print(destination)


if __name__ == '__main__':
    main()
