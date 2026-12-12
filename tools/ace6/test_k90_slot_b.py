"""Host tests for PLQ110 persistent B-slot UFS Query UPIU, LUN 4 GPT guard, slot round-trip, and image detection."""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
_ENV_BACKUP = os.environ.get('ACE6_BACKUP_DIR') or os.environ.get('BACKUP_DIR')
BACKUP = (
    Path(_ENV_BACKUP).expanduser()
    if _ENV_BACKUP
    else (ROOT / 'ace6-backup' if (ROOT / 'ace6-backup/lun4-gpt-tail.bin').is_file()
          else ROOT / 'out/ace6/observations/mac-ab-slot-inspect-20261208')
)
LUN0_SEC_HDR = ROOT / 'out/ace6/observations/mac-darwin-32g-commit-20261204T090126919493Z/after-secondary-header.bin'
CANDIDATE_MOD_PATH = ROOT / 'tools/ace6/mac/local/k90_loader_candidate.py'


def load_candidate_mod():
    local_dir = str(CANDIDATE_MOD_PATH.parent)
    if local_dir not in sys.path:
        sys.path.insert(0, local_dir)
    spec = importlib.util.spec_from_file_location('k90_loader_candidate', CANDIDATE_MOD_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


HARNESS_C = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EFIAPI
#define EFI_ERROR_BIT (1ULL << 63)
#define EFI_ERROR(s) (((int64_t)(s)) < 0)
#define BLOCK_BUFFER_SIZE 65536u
#define BLOCK_MAX_PARTS 160u
#define BLOCK_MAGIC 0x4b4c424du
#define BLOCK_VERSION 1u
#define BLOCK_PART_UNIT 1u

typedef uint64_t efi_status;
typedef uint16_t char16;

typedef struct {
    uint32_t media_id;
    uint8_t removable;
    uint8_t present;
    uint8_t logical;
    uint8_t read_only;
    uint8_t write_caching;
    uint32_t block_size;
    uint32_t io_align;
    uint64_t last_block;
} efi_block_media;

typedef struct efi_block_io efi_block_io;
struct efi_block_io {
    uint64_t revision;
    efi_block_media *media;
    efi_status (EFIAPI *reset)(efi_block_io *, uint8_t);
    efi_status (EFIAPI *read_blocks)(efi_block_io *, uint32_t, uint64_t, uint64_t, void *);
    efi_status (EFIAPI *write_blocks)(efi_block_io *, uint32_t, uint64_t, uint64_t, void *);
    efi_status (EFIAPI *flush_blocks)(efi_block_io *);
};

struct loader_block_part {
    char name[32];
    uint64_t start_lba;
    uint64_t blocks;
    uint32_t block_size;
    uint8_t unit;
    uint8_t lun;
    uint8_t flags;
    uint8_t reserved;
};

struct loader_block {
    uint32_t magic, version, size, parts;
    uint64_t buffer_pa;
    uint32_t buffer_size;
    uint32_t reserved;
    struct {
        uint64_t hc_pa, area_pa;
        uint32_t area_size, ucd_offset, ucd_size, slots;
        uint32_t uefi_utrlba, uefi_utrlbau;
    } native;
    struct loader_block_part part[BLOCK_MAX_PARTS];
};

static struct loader_block block_shared;
static efi_block_io *block_bios[BLOCK_MAX_PARTS];
static int kernel_resources_held = 0;
static char loader_slot = 0;

static void print(const char *fmt, ...) { (void)fmt; }

static int str_eq(const char *a, const char *b) { return strcmp(a, b) == 0; }

#include "loader-k90-ufs-slot.h"
static struct plq110_ro_hc plq_k90_host;
#include "slot_choice.h"

static uint32_t ufs_crc32(const void *buf, uint64_t len) {
    return plq_gpt_crc((const uint8_t *)buf, (uint32_t)len, false);
}

static uint8_t ufs_buffer[65536] __attribute__((aligned(4096)));

static efi_block_io *plq_k90_unit0_bio, *plq_k90_unit4_bio, *plq_k90_boot_b_bio;
static int block_darwin_var_part = 1, block_darwin_nvram_part = 2;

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

static efi_status safe_read_blocks(efi_block_io *bio, uint64_t lba, uint64_t n, uint32_t bs, void *buf) {
    return bio->read_blocks(bio, bio->media->media_id, lba, n * bs, buf);
}
static efi_status safe_write_blocks(efi_block_io *bio, uint64_t lba, uint64_t n, uint32_t bs, const void *buf) {
    return plq_study_write_block(bio, bio->media->media_id, lba, n * bs, (void *)buf);
}

static int gpt_match_name(const uint8_t *entry, const char *ascii_name) {
    const uint8_t *pname = entry + 56;
    int len = 0;
    while (ascii_name[len]) {
        if (pname[len * 2] != (uint8_t)ascii_name[len] || pname[len * 2 + 1] != 0) return 0;
        len++;
    }
    return pname[len * 2] == 0 && pname[len * 2 + 1] == 0;
}

static uint8_t *gpt_find_entry(uint8_t *entries, uint32_t num_entries, uint32_t entry_size, const char *name) {
    for (uint32_t i = 0; i < num_entries; i++) {
        uint8_t *e = entries + i * entry_size;
        if (gpt_match_name(e, name)) return e;
    }
    return NULL;
}

static efi_block_io *lun_get_bio(uint16_t target_lun, const char *probe_part) {
    uint16_t target_unit = target_lun;
    for (uint32_t i = 0; i < block_shared.parts; i++) {
        if (!(block_shared.part[i].flags & BLOCK_PART_UNIT) &&
            str_eq(block_shared.part[i].name, probe_part)) {
            target_unit = block_shared.part[i].unit;
            break;
        }
    }
    for (uint32_t i = 0; i < block_shared.parts; i++) {
        if ((block_shared.part[i].flags & BLOCK_PART_UNIT) &&
            (block_shared.part[i].lun == target_lun || block_shared.part[i].unit == target_unit)) {
            return block_bios[i];
        }
    }
    return NULL;
}

static efi_block_io *lun4_get_bio(void) {
    return lun_get_bio(4, "boot_a");
}

#include "loader_slots.inc"

/* Simulated dual-LUN flash storage covering GPT windows + sentinel data blocks */
struct gpt_sim {
    uint8_t *lun0_head; /* LBA 0..15 */
    uint8_t *lun0_tail; /* LBA (lun0_blocks-16)..(lun0_blocks-1) */
    uint64_t lun0_blocks;
    uint8_t *lun4_head; /* LBA 0..7 */
    uint8_t *lun4_tail; /* LBA (lun4_blocks-8)..(lun4_blocks-1) */
    uint64_t lun4_blocks;
    uint64_t boot_b_start;
    uint8_t *boot_b_buf; /* 32 blocks at boot_b_start */
    uint32_t boot_lun;
    uint32_t regs[32];
    uint64_t clock;
    uint8_t *desc;
    uint8_t *dma;
    bool timeout;
    bool bad_query_rsp;
    unsigned writes_lun0;
    unsigned writes_lun4;
};

static struct gpt_sim *g_sim;

static uint8_t *sim_lba_ptr(struct gpt_sim *s, uint8_t lun, uint64_t lba) {
    if (lun == 0) {
        if (lba < 16) return s->lun0_head + lba * 4096u;
        if (lba >= s->lun0_blocks - 16 && lba < s->lun0_blocks)
            return s->lun0_tail + (lba - (s->lun0_blocks - 16)) * 4096u;
        return NULL;
    }
    if (lun == 4) {
        if (lba < 8) return s->lun4_head + lba * 4096u;
        if (lba >= s->lun4_blocks - 8 && lba < s->lun4_blocks)
            return s->lun4_tail + (lba - (s->lun4_blocks - 8)) * 4096u;
        if (s->boot_b_buf && lba >= s->boot_b_start && lba < s->boot_b_start + 32u)
            return s->boot_b_buf + (lba - s->boot_b_start) * 4096u;
        return NULL;
    }
    return NULL;
}

static uint32_t sim_rd(void *ctx, uint32_t reg) { return ((struct gpt_sim *)ctx)->regs[reg / 4]; }

static void sim_wr(void *ctx, uint32_t reg, uint32_t value) {
    struct gpt_sim *s = (struct gpt_sim *)ctx;
    if (reg == PLQ_RO_UTRLCNR) { s->regs[reg / 4] &= ~value; return; }
    s->regs[reg / 4] = value;
    if (reg != PLQ_RO_UTRLDBR || !value) return;
    if (s->timeout) return;
    uint32_t *utrd = (uint32_t *)(void *)s->desc;
    uint8_t *u = s->desc + PLQ_RO_UCD_OFFSET;
    uint32_t *prd = (uint32_t *)(void *)(u + PLQ_RO_PRDT_OFFSET);
    if (u[0] == 0x16u) {
        assert((utrd[0] >> 28) == 1u && ((utrd[0] >> 25) & 3u) == 0u);
        assert((utrd[7] & 0xffffu) == 0u);
        assert(u[13] == 0x00u);
        if (u[5] == 0x01u && u[12] == 0x03u) {
            u[512] = s->bad_query_rsp ? 0x21u : 0x36u;
            u[518] = 0x00u;
            u[524] = 0x03u;
            u[525] = 0x00u;
            u[532] = 0; u[533] = 0; u[534] = 0; u[535] = (uint8_t)s->boot_lun;
        } else if (u[5] == 0x81u && u[12] == 0x04u) {
            uint32_t val = ((uint32_t)u[20] << 24) | ((uint32_t)u[21] << 16) |
                           ((uint32_t)u[22] << 8) | u[23];
            assert(val == 1u || val == 2u);
            s->boot_lun = s->bad_query_rsp ? 1u : val;
            u[512] = 0x36u;
            u[518] = 0x00u;
            u[524] = 0x04u;
            u[525] = 0x00u;
            u[532] = 0; u[533] = 0; u[534] = 0; u[535] = (uint8_t)s->boot_lun;
        } else {
            assert(0 && "unexpected query upiu");
        }
        utrd[2] = 0;
        s->regs[reg / 4] = 0;
        return;
    }
    assert(u[0] == 0x01u);
    uint8_t lun = u[2];
    if (u[16] == 0x25u) {
        uint64_t blocks = (lun == 0) ? s->lun0_blocks : s->lun4_blocks;
        uint32_t last_lba = (uint32_t)(blocks - 1u);
        s->dma[0] = (uint8_t)(last_lba >> 24);
        s->dma[1] = (uint8_t)(last_lba >> 16);
        s->dma[2] = (uint8_t)(last_lba >> 8);
        s->dma[3] = (uint8_t)last_lba;
        s->dma[4] = 0; s->dma[5] = 0; s->dma[6] = 0x10; s->dma[7] = 0;
    } else if (u[16] == 0x28u) {
        uint32_t lba = ((uint32_t)u[18] << 24) | ((uint32_t)u[19] << 16) |
                       ((uint32_t)u[20] << 8) | u[21];
        uint8_t *src = sim_lba_ptr(s, lun, lba);
        assert(src != NULL);
        memcpy(s->dma, src, 4096u);
    } else if (u[16] == 0x2au) {
        assert(u[17] == 0x08u);
        assert(prd[3] == 4095u);
        uint32_t lba = ((uint32_t)u[18] << 24) | ((uint32_t)u[19] << 16) |
                       ((uint32_t)u[20] << 8) | u[21];
        uint8_t *dst = sim_lba_ptr(s, lun, lba);
        assert(dst != NULL);
        memcpy(dst, s->dma, 4096u);
        if (lun == 0) s->writes_lun0++; else s->writes_lun4++;
    } else if (u[16] == 0x35u) {
        assert((utrd[7] & 0xffffu) == 0u);
    } else {
        assert(0 && "unexpected scsi opcode");
    }
    utrd[2] = 0;
    u[512] = 0x21u;
    u[518] = 0;
    u[519] = 0;
    s->regs[reg / 4] = 0;
}

static void sim_cache(void *ctx, void *p, size_t n) { (void)ctx; assert(p && n); }
static uint64_t sim_now(void *ctx) { struct gpt_sim *s = ctx; s->clock += 1000000ULL; return s->clock; }

static uint8_t *slurp(const char *path, size_t *sz_out) {
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    assert(sz > 0);
    fseek(f, 0, SEEK_SET);
    uint8_t *b = (uint8_t *)malloc((size_t)sz);
    assert(b != NULL && fread(b, 1, (size_t)sz, f) == (size_t)sz);
    fclose(f);
    *sz_out = (size_t)sz;
    return b;
}

int main(int argc, char **argv) {
    assert(argc == 9);
    const char *lun0_head_p = argv[1];
    const char *lun0_tail_p = argv[2];
    uint64_t lun0_blocks = strtoull(argv[3], NULL, 10);
    const char *lun4_head_p = argv[4];
    const char *lun4_tail_p = argv[5];
    uint64_t lun4_blocks = strtoull(argv[6], NULL, 10);
    const char *out_dir = argv[7];
    const char *img_dir = argv[8];

    size_t l0h_sz = 0, l0t_sz = 0, l4h_sz = 0, l4t_sz = 0;
    struct gpt_sim sim = {0};
    sim.lun0_head = slurp(lun0_head_p, &l0h_sz);
    sim.lun0_tail = slurp(lun0_tail_p, &l0t_sz);
    sim.lun0_blocks = lun0_blocks;
    sim.lun4_head = slurp(lun4_head_p, &l4h_sz);
    sim.lun4_tail = slurp(lun4_tail_p, &l4t_sz);
    sim.lun4_blocks = lun4_blocks;
    sim.boot_lun = 1;
    sim.regs[PLQ_RO_HCE / 4] = 1;
    sim.regs[PLQ_RO_HCS / 4] = 3;
    g_sim = &sim;

    static uint8_t desc_mem[16384 + PLQ_RO_DESC_BYTES];
    static uint8_t dma_mem[8192];
    sim.desc = (uint8_t *)(((uintptr_t)desc_mem + 16383u) & ~(uintptr_t)16383u);
    sim.dma = (uint8_t *)(((uintptr_t)dma_mem + 4095u) & ~(uintptr_t)4095u);

    struct plq110_ro_hc host = {
        {sim_rd, sim_wr, sim_cache, sim_now}, &sim, sim.desc, sim.dma,
        (uint64_t)(uintptr_t)sim.desc, (uint64_t)(uintptr_t)sim.dma, 0, false, false
    };
    assert(plq110_ro_hc_init(&host));
    plq_k90_host = host;

    /* 1. Test Query UPIU bBootLunEn */
    uint32_t blun = 99;
    assert(plq110_ro_hc_boot_lun_get(&host, &blun) && blun == 1u);
    assert(!plq110_ro_hc_boot_lun_set(&host, 0u));
    assert(!plq110_ro_hc_boot_lun_set(&host, 3u));
    assert(plq110_ro_hc_boot_lun_set(&host, 2u));
    assert(plq110_ro_hc_boot_lun_get(&host, &blun) && blun == 2u);
    assert(plq110_ro_hc_boot_lun_set(&host, 1u));
    assert(plq110_ro_hc_boot_lun_get(&host, &blun) && blun == 1u);

    /* 2. Test capacities & attach_slots against real PLQ110 LUN 0 and LUN 4 GPTs */
    uint64_t c0 = 0, c4 = 0;
    assert(plq110_ro_hc_capacity_lun(&host, 0u, &c0) && c0 == lun0_blocks);
    assert(plq110_ro_hc_capacity_lun(&host, 4u, &c4) && c4 == lun4_blocks);

    static uint8_t gpt_scratch4[4][PLQ110_UFS_BLOCK_BYTES];
    static uint8_t slot_scratch[11][PLQ110_UFS_BLOCK_BYTES];
    struct plq110_k90_ufs_offer offer = { 0x10000000ULL, 0x20000000ULL, host.desc_pa, BLOCK_BUFFER_SIZE, 0x20000u };
    static struct plq110_k90_write_set lun0_wset;
    static struct plq110_write_hc writer;
    static struct plq110_k90_slot_set slot_set;
    static struct plq110_gpt_window win0, win4;
    static struct plq110_k90_lun4_ctx lun4_ctx;
    efi_block_io *bios[7] = {0};

    assert(plq110_k90_start_writable(&block_shared, &lun0_wset, &writer, bios, &offer, &host, gpt_scratch4));
    assert(plq110_k90_attach_slots(&block_shared, &lun0_wset, &slot_set, &win0, &win4,
        &host, &lun4_ctx, c4, bios, slot_scratch));
    for (int i = 0; i < 7; i++) block_bios[i] = bios[i];
    plq_k90_unit0_bio = bios[3];
    plq_k90_unit4_bio = bios[6];
    plq_k90_boot_b_bio = bios[5];
    sim.boot_b_start = slot_set.boot_b.base.range.start;
    sim.boot_b_buf = (uint8_t *)calloc(32u, 4096u);
    assert(sim.boot_b_buf != NULL);
    assert(block_shared.parts == 7);
    assert(win0.entries_lba == 2 && win0.entry_blocks == 1 && win0.backup_entries_lba == lun0_blocks - 5);
    assert(win4.entries_lba == 2 && win4.entry_blocks == 3 && win4.backup_entries_lba == 686075);

    /* 3. Verify GPT-only guard and boot_b-when-loader write rules */
    uint8_t zero_blk[4096] = {0};
    assert(bios[4]->media->read_only == 1);
    assert(bios[5]->media->read_only == 0);
    assert(EFI_ERROR(bios[4]->write_blocks(bios[4], bios[4]->media->media_id, 0, 4096, zero_blk))); /* boot_a RO */
    loader_slot = 0;
    assert(EFI_ERROR(plq_study_write_block(bios[5], bios[5]->media->media_id, 0, 4096, zero_blk))); /* boot_b denied unless loader_slot=='b' */
    loader_slot = 'a';
    assert(EFI_ERROR(plq_study_write_block(bios[5], bios[5]->media->media_id, 0, 4096, zero_blk)));
    loader_slot = 'b';
    assert(EFI_ERROR(plq_study_write_block(bios[4], bios[4]->media->media_id, 0, 4096, zero_blk))); /* boot_a always RO */
    assert(EFI_ERROR(bios[5]->write_blocks(bios[5], bios[5]->media->media_id, slot_set.boot_b.base.range.blocks, 4096, zero_blk))); /* OOB LBA */
    assert(EFI_ERROR(bios[5]->write_blocks(bios[5], bios[5]->media->media_id, slot_set.boot_b.base.range.blocks - 1u, 8192, zero_blk))); /* OOB span */
    assert(EFI_ERROR(bios[5]->write_blocks(bios[5], bios[5]->media->media_id, 0, (4u << 20) + 4096u, zero_blk))); /* > 4 MiB */
    assert(EFI_ERROR(bios[6]->write_blocks(bios[6], bios[6]->media->media_id, 0, 4096, zero_blk))); /* LUN4 LBA 0 */
    assert(EFI_ERROR(bios[6]->write_blocks(bios[6], bios[6]->media->media_id, 114342, 4096, zero_blk))); /* boot_a */
    assert(EFI_ERROR(bios[6]->write_blocks(bios[6], bios[6]->media->media_id, 435388, 4096, zero_blk))); /* boot_b via unit4 blocked */
    assert(EFI_ERROR(bios[6]->write_blocks(bios[6], bios[6]->media->media_id, 686078, 4096, zero_blk))); /* pad LBA */
    assert(EFI_ERROR(bios[3]->write_blocks(bios[3], bios[3]->media->media_id, 0, 4096, zero_blk))); /* LUN0 LBA 0 */
    assert(EFI_ERROR(bios[3]->write_blocks(bios[3], bios[3]->media->media_id, 385772, 4096, zero_blk))); /* super */
    assert(EFI_ERROR(bios[3]->write_blocks(bios[3], bios[3]->media->media_id, 4602604, 4096, zero_blk))); /* userdata */
    assert(sim.writes_lun0 == 0 && sim.writes_lun4 == 0);

    /* Test multi-block boot_b self-flash (80 KiB > 64 KiB) when loader_slot == 'b' */
    uint8_t *chunk = (uint8_t *)malloc(20u * 4096u);
    assert(chunk != NULL);
    for (size_t i = 0; i < 20u * 4096u; i++) chunk[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    assert(!EFI_ERROR(plq_study_write_block(bios[5], bios[5]->media->media_id, 2u, 20u * 4096u, chunk)));
    assert(!EFI_ERROR(bios[5]->flush_blocks(bios[5])));
    assert(memcmp(sim.boot_b_buf + 2u * 4096u, chunk, 20u * 4096u) == 0);
    assert(sim.writes_lun4 == 20u);
    free(chunk);
    sim.writes_lun4 = 0;
    loader_slot = 0;

    /* Save original LUN0 and LUN4 GPT snapshots */
    uint8_t *orig_l0h = (uint8_t *)malloc(l0h_sz);
    uint8_t *orig_l0t = (uint8_t *)malloc(l0t_sz);
    uint8_t *orig_l4h = (uint8_t *)malloc(l4h_sz);
    uint8_t *orig_l4t = (uint8_t *)malloc(l4t_sz);
    memcpy(orig_l0h, sim.lun0_head, l0h_sz);
    memcpy(orig_l0t, sim.lun0_tail, l0t_sz);
    memcpy(orig_l4h, sim.lun4_head, l4h_sz);
    memcpy(orig_l4t, sim.lun4_tail, l4t_sz);

    /* 4. Simulate slot_apply_active('b') then dump, then slot_apply_active('a') */
    assert(slot_apply_active('b'));
    assert(sim.writes_lun0 > 0 && sim.writes_lun4 > 0);
    /* Write out after-B snapshots for Python inspection */
    char path[512];
    snprintf(path, sizeof(path), "%s/lun0-head-b.bin", out_dir);
    FILE *fo = fopen(path, "wb"); fwrite(sim.lun0_head, 1, l0h_sz, fo); fclose(fo);
    snprintf(path, sizeof(path), "%s/lun0-tail-b.bin", out_dir);
    fo = fopen(path, "wb"); fwrite(sim.lun0_tail, 1, l0t_sz, fo); fclose(fo);
    snprintf(path, sizeof(path), "%s/lun4-head-b.bin", out_dir);
    fo = fopen(path, "wb"); fwrite(sim.lun4_head, 1, l4h_sz, fo); fclose(fo);
    snprintf(path, sizeof(path), "%s/lun4-tail-b.bin", out_dir);
    fo = fopen(path, "wb"); fwrite(sim.lun4_tail, 1, l4t_sz, fo); fclose(fo);

    assert(slot_apply_active('a'));
    snprintf(path, sizeof(path), "%s/lun0-head-a.bin", out_dir);
    fo = fopen(path, "wb"); fwrite(sim.lun0_head, 1, l0h_sz, fo); fclose(fo);
    snprintf(path, sizeof(path), "%s/lun0-tail-a.bin", out_dir);
    fo = fopen(path, "wb"); fwrite(sim.lun0_tail, 1, l0t_sz, fo); fclose(fo);
    snprintf(path, sizeof(path), "%s/lun4-head-a.bin", out_dir);
    fo = fopen(path, "wb"); fwrite(sim.lun4_head, 1, l4h_sz, fo); fclose(fo);
    snprintf(path, sizeof(path), "%s/lun4-tail-a.bin", out_dir);
    fo = fopen(path, "wb"); fwrite(sim.lun4_tail, 1, l4t_sz, fo); fclose(fo);

    /* Confirm round-trip returns identical LUN 0 and LUN 4 primary+backup entries except boot/non-boot attr normalization */
    assert(plq110_gpt_parse_window(plq110_k90_lun4_read_block, &lun4_ctx, 4u, c4,
        slot_scratch, &win4, NULL, NULL));

    /* 4b. Verify slot_maintain_current() only writes GPT when Boot LUN matches loader_slot */
    sim.writes_lun0 = 0; sim.writes_lun4 = 0;
    sim.boot_lun = 1;
    loader_slot = 'b';
    slot_maintain_current();
    assert(sim.writes_lun0 == 0 && sim.writes_lun4 == 0);
    sim.boot_lun = 2;
    slot_maintain_current();
    assert(sim.writes_lun0 > 0 && sim.writes_lun4 > 0);
    assert(slot_apply_active('a'));
    sim.boot_lun = 1;
    loader_slot = 0;

    /* 5. Test boot_image_is_loader on stock and newly built images */
    size_t sz = 0;
    snprintf(path, sizeof(path), "%s/stock_boot_a.bin", img_dir);
    uint8_t *buf = slurp(path, &sz);
    assert(boot_image_is_loader(buf, sz) == 0);
    free(buf);
    snprintf(path, sizeof(path), "%s/stock_boot_b.bin", img_dir);
    buf = slurp(path, &sz);
    assert(boot_image_is_loader(buf, sz) == 0);
    free(buf);
    snprintf(path, sizeof(path), "%s/new_boot_b.bin", img_dir);
    buf = slurp(path, &sz);
    assert(boot_image_is_loader(buf, sz) == 1);
    free(buf);

    char ls = 0, as = 0;
    slot_choose(0, 1, &ls, &as);
    assert(ls == 'b' && as == 'a');
    slot_choose(0, 0, &ls, &as);
    assert(ls == 0 && as == 0);

    /* 6. Test query mismatch and timeout poisoning */
    sim.bad_query_rsp = true;
    assert(!plq110_ro_hc_boot_lun_set(&host, 2u));
    assert(host.poisoned && !host.ready);
    assert(!plq110_ro_hc_boot_lun_get(&host, &blun));
    printf("ALL_C_TESTS_OK\n");
    return 0;
}
'''


def build_lun0_files(tmpdir: Path):
    head_raw = (BACKUP / 'lun0-gpt-head.bin').read_bytes()
    sec_hdr = LUN0_SEC_HDR.read_bytes()
    hdr = head_raw[4096:8192]
    lun0_blocks = struct.unpack_from('<Q', hdr, 32)[0] + 1
    # Synthesize 16-block tail matching real backup header + primary entries at backup_entries_lba
    tlba, cnt, esz = struct.unpack_from('<QII', hdr, 72)
    entries = head_raw[tlba * 4096 : tlba * 4096 + cnt * esz]
    b_tlba = struct.unpack_from('<Q', sec_hdr, 72)[0]
    tail_start = lun0_blocks - 16
    tail = bytearray(16 * 4096)
    off = (b_tlba - tail_start) * 4096
    tail[off : off + len(entries)] = entries
    tail[15 * 4096 : 16 * 4096] = sec_hdr
    # Keep 16 blocks for head too (pad to 64 KiB)
    head = bytearray(16 * 4096)
    head[:len(head_raw)] = head_raw
    p_head = tmpdir / 'lun0-head.bin'
    p_tail = tmpdir / 'lun0-tail.bin'
    p_head.write_bytes(head)
    p_tail.write_bytes(tail)
    return p_head, p_tail, lun0_blocks


def parse_gpt_entries(head_bytes, tail_bytes, lun_blocks):
    h_p = head_bytes[4096:8192]
    tail_start = lun_blocks - len(tail_bytes) // 4096
    h_b = tail_bytes[-4096:]
    assert h_p[:8] == b'EFI PART' and h_b[:8] == b'EFI PART'
    tlba_p, cnt, esz, crc_p = struct.unpack_from('<QIII', h_p, 72)
    tlba_b, cnt_b, esz_b, crc_b = struct.unpack_from('<QIII', h_b, 72)
    assert (cnt, esz, crc_p) == (cnt_b, esz_b, crc_b)
    ent_p = head_bytes[tlba_p * 4096 : tlba_p * 4096 + cnt * esz]
    ent_b = tail_bytes[(tlba_b - tail_start) * 4096 : (tlba_b - tail_start) * 4096 + cnt * esz]
    assert ent_p == ent_b
    assert zlib.crc32(ent_p) == crc_p
    for tag, h in (('prim', h_p), ('back', h_b)):
        hsz = struct.unpack_from('<I', h, 12)[0]
        raw = bytearray(h[:hsz])
        struct.pack_into('<I', raw, 16, 0)
        assert zlib.crc32(raw) == struct.unpack_from('<I', h, 16)[0], f'{tag} header crc mismatch'
    out = {}
    for i in range(cnt):
        e = ent_p[i * esz : (i + 1) * esz]
        if e[:16] == bytes(16):
            continue
        name = e[56:128].decode('utf-16le').split('\0', 1)[0]
        out[name] = (e[0:16], e[16:32], *struct.unpack_from('<QQQ', e, 32))
    return out, tlba_p, tlba_b


class TestSlotB(unittest.TestCase):
    def test_slot_b_end_to_end(self):
        required_inputs = [
            BACKUP / 'lun0-gpt-head.bin',
            BACKUP / 'lun4-gpt-head.bin',
            BACKUP / 'lun4-gpt-tail.bin',
            BACKUP / 'boot_a.img',
            BACKUP / 'boot_b.img',
            LUN0_SEC_HDR,
        ]
        missing = [str(p) for p in required_inputs if not p.is_file()]
        if missing:
            self.skipTest(f'requires local device GPT/boot backups (missing {missing[0]})')
        cand_mod = load_candidate_mod()
        slotb_builds = sorted((ROOT / 'out/ace6/mac-build').glob('ace6-k90-mu-*/boot.img'),
                              key=lambda p: p.stat().st_mtime, reverse=True)
        if not slotb_builds:
            self.skipTest('missing built boot.img; run k90_mu_package.py first')
        new_boot_b = slotb_builds[0]

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            staged = t / 'staged'
            staged.mkdir()
            cand_mod.prepare(staged)
            spmi_h = (staged / 'loader_spmi_reboot_private.h').read_text()
            self.assertIn('0xfc800000ULL', spmi_h)
            self.assertNotIn('platform_annibale.fb_base', spmi_h)
            usb_inc = (staged / 'loader_06_usb_entry.inc').read_text()
            self.assertIn('if (!spmi_reboot_lk_prepare()) {', usb_inc)
            self.assertNotIn('wdt_arm();', usb_inc)
            self.assertNotIn('120 * READ_SYSREG(CNTFRQ_EL0)', usb_inc)
            self.assertIn('EfiResetShutdown', usb_inc)

            p_l0h, p_l0t, l0_blocks = build_lun0_files(t)
            l4_head = (BACKUP / 'lun4-gpt-head.bin').read_bytes()
            l4_tail = (BACKUP / 'lun4-gpt-tail.bin').read_bytes()
            l4_blocks = struct.unpack_from('<Q', l4_head[4096:8192], 32)[0] + 1

            img_dir = t / 'imgs'
            img_dir.mkdir()
            (img_dir / 'stock_boot_a.bin').write_bytes((BACKUP / 'boot_a.img').read_bytes()[:8192])
            (img_dir / 'stock_boot_b.bin').write_bytes((BACKUP / 'boot_b.img').read_bytes()[:8192])
            (img_dir / 'new_boot_b.bin').write_bytes(new_boot_b.read_bytes()[:8192])

            out_dir = t / 'out'
            out_dir.mkdir()
            harness = t / 'harness.c'
            harness.write_text(HARNESS_C)
            binary = t / 'harness'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                            '-I', str(staged), '-I', str(ROOT / 'devices/ace6'),
                            str(harness), '-o', str(binary)], check=True)
            res = subprocess.run([
                str(binary), str(p_l0h), str(p_l0t), str(l0_blocks),
                str(BACKUP / 'lun4-gpt-head.bin'), str(BACKUP / 'lun4-gpt-tail.bin'), str(l4_blocks),
                str(out_dir), str(img_dir),
            ], check=True, capture_output=True, text=True)
            self.assertIn('ALL_C_TESTS_OK', res.stdout)

            # Inspect GPT state after B activation and after A restoration
            orig_l0, _, orig_l0_btlba = parse_gpt_entries(p_l0h.read_bytes(), p_l0t.read_bytes(), l0_blocks)
            b_l0, _, b_l0_btlba = parse_gpt_entries((out_dir / 'lun0-head-b.bin').read_bytes(),
                                                    (out_dir / 'lun0-tail-b.bin').read_bytes(), l0_blocks)
            a_l0, _, a_l0_btlba = parse_gpt_entries((out_dir / 'lun0-head-a.bin').read_bytes(),
                                                    (out_dir / 'lun0-tail-a.bin').read_bytes(), l0_blocks)
            self.assertEqual(b_l0_btlba, orig_l0_btlba)
            self.assertEqual(a_l0_btlba, orig_l0_btlba)
            for p in ('vbmeta_system', 'vbmeta_vendor'):
                self.assertEqual(b_l0[f'{p}_b'][0], orig_l0[f'{p}_a'][0])
                self.assertEqual(b_l0[f'{p}_a'][0], orig_l0[f'{p}_b'][0])
                self.assertEqual(a_l0[f'{p}_a'], orig_l0[f'{p}_a'])
                self.assertEqual(a_l0[f'{p}_b'], orig_l0[f'{p}_b'])
            self.assertEqual(a_l0['darwin'], orig_l0['darwin'])
            self.assertEqual(a_l0['userdata'], orig_l0['userdata'])

            orig_l4, _, orig_l4_btlba = parse_gpt_entries(l4_head, l4_tail, l4_blocks)
            b_l4, _, b_l4_btlba = parse_gpt_entries((out_dir / 'lun4-head-b.bin').read_bytes(),
                                                    (out_dir / 'lun4-tail-b.bin').read_bytes(), l4_blocks)
            a_l4, _, a_l4_btlba = parse_gpt_entries((out_dir / 'lun4-head-a.bin').read_bytes(),
                                                    (out_dir / 'lun4-tail-a.bin').read_bytes(), l4_blocks)
            self.assertEqual(b_l4_btlba, orig_l4_btlba)
            self.assertEqual(a_l4_btlba, orig_l4_btlba)
            self.assertEqual(b_l4['boot_b'][4], 0x007f000000000000)
            self.assertEqual(b_l4['boot_a'][4], 0x007a000000000000)
            self.assertEqual(a_l4['boot_a'][4], 0x007f000000000000)
            self.assertEqual(a_l4['boot_b'][4], 0x007a000000000000)
            # splash must never swap
            self.assertEqual(b_l4['splash_a'], orig_l4['splash_a'])
            self.assertEqual(b_l4['splash_b'], orig_l4['splash_b'])
            # boot_a/b and all swapped pairs restore exact TypeGUID and geometry
            for k in orig_l4:
                self.assertEqual(a_l4[k][:4], orig_l4[k][:4], f'LUN4 {k} GUID/LBA mismatch after A restore')


if __name__ == '__main__':
    unittest.main()
