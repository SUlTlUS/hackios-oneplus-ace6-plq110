"""Exercise restricted UFS writes using a simulated controller and K90's whitelist."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "loader-k90-ufs-hc-write.h"
#define UTRD_CT_MASK 0xf0000000u
#define UTRD_CT_UFS (1u << 28)
#define UTRD_DD_MASK (3u << 25)
#define UTRD_DD_NONE (0u << 25)
#define UTRD_DD_OUT (1u << 25)
#define UTRD_DD_IN (2u << 25)
#define UPIU_COMMAND 0x01
#define UPIU_FLAG_READ 0x40
#define UPIU_FLAG_WRITE 0x20
#define LUN_WELL_KNOWN 0x80
#define BLOCK 4096u
static bool hc_write_enabled = true;
static uint8_t hc_write_lun;
static bool hc_write_inside(uint8_t lun, uint64_t lba, uint64_t n) {
    return lun == 0 && n && ((lba >= 100 && lba + n <= 104) || (lba >= 200 && lba + n <= 204));
}
/* K90_WHITELIST */
static uint8_t desc_memory[16384 + 4096], *desc, dma[4096], flash[8][4096];
struct fake { uint32_t regs[32]; uint64_t clock; unsigned bells, writes, syncs; bool timeout; };
static uint32_t rd(void *ctx, uint32_t reg) { return ((struct fake *)ctx)->regs[reg / 4]; }
static void wr(void *ctx, uint32_t reg, uint32_t value) {
    struct fake *f = ctx;
    if (reg == PLQ_RO_UTRLCNR) { f->regs[reg / 4] &= ~value; return; }
    f->regs[reg / 4] = value;
    if (reg != PLQ_RO_UTRLDBR || !value) return;
    f->bells++;
    uint32_t *utrd = (uint32_t *)(void *)desc;
    uint8_t *u = desc + PLQ_RO_UCD_OFFSET;
    uint32_t *prd = (uint32_t *)(void *)(u + PLQ_RO_PRDT_OFFSET);
    if (f->timeout) return;
    if (u[16] == 0x25) {
        const uint8_t capacity[8] = {0, 0, 3, 0xe7, 0, 0, 0x10, 0};
        memcpy(dma, capacity, 8);
    } else if (u[16] == 0x2a) {
        assert(hc_refusal(u, utrd[0], 1, false) == NULL && u[17] == 8);
        assert(prd[0] == 0x200000 && prd[3] == 4095);
        uint32_t lba = (uint32_t)u[18] << 24 | (uint32_t)u[19] << 16 | (uint32_t)u[20] << 8 | u[21];
        unsigned index = lba < 200 ? lba - 100 : lba - 200 + 4;
        assert(index < 8); memcpy(flash[index], dma, 4096); f->writes++;
    } else if (u[16] == 0x35) {
        assert(hc_refusal(u, utrd[0], 1, false) == NULL && (utrd[7] & 0xffffu) == 0);
        f->syncs++;
    } else assert(0);
    utrd[2] = 0; u[512] = 0x21; f->regs[reg / 4] = 0;
}
static void cache(void *ctx, void *p, size_t n) { (void)ctx; assert(p && n); }
static uint64_t now(void *ctx) { struct fake *f = ctx; f->clock += 1000000; return f->clock; }
int main(void) {
    desc = (uint8_t *)(((uintptr_t)desc_memory + 16383u) & ~(uintptr_t)16383u);
    struct fake sim = {0}; sim.regs[PLQ_RO_HCE / 4] = 1; sim.regs[PLQ_RO_HCS / 4] = 3;
    struct plq110_ro_hc h = {{rd, wr, cache, now}, &sim, desc, dma, 0x100000, 0x200000, 0, false, false};
    assert(plq110_ro_hc_init(&h)); uint64_t capacity;
    assert(plq110_ro_hc_capacity(&h, &capacity) && capacity == 1000);
    struct plq110_write_hc writer = {&h, {{100, 4}, {200, 4}}};
    uint8_t payload[4096]; memset(payload, 0x5a, sizeof(payload));
    unsigned before = sim.bells;
    sim.regs[PLQ_RO_UTRLBA / 4] = 0x800000;
    assert(!plq110_write_hc_one(&writer, PLQ110_UFS_WRITE_VAR, 0, payload) && sim.bells == before);
    sim.regs[PLQ_RO_UTRLBA / 4] = 0x100000;
    assert(!plq110_write_hc_one(&writer, PLQ110_UFS_WRITE_VAR, 4 * 4096, payload));
    assert(!plq110_write_hc_one(&writer, (enum plq110_ufs_write_target)5, 0, payload));
    uint8_t bad[32] = {1}; bad[16] = 0x2a; bad[21] = 99;
    assert(!plq110_write_hc_command(&writer, bad, true) && sim.bells == before);
    assert(plq110_write_hc_one(&writer, PLQ110_UFS_WRITE_VAR, 3 * 4096, payload));
    assert(sim.writes == 1 && memcmp(flash[3], payload, 4096) == 0);
    memset(payload, 0x3c, sizeof(payload));
    assert(plq110_write_hc_one(&writer, PLQ110_UFS_WRITE_NVRAM, 0, payload));
    assert(sim.writes == 2 && memcmp(flash[4], payload, 4096) == 0);
    assert(plq110_write_hc_sync(&writer) && sim.syncs == 1);
    sim.timeout = true;
    assert(!plq110_write_hc_one(&writer, PLQ110_UFS_WRITE_VAR, 0, payload));
    assert(h.poisoned && !h.ready);
    before = sim.bells;
    assert(!plq110_write_hc_sync(&writer) && sim.bells == before);
    return 0;
}
'''


class TestWriteBootstrap(unittest.TestCase):
    def test_bounds_fua_sync_and_timeout(self):
        k90 = (ROOT / 'hackios-xnu-kernel/xnu/files/bsd/dev/annibale/annibale_ufshc_rw.inc').read_text()
        start = k90.index('static const char *\nhc_refusal(')
        end = k90.index('static bool\nufshc_permitted(', start)
        with tempfile.TemporaryDirectory() as tmp:
            source, binary = Path(tmp) / 'write.c', Path(tmp) / 'write'
            source.write_text(SOURCE.replace('/* K90_WHITELIST */', k90[start:end]))
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I',
                            str(ROOT / 'devices/ace6'), str(source), '-o', str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    unittest.main()
