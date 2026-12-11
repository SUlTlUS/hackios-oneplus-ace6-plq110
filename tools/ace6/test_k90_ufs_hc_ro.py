"""Exercise the PLQ110 read bootstrap with a simulated UFSHCI register set."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "loader-k90-ufs-hc-ro.h"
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
static bool hc_write_enabled;
static uint8_t hc_write_lun;
static bool hc_write_inside(uint8_t lun, uint64_t lba, uint64_t count) {
    (void)lun; (void)lba; (void)count; return false;
}
/* K90_WHITELIST */

static uint8_t desc_memory[16384 + 4096];
static uint8_t *desc;
static uint8_t dma[4096];
struct fake { uint32_t regs[32]; uint64_t clock; unsigned bells, writes, cache_calls; bool timeout, bad; };
static uint32_t rd(void *ctx, uint32_t reg) { return ((struct fake *)ctx)->regs[reg / 4]; }
static void wr(void *ctx, uint32_t reg, uint32_t v) {
    struct fake *f = ctx; f->writes++;
    if (reg == PLQ_RO_UTRLCNR) { f->regs[reg / 4] &= ~v; return; }
    f->regs[reg / 4] = v;
    if (reg != PLQ_RO_UTRLDBR || !v) return;
    f->bells++;
    uint32_t *utrd = (uint32_t *)(void *)desc;
    uint8_t *u = desc + PLQ_RO_UCD_OFFSET;
    uint32_t *prd = (uint32_t *)(void *)(u + PLQ_RO_PRDT_OFFSET);
    if (u[16] == 0 || u[16] == 0x1b) {
        assert(v == 1 && u[0] == 1 && u[1] == 0 && u[3] == 0);
        assert(utrd[0] == (1u << 24) && utrd[7] == (256u << 16));
        if (u[16] == 0x1b) assert(u[2] == 0xd0 && u[20] == 0x10);
        else assert(u[2] == 0 && u[20] == 0);
        if (f->timeout) return;
        utrd[2] = 0; u[512] = 0x21; u[519] = f->bad ? 2 : 0;
        f->regs[reg / 4] = 0; return;
    }
    assert(v == 1 && u[0] == 1 && u[1] == 0x40 && u[2] == 0 && u[3] == 0);
    assert(u[16] == 0x28 || u[16] == 0x25);
    assert(utrd[0] == ((1u << 28) | (1u << 24) | (2u << 25)));
    assert(utrd[4] == 0x100400 && prd[0] == 0x200000 && utrd[7] == ((256u << 16) | 1));
    if (f->timeout) return;
    if (u[16] == 0x25) {
        assert(u[15] == 8 && prd[3] == 7);
        const uint8_t response[8] = {0, 0, 3, 0xe7, 0, 0, 0x10, 0};
        memcpy(dma, response, sizeof(response));
    } else {
        assert(u[14] == 0x10 && u[15] == 0 && u[24] == 1 && prd[3] == 4095);
        memset(dma, u[21], 4096);
    }
    utrd[2] = 0;
    u[512] = 0x21;
    u[519] = f->bad ? 2 : 0;
    f->regs[reg / 4] = 0;
}
static void cache(void *ctx, void *p, size_t n) {
    struct fake *f = ctx; assert(p && n); f->cache_calls++;
}
static uint64_t now(void *ctx) { struct fake *f = ctx; f->clock += 1000000; return f->clock; }
static struct plq110_ro_hc make_host(struct fake *f) {
    struct plq110_ro_hc h = {{rd, wr, cache, now}, f, desc, dma, 0x100000, 0x200000, 0, false, false};
    f->regs[PLQ_RO_HCE / 4] = 1; f->regs[PLQ_RO_HCS / 4] = 3; f->regs[PLQ_RO_UTRLRSR / 4] = 1;
    return h;
}
int main(void) {
    desc = (uint8_t *)(((uintptr_t)desc_memory + 16383u) & ~(uintptr_t)16383u);
    struct fake f = {0}; struct plq110_ro_hc h = make_host(&f);
    static uint8_t out[8192]; uint64_t blocks = 0;
    assert(!plq110_ro_hc_read(&h, 0, 1, out));
    assert(plq110_ro_hc_init(&h));
    assert(f.regs[PLQ_RO_UTRLBA / 4] == 0x100000 && f.regs[PLQ_RO_UTRLRSR / 4] == 1);
    assert(plq110_ro_hc_ready_cmd(&h, true));
    f.bad = true;
    assert(!plq110_ro_hc_ready_cmd(&h, false) && h.ready && !h.poisoned);
    f.bad = false;
    assert(plq110_ro_hc_ready_cmd(&h, false));
    assert(plq110_ro_hc_capacity(&h, &blocks) && blocks == 1000);
    assert(plq110_ro_hc_read(&h, 9, 2, out));
    assert(out[0] == 9 && out[4096] == 10 && f.bells == 6 && f.cache_calls >= 10);
    assert(hc_refusal(desc + PLQ_RO_UCD_OFFSET, ((uint32_t *)(void *)desc)[0], 1, false) == NULL);
    assert(!plq110_ro_hc_read(&h, 999, 2, out) && f.bells == 6);
    f.bad = true;
    assert(!plq110_ro_hc_read(&h, 0, 1, out) && h.poisoned && !h.ready);
    unsigned bells = f.bells;
    assert(!plq110_ro_hc_init(&h) && !plq110_ro_hc_read(&h, 0, 1, out) && f.bells == bells);
    struct fake g = {0}; struct plq110_ro_hc timeout = make_host(&g);
    assert(plq110_ro_hc_init(&timeout)); g.timeout = true;
    assert(!plq110_ro_hc_capacity(&timeout, &blocks) && timeout.poisoned && !timeout.ready);
    assert(g.regs[PLQ_RO_UTRLDBR / 4] == 1 && g.bells == 1);
    assert(!plq110_ro_hc_capacity(&timeout, &blocks) && g.bells == 1);
    struct fake bad = {0}; struct plq110_ro_hc invalid = make_host(&bad);
    invalid.data_pa = invalid.desc_pa;
    assert(!plq110_ro_hc_init(&invalid) && bad.writes == 0);
    return 0;
}
'''


class TestReadBootstrap(unittest.TestCase):
    def test_capacity_read_bounds_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, binary = Path(tmp) / 'hc.c', Path(tmp) / 'hc'
            k90 = (ROOT / 'hackios-xnu-kernel/xnu/files/bsd/dev/annibale/annibale_ufshc_rw.inc').read_text()
            start = k90.index('static const char *\nhc_refusal(')
            end = k90.index('static bool\nufshc_permitted(', start)
            source.write_text(SOURCE.replace('/* K90_WHITELIST */', k90[start:end]))
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I',
                            str(ROOT / 'devices/ace6'), str(source), '-o', str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    unittest.main()
