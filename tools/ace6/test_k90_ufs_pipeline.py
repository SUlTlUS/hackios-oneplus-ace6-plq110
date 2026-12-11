"""Exercise the read-only PLQ110-to-K90 mailbox pipeline with a fake controller."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).parent
ROOT = HERE.parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


fixture = module('gpt_fixture', HERE / 'test_ufs_gpt.py')
bridge_test = module('bridge_test', HERE / 'test_k90_ufs_bridge.py')
SOURCE = r'''
#include "loader-k90-ufs-write.h"
static uint8_t disk[4][4096], data_blocks[20][4096], raw_desc[16384 + 4096], dma[4096];
static uint8_t *desc;
struct fake { uint32_t regs[32]; uint64_t clock; unsigned reads, writes, syncs; };
static uint32_t rd(void *ctx, uint32_t reg) { return ((struct fake *)ctx)->regs[reg / 4]; }
static void wr(void *ctx, uint32_t reg, uint32_t value) {
    struct fake *f = ctx;
    if (reg == PLQ_RO_UTRLCNR) { f->regs[reg / 4] &= ~value; return; }
    f->regs[reg / 4] = value;
    if (reg != PLQ_RO_UTRLDBR || !value) return;
    uint8_t *u = desc + PLQ_RO_UCD_OFFSET;
    uint32_t *utrd = (uint32_t *)(void *)desc;
    assert(u[2] == 0 && value == 1);
    if (u[16] == 0x25) {
        assert(u[1] == 0x40);
        const uint8_t capacity[8] = {0, 0, 3, 0xe7, 0, 0, 0x10, 0};
        memcpy(dma, capacity, 8);
    } else if (u[16] == 0x28 || u[16] == 0x2a) {
        assert(u[24] == 1);
        uint32_t lba = (uint32_t)u[18] << 24 | (uint32_t)u[19] << 16 | (uint32_t)u[20] << 8 | u[21];
        unsigned index = lba == 1 ? 0 : lba == 2 ? 1 : lba == 998 ? 2 : lba == 999 ? 3 : 4;
        unsigned data_index = lba >= 30 && lba < 40 ? lba - 30 : lba >= 50 && lba < 60 ? lba - 50 + 10 : 20;
        if (u[16] == 0x28) {
            assert(u[1] == 0x40 && (index < 4 || data_index < 20));
            memcpy(dma, index < 4 ? disk[index] : data_blocks[data_index], 4096); f->reads++;
        } else {
            assert(u[1] == 0x20 && u[17] == 8 && data_index < 20);
            memcpy(data_blocks[data_index], dma, 4096); f->writes++;
        }
    } else { assert(u[16] == 0x35 && u[1] == 0); f->syncs++; }
    utrd[2] = 0; u[512] = 0x21; f->regs[reg / 4] = 0;
}
static void cache(void *ctx, void *p, size_t n) { (void)ctx; assert(p && n); }
static uint64_t now(void *ctx) { return ++((struct fake *)ctx)->clock; }
int main(int argc, char **argv) {
    (void)argc; FILE *f = fopen(argv[1], "rb");
    assert(f && fread(disk, sizeof(disk), 1, f) == 1 && fclose(f) == 0);
    desc = (uint8_t *)(((uintptr_t)raw_desc + 16383u) & ~(uintptr_t)16383u);
    struct fake sim = {0}; sim.regs[PLQ_RO_HCE / 4] = 1; sim.regs[PLQ_RO_HCS / 4] = 3;
    struct plq110_ro_hc h = {{rd, wr, cache, now}, &sim, desc, dma, 0x100000, 0x200000, 0, false, false};
    assert(plq110_ro_hc_init(&h));
    uint64_t capacity; assert(plq110_ro_hc_capacity(&h, &capacity) && capacity == 1000);
    static struct loader_block page; static uint8_t scratch[4][4096], result[4096];
    struct plq110_k90_ufs_offer offer = {0x300000, 0x800000, h.desc_pa, 4u << 20, 0x11000};
    static struct plq110_k90_read_set set;
    efi_block_io *bios[4] = {0};
    assert(plq110_k90_start_read_only(&page, &set, bios, &offer, plq110_ro_hc_read, &h, capacity, scratch));
    efi_block_io *unit = bios[3];
    assert(unit->read_blocks(unit, unit->media->media_id, 1, sizeof(result), result) == 0);
    assert(memcmp(result, disk[0], sizeof(result)) == 0 && sim.reads == 5);
    assert(page.part[1].start_lba == 30 && page.part[2].start_lba == 50);
    assert(page.native.hc_pa == 0 && page.native.uefi_utrlba == h.desc_pa && desc[PLQ_RO_UCD_OFFSET + 16] == 0x28);
    assert(EFI_ERROR(bios[1]->write_blocks(bios[1], 2, 0, 4096, result)));
    static struct loader_block write_page;
    static struct plq110_k90_write_set write_set;
    static struct plq110_write_hc writer;
    efi_block_io *writable[4] = {0};
    assert(plq110_k90_start_writable(&write_page, &write_set, &writer, writable, &offer, &h, scratch));
    assert(write_page.native.hc_pa == 0x1d84000 && !writable[1]->media->read_only && writable[0]->media->read_only);
    memset(result, 0x69, sizeof(result));
    assert(writable[1]->write_blocks(writable[1], writable[1]->media->media_id, 2, 4096, result) == 0);
    assert(writable[1]->flush_blocks(writable[1]) == 0 && sim.writes == 1 && sim.syncs == 1);
    memset(result, 0, sizeof(result));
    assert(writable[1]->read_blocks(writable[1], writable[1]->media->media_id, 2, 4096, result) == 0);
    assert(result[0] == 0x69 && result[4095] == 0x69);
    assert(EFI_ERROR(writable[0]->write_blocks(writable[0], writable[0]->media->media_id, 0, 4096, result)));
    assert(EFI_ERROR(writable[1]->write_blocks(writable[1], writable[1]->media->media_id, 9, 8192, result)));
    assert(sim.writes == 1);
    return 0;
}
'''


class TestK90Pipeline(unittest.TestCase):
    def test_simulated_controller_to_mailbox(self):
        k90 = (ROOT / 'hackios-xnu-kernel/xnuloader/loader_03_ufs_block_watch.inc').read_text()
        declarations = k90[k90.index('struct loader_block_part {'):k90.index('_Static_assert(')]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            source, binary, disk = directory / 'pipeline.c', directory / 'pipeline', directory / 'disk'
            source.write_text(bridge_test.PREFIX + declarations + SOURCE)
            disk.write_bytes(b''.join(fixture.make_gpt()))
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I',
                            str(ROOT / 'devices/ace6'), '-I', str(ROOT / 'hackios-xnu-kernel/xnuloader'),
                            str(source), '-o', str(binary)], check=True)
            subprocess.run([str(binary), str(disk)], check=True)


if __name__ == '__main__':
    unittest.main()
