"""Validate the PLQ110 mailbox adapter against both real K90 ABI declarations."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
spec = importlib.util.spec_from_file_location('gpt_fixture', HERE / 'test_ufs_gpt.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)

PREFIX = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "efi.h"
#define BLOCK_MAGIC 0x4b434f4c424e4e41ULL
#define BLOCK_VERSION 3
#define BLOCK_MAX_PARTS 160
#define BLOCK_PART_UNIT 1u
#define BLOCK_BUFFER_SIZE (4u << 20)
'''

SUFFIX = r'''
#include "loader-k90-ufs-read.h"
static uint8_t disk[4][4096];
static unsigned calls, fail_at;
static bool read_block(void *ctx, uint32_t lba, uint8_t *dst) {
    (void)ctx;
    if (++calls == fail_at) return false;
    unsigned n = lba == 1 ? 0 : lba == 2 ? 1 : lba == 998 ? 2 : lba == 999 ? 3 : 4;
    if (n == 4) return false;
    memcpy(dst, disk[n], 4096);
    return true;
}
static unsigned raw_calls, raw_fail;
static uint32_t raw_lba[2], raw_count[2];
static bool raw_read(void *ctx, uint32_t lba, uint32_t blocks, void *dst) {
    (void)ctx;
    if (raw_calls >= 2 || ++raw_calls == raw_fail) return false;
    raw_lba[raw_calls - 1] = lba; raw_count[raw_calls - 1] = blocks;
    memset(dst, (int)raw_calls, blocks * 4096u);
    return true;
}
int main(int argc, char **argv) {
    (void)argc;
    FILE *f = fopen(argv[1], "rb");
    assert(f && fread(disk, sizeof(disk), 1, f) == 1 && fclose(f) == 0);
    static struct loader_block page, old;
    static uint8_t scratch[4][4096];
    struct plq110_k90_ufs_offer offer = {0x100000, 0x600000, 0x700000, 4u << 20, 0x11000};
    memset(&page, 0xa5, sizeof(page)); old = page;
    fail_at = 3;
    assert(!plq110_k90_prepare_block(&page, &offer, read_block, NULL, 1000, scratch));
    assert(memcmp(&page, &old, sizeof(page)) == 0);
    calls = fail_at = 0;
    assert(plq110_k90_prepare_block(&page, &offer, read_block, NULL, 1000, scratch));
    assert(page.magic == BLOCK_MAGIC && page.version == BLOCK_VERSION && page.size == sizeof(page));
    assert(page.parts == 4 && page.buffer_pa == offer.buffer_pa && page.buffer_size == BLOCK_BUFFER_SIZE);
    assert(strcmp(page.part[0].name, "darwin") == 0 && page.part[0].start_lba == 10 && page.part[0].blocks == 10);
    assert(strcmp(page.part[1].name, "darwin_var") == 0 && page.part[1].start_lba == 30 && page.part[1].blocks == 10);
    assert(strcmp(page.part[2].name, "darwin_nvram") == 0 && page.part[2].start_lba == 50 && page.part[2].blocks == 10);
    assert(strcmp(page.part[3].name, "unit0") == 0 && page.part[3].flags == BLOCK_PART_UNIT && page.part[3].blocks == 1000);
    for (unsigned i = 0; i < 4; i++) assert(page.part[i].unit == 0 && page.part[i].lun == 0 && page.part[i].block_size == 4096);
    assert(page.native.hc_pa == 0x1d84000 && page.native.area_pa == offer.area_pa);
    assert(page.native.slots == 32 && page.native.ucd_offset == 4096 && page.native.ucd_size == 2048);
    assert(page.native.uefi_utrlba == offer.previous_list_pa && page.write_part_plus_one == 0);
    static struct plq110_k90_read_set set;
    static uint8_t buffer[40u * 4096u];
    assert(plq110_k90_bind_read_only(&set, &page, raw_read, NULL));
    efi_block_io *var = &set.device[1].io, *unit = &set.device[3].io;
    assert(var->media->read_only && var->media->logical && !unit->media->logical);
    assert(var->read_blocks(var, var->media->media_id, 9, 4096, buffer) == 0);
    assert(raw_calls == 1 && raw_lba[0] == 39 && raw_count[0] == 1 && buffer[0] == 1);
    assert(EFI_ERROR(var->read_blocks(var, var->media->media_id, 9, 8192, buffer)));
    assert(EFI_ERROR(var->read_blocks(var, 99, 0, 4096, buffer)));
    assert(EFI_ERROR(var->write_blocks(var, var->media->media_id, 0, 4096, buffer)));
    assert(raw_calls == 1);
    raw_calls = 0;
    assert(unit->read_blocks(unit, unit->media->media_id, 100, sizeof(buffer), buffer) == 0);
    assert(raw_calls == 2 && raw_lba[0] == 100 && raw_count[0] == 32 && raw_lba[1] == 132 && raw_count[1] == 8);
    assert(buffer[0] == 1 && buffer[32u * 4096u] == 2);
    raw_calls = 0; raw_fail = 2;
    assert(EFI_ERROR(unit->read_blocks(unit, unit->media->media_id, 100, sizeof(buffer), buffer)));
    assert(raw_calls == 2);
    old = page; offer.area_pa++;
    assert(!plq110_k90_prepare_block(&page, &offer, read_block, NULL, 1000, scratch));
    assert(memcmp(&page, &old, sizeof(page)) == 0);
    offer.area_pa = offer.buffer_pa;
    unsigned before = calls;
    assert(!plq110_k90_prepare_block(&page, &offer, read_block, NULL, 1000, scratch));
    assert(calls == before && memcmp(&page, &old, sizeof(page)) == 0);
    return 0;
}
'''


class TestK90UfsBridge(unittest.TestCase):
    def test_loader_and_kernel_view(self):
        paths = (ROOT / 'hackios-xnu-kernel/xnuloader/loader_03_ufs_block_watch.inc',
                 ROOT / 'hackios-xnu-kernel/xnu/files/bsd/dev/annibale/annibale_ufs.c')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            disk = root / 'gpt.bin'
            disk.write_bytes(b''.join(fixture.make_gpt()))
            for index, path in enumerate(paths):
                text = path.read_text()
                declarations = text[text.index('struct loader_block_part {'):text.index('_Static_assert(')]
                source, binary = root / f'bridge{index}.c', root / f'bridge{index}'
                source.write_text(PREFIX + declarations + SUFFIX)
                subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I',
                                str(ROOT / 'devices/ace6'), '-I', str(ROOT / 'hackios-xnu-kernel/xnuloader'),
                                str(source), '-o', str(binary)], check=True)
                subprocess.run([str(binary), str(disk)], check=True)


if __name__ == '__main__':
    unittest.main()
