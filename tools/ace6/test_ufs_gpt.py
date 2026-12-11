"""Run the kernel GPT validator against synthetic primary/backup copies."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
import uuid
import zlib

ROOT = Path(__file__).resolve().parents[2]
BLOCK = 4096
HARNESS = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "plq110-ufs-gpt.h"
static uint8_t b[4][4096];
static uint64_t total;
static unsigned calls, fail_at;
static bool read_block(void *ctx, uint32_t lba, uint8_t *dst) {
    (void)ctx;
    if (++calls == fail_at) return false;
    unsigned index;
    if (lba == 1) index = 0;
    else if (lba == 2) index = 1;
    else if (lba == total - 1) index = 3;
    else if (lba == plq_gpt_u64(b[3] + 72)) index = 2;
    else return false;
    memcpy(dst, b[index], 4096);
    return true;
}
int main(int argc, char **argv) {
    struct plq110_gpt_parts p = {0};
    uint8_t scratch[4][4096];
    if (argc != 3) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f || fread(b, sizeof(b), 1, f) != 1 || fclose(f)) return 2;
    total = strtoull(argv[2], NULL, 10);
    const char *fail = getenv("FAIL_AT");
    fail_at = fail ? (unsigned)strtoul(fail, NULL, 10) : 0;
    if (!plq110_gpt_discover(read_block, NULL, total, scratch, &p)) return 1;
    printf("%llu %llu %llu %llu %llu %llu\n",
        (unsigned long long)p.os.start, (unsigned long long)p.os.blocks,
        (unsigned long long)p.writable.var.start, (unsigned long long)p.writable.var.blocks,
        (unsigned long long)p.writable.nvram.start, (unsigned long long)p.writable.nvram.blocks);
    return 0;
}
'''


def recalculate(blocks):
    primary, entries, backup_entries, backup = blocks
    backup_entries[:] = entries
    crc = zlib.crc32(entries)
    for header in (primary, backup):
        struct.pack_into('<I', header, 88, crc)
        struct.pack_into('<I', header, 16, 0)
        struct.pack_into('<I', header, 16, zlib.crc32(header[:92]))


def make_gpt():
    primary, entries, backup_entries, backup = (bytearray(BLOCK) for _ in range(4))
    for h, current, alternate, table in ((primary, 1, 999, 2), (backup, 999, 1, 998)):
        h[:8] = b'EFI PART'
        struct.pack_into('<IIIIQQQQ', h, 8, 0x10000, 92, 0, 0, current, alternate, 3, 997)
        h[56:72] = uuid.UUID(int=23).bytes_le
        struct.pack_into('<QIII', h, 72, table, 32, 128, 0)
    for index, name in enumerate(('darwin', 'darwin_var', 'darwin_nvram')):
        at = index * 128
        entries[at:at + 16] = uuid.UUID(int=100).bytes_le
        entries[at + 16:at + 32] = uuid.UUID(int=index + 1).bytes_le
        struct.pack_into('<QQ', entries, at + 32, 10 + index * 20, 19 + index * 20)
        encoded = name.encode('utf-16le')
        entries[at + 56:at + 56 + len(encoded)] = encoded
    blocks = [primary, entries, backup_entries, backup]
    recalculate(blocks)
    return blocks


class TestKernelGpt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.binary = Path(cls.tmp.name) / 'validate'
        source = Path(cls.tmp.name) / 'validate.c'
        source.write_text(HARNESS)
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I',
                        str(ROOT / 'devices/ace6/xnu26'), str(source), '-o', str(cls.binary)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def validate(self, blocks, count=1000, fail_at=0):
        import os
        path = Path(self.tmp.name) / 'input'
        path.write_bytes(b''.join(blocks))
        return subprocess.run([str(self.binary), str(path), str(count)], capture_output=True, text=True,
                              env=dict(os.environ, FAIL_AT=str(fail_at)))

    def test_valid_gpt_and_capacity(self):
        result = self.validate(make_gpt())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), '10 10 30 10 50 10')
        self.assertEqual(self.validate(make_gpt(), 1001).returncode, 1)
        for fail_at in range(1, 5):
            self.assertEqual(self.validate(make_gpt(), fail_at=fail_at).returncode, 1)

    def test_rejects_corrupt_and_mismatched_copies(self):
        for index, offset in ((0, 20), (1, 33), (2, 50), (3, 32)):
            with self.subTest(index=index):
                blocks = make_gpt()
                blocks[index][offset] ^= 1
                self.assertEqual(self.validate(blocks).returncode, 1)

    def test_rejects_overlaps_duplicate_names_and_identifiers(self):
        blocks = make_gpt()
        struct.pack_into('<Q', blocks[1], 128 + 32, 19)
        recalculate(blocks)
        self.assertEqual(self.validate(blocks).returncode, 1)
        blocks = make_gpt()
        blocks[1][128 + 16:128 + 32] = blocks[1][16:32]
        recalculate(blocks)
        self.assertEqual(self.validate(blocks).returncode, 1)
        blocks = make_gpt()
        blocks[1][256 + 56:256 + 128] = blocks[1][128 + 56:128 + 128]
        recalculate(blocks)
        self.assertEqual(self.validate(blocks).returncode, 1)

    def test_rejects_nonstandard_table_and_bad_bounds(self):
        blocks = make_gpt()
        struct.pack_into('<I', blocks[0], 80, 31)
        recalculate(blocks)
        self.assertEqual(self.validate(blocks).returncode, 1)
        blocks = make_gpt()
        struct.pack_into('<Q', blocks[1], 256 + 40, 998)
        recalculate(blocks)
        self.assertEqual(self.validate(blocks).returncode, 1)


if __name__ == '__main__':
    unittest.main()
