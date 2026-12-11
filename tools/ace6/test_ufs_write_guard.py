"""Exercise the PLQ110 write-address guard on the host without device access."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HEADER_DIR = ROOT / "devices/ace6/xnu26"

SOURCE = r'''
#include <assert.h>
#include <stdint.h>
#include "plq110-ufs-write-guard.h"
#include "plq110-ufs-write-command.h"
#include "plq110-ufs-capacity.h"

int main(void) {
    struct plq110_ufs_write_ranges r = {{100, 40}, {140, 8}};
    uint32_t lba = 0, count = 0;
    assert(plq110_ufs_valid_write_ranges(r, 1000));
    assert(plq110_ufs_write_address(r.var, 1000, 0, 4096, 32, &lba, &count));
    assert(lba == 100 && count == 1);
    assert(plq110_ufs_write_address(r.var, 1000, 39 * 4096, 4096, 32, &lba, &count));
    assert(lba == 139 && count == 1);
    assert(!plq110_ufs_write_address(r.var, 1000, 39 * 4096, 8192, 32, &lba, &count));
    assert(lba == 139 && count == 1);
    assert(!plq110_ufs_write_address(r.var, 1000, 40 * 4096, 4096, 32, &lba, &count));
    assert(!plq110_ufs_write_address(r.var, 1000, 0, 0, 32, &lba, &count));
    assert(!plq110_ufs_write_address(r.var, 1000, 1, 4096, 32, &lba, &count));
    assert(!plq110_ufs_write_address(r.var, 1000, 0, 33 * 4096, 32, &lba, &count));
    assert(!plq110_ufs_write_address(r.var, 1000, UINT64_MAX, 4096, 32, &lba, &count));
    assert(!plq110_ufs_write_address(r.var, 1000, 0, 4096, 32, 0, &count));
    r.nvram.start = 139;
    assert(!plq110_ufs_valid_write_ranges(r, 1000));
    r.nvram.start = UINT64_MAX - 1;
    assert(!plq110_ufs_valid_write_ranges(r, UINT64_MAX));
    r.nvram.start = (UINT64_C(1) << 32) - 4;
    assert(!plq110_ufs_valid_write_ranges(r, UINT64_MAX));
    r.nvram.start = (UINT64_C(1) << 32) - 8;
    assert(plq110_ufs_valid_write_ranges(r, UINT64_MAX));
    assert(plq110_ufs_write_address(r.nvram, UINT64_MAX, 7 * 4096, 4096, 32, &lba, &count));
    assert(lba == UINT32_MAX && count == 1);
    r.nvram.start = 140;
    uint8_t cmd[32];
    const uint8_t expected[32] = {0x01, 0x20, 0x00, 0x07, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0x20, 0, 0x2a, 0x08, 0, 0, 0, 0x65,
        0, 0, 2, 0, 0, 0, 0, 0, 0, 0};
    assert(plq110_ufs_make_write10(r, 1000, PLQ110_UFS_WRITE_VAR, 4096, 8192, 7, true, cmd));
    for (unsigned i = 0; i < 32; i++) assert(cmd[i] == expected[i]);
    assert(!plq110_ufs_make_write10(r, 1000, PLQ110_UFS_WRITE_VAR, 39 * 4096, 8192, 7, true, cmd));
    for (unsigned i = 0; i < 32; i++) assert(cmd[i] == expected[i]);
    assert(!plq110_ufs_make_write10(r, 1000, (enum plq110_ufs_write_target)9, 0, 4096, 7, true, cmd));
    assert(plq110_ufs_make_write10(r, 1000, PLQ110_UFS_WRITE_NVRAM, 0, 4096, 1, false, cmd));
    assert(cmd[21] == 140 && cmd[17] == 0 && cmd[24] == 1);
    const uint8_t capacity_command[32] = {1, 0x40, 0, 9, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 8, 0x25};
    plq110_ufs_make_capacity10(9, cmd);
    for (unsigned i = 0; i < 32; i++) assert(cmd[i] == capacity_command[i]);
    uint64_t blocks = 55;
    uint8_t capacity[8] = {0, 0, 3, 0xe7, 0, 0, 0x10, 0};
    assert(plq110_ufs_parse_capacity10(capacity, &blocks) && blocks == 1000);
    capacity[6] = 2;
    assert(!plq110_ufs_parse_capacity10(capacity, &blocks) && blocks == 1000);
    capacity[0] = capacity[1] = capacity[2] = capacity[3] = 0xff;
    capacity[6] = 0x10;
    assert(!plq110_ufs_parse_capacity10(capacity, &blocks) && blocks == 1000);
    return 0;
}
'''


class TestWriteGuard(unittest.TestCase):
    def test_partition_bounds_and_read10_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "guard.c"
            executable = Path(tmp) / "guard"
            source.write_text(SOURCE)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(HEADER_DIR),
                            str(source), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)


if __name__ == "__main__":
    unittest.main()
