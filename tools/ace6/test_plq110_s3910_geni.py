"""Host checks for the PLQ110 TouchComm GENI FIFO transport."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(shutil.which('cc'), 'requires a host C compiler')
class S3910GeniTest(unittest.TestCase):
    def test_clock_selection_fifo_tail_and_failed_command_recovery(self):
        code = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define ACE6_TOUCH_ENGINE 0xa90000u
struct ace6_touch_clock_io {
    void *ctx;
    uint32_t (*read)(void *, uint64_t);
    void (*write)(void *, uint64_t, uint32_t);
    void (*delay)(void *, uint32_t);
};
#include "plq110-s3910-geni.h"

struct fixture {
    uint32_t registers[1024], fifo[4];
    unsigned sent, received, writes, cancels;
    bool stalled;
};

static uint32_t read_reg(void *ctx, uint64_t address)
{
    struct fixture *f = ctx;
    if (address < ACE6_TOUCH_ENGINE) {
        switch (address - 0x1183dcu) {
            case 0x14: return 7;                  // DFS enabled, level 3
            case 0x28: return 0x2601;             // GPLL0 even, divide-by-one, M/N mode
            case 0x68: return 4;                  // M
            case 0xa8: return (uint16_t)~21u;      // ~(N - M)
            default: assert(0);
        }
    }
    uint32_t offset = (uint32_t)(address - ACE6_TOUCH_ENGINE);
    if (offset == PLQ_GENI_RX_FIFO) {
        assert(f->received < f->sent);
        return f->fifo[f->received++];
    }
    if (offset == PLQ_GENI_RX_STATUS && f->received < f->sent) {
        return 0x90000000u | (f->sent - f->received); // Final word has one byte.
    }
    return f->registers[offset / 4];
}

static void write_reg(void *ctx, uint64_t address, uint32_t value)
{
    struct fixture *f = ctx;
    uint32_t offset = (uint32_t)(address - ACE6_TOUCH_ENGINE);
    ++f->writes;
    f->registers[offset / 4] = value;
    switch (offset) {
        case PLQ_GENI_COMMAND:
            f->sent = f->received = 0;
            f->registers[PLQ_GENI_STATUS / 4] = 1;
            break;
        case PLQ_GENI_TX_FIFO:
            if (!f->stalled) {
                assert(f->sent < 2);
                f->fifo[f->sent++] = value;
                if (f->sent == 2) {
                    f->registers[PLQ_GENI_STATUS / 4] = 0;
                    f->registers[PLQ_GENI_IRQ_STATUS / 4] = PLQ_GENI_DONE;
                }
            }
            break;
        case PLQ_GENI_IRQ_CLEAR:
            f->registers[PLQ_GENI_IRQ_STATUS / 4] &= ~value;
            break;
        case PLQ_GENI_CANCEL:
            ++f->cancels;
            f->registers[PLQ_GENI_STATUS / 4] = 0;
            break;
    }
}

static void delay(void *ctx, uint32_t us) { (void)ctx; (void)us; }

int main(void)
{
    struct fixture f = {0};
    struct ace6_touch_clock_io io = {&f, read_reg, write_reg, delay};
    struct plq_geni g = {.io = &io};
    assert(plq_geni_source_hz(&io) == 48000000);
    assert(!plq_geni_init(&g, 48000000) && f.writes == 0);
    f.registers[PLQ_GENI_FIRMWARE / 4] = 0x102;
    f.registers[PLQ_GENI_HW_PARAM / 4] = 16 << 16;
    f.registers[PLQ_GENI_IF_DISABLE / 4] = 1;
    f.registers[PLQ_GENI_CLK_SEL / 4] = 3;
    f.registers[PLQ_GENI_CLOCK / 4] = 0x21;
    assert(plq_geni_init(&g, 48000000) && g.hz == 4800000 && g.if_disable == 1);
    assert(f.registers[PLQ_GENI_CLK_SEL / 4] == 0);
    assert(f.registers[PLQ_GENI_CLOCK / 4] == 0xa1);

    const uint8_t tx[] = {0xa5, 0x11, 5, 0, 0x5a};
    uint8_t rx[sizeof(tx)] = {0};
    assert(plq_geni_transfer(&g, tx, rx, sizeof(tx)));
    assert(memcmp(tx, rx, sizeof(tx)) == 0);
    f.stalled = true;
    assert(!plq_geni_transfer(&g, tx, rx, sizeof(tx)));
    assert(f.cancels == 1 && f.registers[PLQ_GENI_STATUS / 4] == 0);
    assert(plq_geni_restore(&g) && !g.configured);
    assert(f.registers[PLQ_GENI_CLK_SEL / 4] == 3);
    assert(f.registers[PLQ_GENI_CLOCK / 4] == 0x21);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'geni-test'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-I', str(ROOT / 'devices/ace6/xnu26'), '-x', 'c', '-',
                            '-o', output], input=code.encode(), check=True)
            subprocess.run([output], check=True)
