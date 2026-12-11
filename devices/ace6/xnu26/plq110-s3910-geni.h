// SPDX-License-Identifier: MIT
// PLQ110 QUP1 SE4, using the existing SPI firmware in polled FIFO mode.
#ifndef PLQ110_S3910_GENI_H
#define PLQ110_S3910_GENI_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PLQ_GENI_FORCE_DEFAULT 0x020u
#define PLQ_GENI_OUTPUT_CTRL  0x024u
#define PLQ_GENI_STATUS       0x040u
#define PLQ_GENI_CLOCK        0x048u
#define PLQ_GENI_IF_DISABLE   0x064u
#define PLQ_GENI_FIRMWARE     0x068u
#define PLQ_GENI_CLK_SEL      0x07cu
#define PLQ_GENI_DMA_MODE_EN  0x258u
#define PLQ_GENI_TX_LENGTH    0x26cu
#define PLQ_GENI_RX_LENGTH    0x270u
#define PLQ_GENI_COMMAND      0x600u
#define PLQ_GENI_CANCEL       0x604u
#define PLQ_GENI_IRQ_STATUS   0x610u
#define PLQ_GENI_IRQ_CLEAR    0x618u
#define PLQ_GENI_S_IRQ_CLEAR  0x648u
#define PLQ_GENI_TX_FIFO      0x700u
#define PLQ_GENI_RX_FIFO      0x780u
#define PLQ_GENI_TX_STATUS    0x800u
#define PLQ_GENI_RX_STATUS    0x804u
#define PLQ_GENI_DMA_TX_CLR   0xc44u
#define PLQ_GENI_DMA_RX_CLR   0xd44u
#define PLQ_GENI_HW_PARAM     0xe24u
#define PLQ_GENI_ACTIVE       0x1001u
#define PLQ_GENI_DONE         1u
#define PLQ_GENI_ERRORS       0x3300000eu
#define PLQ_GENI_RATE         4800000u

// Offset, bits we own, and values for mode 0, MSB first and four bytes per
// FIFO word. The two interrupt enables only feed local status polling.
static const struct {
    uint16_t offset;
    uint32_t mask, value;
} plq_geni_config[] = {
    {0xe18, UINT32_MAX, 0},         // GSI events
    {0x028, 0x7f, 0x7f},           // GENI clock gating
    {0xe30, 0xf, 0xf},             // Internal bus clock gating
    {PLQ_GENI_OUTPUT_CTRL, UINT32_MAX, 0x7f}, // GENI output control (0x020=1 latched right after)
    {PLQ_GENI_DMA_MODE_EN, 1, 0},  // DMA disabled (FIFO mode)
    {0x80c, UINT32_MAX, 0},         // TX watermark
    {0x810, UINT32_MAX, 0},         // RX watermark, supplied at setup
    {0x814, UINT32_MAX, 0},         // RX ready-for-receive watermark
    {0x22c, UINT32_MAX, 0},         // Loopback
    {0x250, UINT32_MAX, 0},         // Internal CS0 (not routed to the pad)
    {0x224, UINT32_MAX, 0},         // CPHA
    {0x230, UINT32_MAX, 0},         // CPOL
    {0x24c, UINT32_MAX, 0},         // CS polarity
    {0x25c, 2, 0},                 // CS toggle
    {0x278, UINT32_MAX, 0},         // SPI delay counters
    {0x260, UINT32_MAX, 0x0007f8fe}, {0x264, UINT32_MAX, 0x000ffefe},
    {0x284, UINT32_MAX, 0x0007f8fe}, {0x288, UINT32_MAX, 0x000ffefe},
    {0x254, UINT32_MAX, 0},         // Byte granularity
    {0x268, UINT32_MAX, 4},         // 8-bit words, encoded as (8 - 4)
    {PLQ_GENI_CLK_SEL, UINT32_MAX, 0},
    {PLQ_GENI_CLOCK, UINT32_MAX, 0},
    {0xe1c, 0xf, 0xf},             // Sequencer IRQ routing
    {0x614, 0x7fc0007f, 0x7fc0007f},
};

#define PLQ_GENI_CONFIG_COUNT (sizeof(plq_geni_config) / sizeof(plq_geni_config[0]))

struct plq_geni {
    struct ace6_touch_clock_io *io;
    uint32_t saved[PLQ_GENI_CONFIG_COUNT];
    uint32_t depth, hz, if_disable, last_irq;
    uint16_t unreadable, last_sent, last_received;
    bool configured;
};

static uint32_t plq_geni_read(struct plq_geni *g, uint32_t offset)
{
    return g->io->read(g->io->ctx, ACE6_TOUCH_ENGINE + offset);
}

static void plq_geni_write(struct plq_geni *g, uint32_t offset, uint32_t value)
{
    g->io->write(g->io->ctx, ACE6_TOUCH_ENGINE + offset, value);
}

// GCC wrap1_s4 RCG. Read the active DFS level when firmware enabled DFS.
// Source selectors are bi_tcxo, GPLL0 main and GPLL0 even.
static uint32_t plq_geni_source_hz(struct ace6_touch_clock_io *io)
{
    const uint64_t root = 0x1183dc;
    uint32_t dfs = io->read(io->ctx, root + 0x14);
    uint32_t level = (dfs >> 1) & 15;
    if (dfs == UINT32_MAX || ((dfs & 1) && level >= 8)) {
        return 0;
    }
    uint32_t cfg = io->read(io->ctx, root + ((dfs & 1) ? 0x1c + 4 * level : 4));
    unsigned source = (cfg >> 8) & 7;
    uint64_t hz = source == 0 ? 19200000 : source == 1 ? 600000000 : source == 6 ? 300000000 : 0;
    unsigned hid = cfg & 31;
    if (hid) {
        hz = hz * 2 / (hid + 1);
    }
    unsigned mode = (cfg >> 12) & 3;
    if (mode != 0) {
        uint32_t m = io->read(io->ctx, root + ((dfs & 1) ? 0x5c + 4 * level : 8));
        uint32_t n = io->read(io->ctx, root + ((dfs & 1) ? 0x9c + 4 * level : 12));
        if (mode != 2 || m == UINT32_MAX || n == UINT32_MAX || !(m & 0xffffu)) {
            return 0;
        }
        m &= 0xffffu;
        hz = hz * m / ((~n & 0xffffu) + m);
    }
    return (uint32_t)hz;
}

static bool plq_geni_init(struct plq_geni *g, uint32_t source_hz)
{
    unsigned divider = (source_hz + PLQ_GENI_RATE - 1) / PLQ_GENI_RATE;
    uint32_t fw = plq_geni_read(g, PLQ_GENI_FIRMWARE);
    uint32_t cap = plq_geni_read(g, PLQ_GENI_HW_PARAM);
    uint32_t if_disable = plq_geni_read(g, PLQ_GENI_IF_DISABLE);
    g->depth = (cap >> 16) & 63;
    g->if_disable = if_disable;
    g->unreadable = 0;
    // Match mainline spi-geni-qcom.c: attempt FIFO mode even when IF_DISABLE_RO bit 0
    // is latched from DT GPI mode, without touching TZ-guarded SE_FIFO_IF_DISABLE.
    if (divider == 0 || divider > 0xfff || ((fw >> 8) & 255) != 1 ||
        cap == UINT32_MAX || if_disable == UINT32_MAX || g->depth < 4 ||
        (plq_geni_read(g, PLQ_GENI_STATUS) & PLQ_GENI_ACTIVE) ||
        (plq_geni_read(g, PLQ_GENI_RX_STATUS) & 0x01ffffffu) ||
        (plq_geni_read(g, PLQ_GENI_TX_STATUS) & 0x0fffffffu)) {
        return false;
    }
    for (size_t i = 0; i < PLQ_GENI_CONFIG_COUNT; ++i) {
        g->saved[i] = plq_geni_read(g, plq_geni_config[i].offset);
        if (g->saved[i] == UINT32_MAX) {
            g->unreadable = plq_geni_config[i].offset;
            return false;
        }
    }

    plq_geni_write(g, PLQ_GENI_IRQ_CLEAR, UINT32_MAX);
    plq_geni_write(g, PLQ_GENI_S_IRQ_CLEAR, UINT32_MAX);
    plq_geni_write(g, PLQ_GENI_DMA_TX_CLR, UINT32_MAX);
    plq_geni_write(g, PLQ_GENI_DMA_RX_CLR, UINT32_MAX);
    for (size_t i = 0; i < PLQ_GENI_CONFIG_COUNT; ++i) {
        uint32_t offset = plq_geni_config[i].offset;
        uint32_t value = plq_geni_config[i].value;
        if (offset == 0x810) {
            value = g->depth - 3;
        } else if (offset == 0x814) {
            value = g->depth - 2;
        } else if (offset == PLQ_GENI_CLOCK) {
            value = (divider << 4) | 1;
        }
        plq_geni_write(g, offset, (g->saved[i] & ~plq_geni_config[i].mask) | value);
        if (offset == PLQ_GENI_OUTPUT_CTRL) {
            plq_geni_write(g, PLQ_GENI_FORCE_DEFAULT, 1);
        }
    }
    g->configured = true;
    g->hz = source_hz / divider;
    return true;
}

static bool plq_geni_idle(struct plq_geni *g)
{
    for (unsigned poll = 0; poll < 200; ++poll) {
        if (!(plq_geni_read(g, PLQ_GENI_STATUS) & PLQ_GENI_ACTIVE)) {
            return true;
        }
        g->io->delay(g->io->ctx, 10);
    }
    return false;
}

static bool plq_geni_recover(struct plq_geni *g)
{
    if (plq_geni_read(g, PLQ_GENI_STATUS) & PLQ_GENI_ACTIVE) {
        plq_geni_write(g, PLQ_GENI_CANCEL, 1u << 2);
        if (!plq_geni_idle(g)) {
            plq_geni_write(g, PLQ_GENI_CANCEL, 1u << 1);
            if (!plq_geni_idle(g)) {
                return false;
            }
        }
    }
    for (unsigned word = 0; word < g->depth; ++word) {
        if (!(plq_geni_read(g, PLQ_GENI_RX_STATUS) & 0x01ffffffu)) {
            break;
        }
        (void)plq_geni_read(g, PLQ_GENI_RX_FIFO);
    }
    plq_geni_write(g, PLQ_GENI_IRQ_CLEAR, UINT32_MAX);
    return true;
}

static bool plq_geni_restore(struct plq_geni *g)
{
    if (!g->configured) {
        return true;
    }
    if (!plq_geni_recover(g)) {
        return false;
    }
    for (size_t i = PLQ_GENI_CONFIG_COUNT; i > 0; --i) {
        plq_geni_write(g, plq_geni_config[i - 1].offset, g->saved[i - 1]);
    }
    g->configured = false;
    return true;
}

static bool plq_geni_receive(struct plq_geni *g, uint8_t *rx, size_t n, size_t *received)
{
    uint32_t status = plq_geni_read(g, PLQ_GENI_RX_STATUS);
    unsigned words = status & 0x01ffffffu;
    unsigned last = (status >> 28) & 7;
    if (words > g->depth || last > 4) {
        return false;
    }

    for (unsigned i = 0; i < words; ++i) {
        uint32_t value = plq_geni_read(g, PLQ_GENI_RX_FIFO);
        unsigned count = ((status >> 31) && i + 1 == words && last) ? last : 4;
        for (unsigned byte = 0; byte < count; ++byte) {
            if (*received == n) {
                return false;
            }
            rx[(*received)++] = (uint8_t)(value >> (8 * byte));
        }
    }
    return true;
}

static bool plq_geni_transfer(struct plq_geni *g, const uint8_t *tx, uint8_t *rx, size_t n)
{
    if (!g->configured || !tx || !rx || n == 0 || n > 515 || !plq_geni_idle(g)) {
        return false;
    }
    size_t sent = 0, received = 0;
    uint32_t status = 0;
    plq_geni_write(g, PLQ_GENI_IRQ_CLEAR, UINT32_MAX);
    plq_geni_write(g, PLQ_GENI_TX_LENGTH, (uint32_t)n);
    plq_geni_write(g, PLQ_GENI_RX_LENGTH, (uint32_t)n);
    plq_geni_write(g, PLQ_GENI_COMMAND, 3u << 27);
    for (unsigned poll = 0; poll < 20000; ++poll) {
        while (sent < n && (plq_geni_read(g, PLQ_GENI_TX_STATUS) & 0x0fffffffu) < g->depth - 1) {
            uint32_t word = 0;
            for (unsigned byte = 0; byte < 4 && sent < n; ++byte) {
                word |= (uint32_t)tx[sent++] << (8 * byte);
            }
            plq_geni_write(g, PLQ_GENI_TX_FIFO, word);
        }
        status = plq_geni_read(g, PLQ_GENI_IRQ_STATUS);
        if ((status & PLQ_GENI_ERRORS) || !plq_geni_receive(g, rx, n, &received)) {
            break;
        }
        if (status & PLQ_GENI_DONE) {
            if (!plq_geni_receive(g, rx, n, &received)) {
                break;
            }
            plq_geni_write(g, PLQ_GENI_IRQ_CLEAR, status);
            if (sent == n && received == n) {
                return true;
            }
            break;
        }
        g->io->delay(g->io->ctx, 1);
    }
    g->last_irq = status;
    g->last_sent = (uint16_t)sent;
    g->last_received = (uint16_t)received;
    (void)plq_geni_recover(g);
    return false;
}
#endif
