#!/usr/bin/env python3
"""Host ASan+UBSan test for Ace 6 MiniFramebufferDpuScale.inc & MiniFramebufferIsland.h."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INC_DIR = ROOT / "devices/ace6/xnu26/k90-gpu/iokit/Kernel"

HARNESS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FB_DPU_SCALE_HOST_TEST 1
#define FLIP_MDP                0x1000u
#define FLIP_SSPP_SRC_SIZE      0x00u
#define FLIP_SSPP_SRC_XY        0x08u
#define FLIP_SSPP_OUT_SIZE      0x0cu
#define FLIP_SSPP_OUT_XY        0x10u
#define FLIP_SSPP_SRC0_ADDR     0x14u
#define FLIP_SSPP_YSTRIDE0      0x24u
#define FLIP_SSPP_SRC_FORMAT    0x30u
#define FLIP_SSPP_OP_MODE       0x38u
#define FLIP_PIPES              2u

static const struct { const char *name; uint32_t base; uint32_t flush; } flipPipe[FLIP_PIPES] = {
    { "vig0", 0x4000u, 1u << 0 }, { "vig1", 0x6000u, 1u << 1 },
};
static struct {
    uint32_t pipes, offset[FLIP_PIPES];
    uint8_t *va[2];
    uint32_t bytes, slot_bytes, rows;
    int shown; bool ready, drew; int32_t band0, band1;
} flip;
static uint32_t gDpuScale = 0;
#define MOCK_MMIO_WORDS (0x10000u / 4u)
static uint32_t gMmio[MOCK_MMIO_WORDS];
static uint32_t flip_rd(uint32_t off) { return gMmio[off / 4u]; }
static void flip_wr(uint32_t off, uint32_t val) { gMmio[off / 4u] = val; }
static void flip_point(int which) { flip.shown = which; }
static bool flip_taken(uint32_t a, bool b) { (void)a; (void)b; return true; }
static void loader_set_scanout_mode(uint64_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
}
static void loader_set_scanout_pa(uint64_t a) { (void)a; }

#include "MiniFramebufferDpuScale.inc"
#include "MiniFramebufferIsland.h"

static void seed_panel(uint32_t half_w, uint32_t h) {
    memset(gMmio, 0, sizeof(gMmio));
    const uint32_t sz = (h << 16) | half_w;
    for (unsigned p = 0; p < 2; p++) {
        uint32_t b = FLIP_MDP + flipPipe[p].base, q = b + FLIP_QSEED3_OFFSET;
        gMmio[(b + FLIP_SSPP_SRC_SIZE) / 4u] = sz;
        gMmio[(b + FLIP_SSPP_SRC_XY) / 4u] = p ? half_w : 0u;
        gMmio[(b + FLIP_SSPP_OUT_SIZE) / 4u] = sz;
        gMmio[(b + FLIP_SSPP_OUT_XY) / 4u] = p ? half_w : 0u;
        gMmio[(b + FLIP_SSPP_YSTRIDE0) / 4u] = half_w * 8u;
        gMmio[(b + FLIP_SSPP_SRC_FORMAT) / 4u] = 0x000237ffu;
        gMmio[(b + FLIP_SSPP_SRC_UNPACK_PATTERN) / 4u] = 0x03020001u;
        gMmio[(b + FLIP_SSPP_OP_MODE) / 4u] = 0x80000000u;
        gMmio[(q + FLIP_QSEED3_OP_MODE) / 4u] = 0x00004400u;
    }
    memset(&flip, 0, sizeof(flip));
    flip.pipes = 3u;
    flip.bytes = half_w * 8u * h;
    flip.slot_bytes = FLIP_DPU_SCALE_SLOT_BYTES;
    flip.rows = h;
    flip.ready = true;
}

int main(void) {
    seed_panel(636u, 2800u);
    gDpuScale = 1;
    dpu_scale_init();
    assert(dpuScale.capable && dpuScale.dst_w[0] == 636 && dpuScale.dst_w[1] == 636 && dpuScale.dst_h == 2800);

    uint32_t b0 = FLIP_MDP + flipPipe[0].base, b1 = FLIP_MDP + flipPipe[1].base;
    uint32_t q0 = b0 + FLIP_QSEED3_OFFSET, q1 = b1 + FLIP_QSEED3_OFFSET;

    /* Pure downscale: 1320x2868 -> 1272x2800 (v54 / iPhone 17 Pro Max) */
    assert(flip_config_scale(1320, 2868, 5376, FLIP_FOURCC_BGRA));
    assert(flip_rd(b0 + FLIP_SSPP_SRC_SIZE) == ((2868u << 16) | 660u));
    assert(flip_rd(b1 + FLIP_SSPP_SRC_SIZE) == ((2868u << 16) | 660u));
    for (unsigned component = 0; component < 3; component++) {
        const uint32_t lr[] = {FLIP_SSPP_SW_PIX_EXT_C0_LR, FLIP_SSPP_SW_PIX_EXT_C1C2_LR, FLIP_SSPP_SW_PIX_EXT_C3_LR};
        const uint32_t req[] = {FLIP_SSPP_SW_PIX_EXT_C0_REQ, FLIP_SSPP_SW_PIX_EXT_C1C2_REQ, FLIP_SSPP_SW_PIX_EXT_C3_REQ};
        assert(flip_rd(b0 + lr[component]) == 0u);
        assert(flip_rd(b1 + lr[component]) == 0u);
        assert(flip_rd(b0 + req[component]) == ((2868u << 16) | 660u));
        assert(flip_rd(b1 + req[component]) == ((2868u << 16) | 660u));
    }
    assert(flip_rd(q0 + FLIP_QSEED3_PHASE_INIT_Y_V) > 0u);
    int64_t step_h2 = flip_rd(q0 + FLIP_QSEED3_PHASE_STEP_Y_H);
    int64_t init_x0 = flip_rd(q0 + FLIP_QSEED3_PHASE_INIT_Y_H);
    int64_t init_x1 = flip_rd(q1 + FLIP_QSEED3_PHASE_INIT_Y_H);
    assert(((660LL << 21) + init_x1) - (init_x0 + 635LL * step_h2) == step_h2);
    assert(flip_config_scale(1320, 2868, 5376, FLIP_FOURCC_L10R));
    printf("[PASS] Pure downscale: 1320x2868 -> 1272x2800 (660+660, seam continuous)\n");

    assert(flip_config_scale(1272, 2800, 5088, FLIP_FOURCC_BGRA));
    assert(flip_rd(b0 + FLIP_SSPP_SW_PIX_EXT_C0_LR) == 0u);
    assert(flip_rd(b1 + FLIP_SSPP_SW_PIX_EXT_C0_LR) == 0u);
    assert(flip_rd(b0 + FLIP_SSPP_SW_PIX_EXT_C0_REQ) == ((2800u << 16) | 636u));

    /* K90 regression: 1206x2622 -> 1156x2510 */
    seed_panel(578u, 2510u);
    dpu_scale_init();
    assert(flip_config_scale(1206, 2622, 4864, FLIP_FOURCC_BGRA));
    assert(flip_rd(b0 + FLIP_SSPP_SRC_SIZE) == ((2622u << 16) | 603u));
    assert(flip_rd(b1 + FLIP_SSPP_SRC_SIZE) == ((2622u << 16) | 603u));
    printf("[PASS] K90 regression: 1206x2622 -> 1156x2510\n");

    /* Guard: >2x upscale rejected */
    assert(!flip_config_scale(500, 1200, 500 * 4, FLIP_FOURCC_BGRA));

    /* Dynamic Island masks */
    struct fb_island_shape s;
    int32_t x0, y0, w, h;
    assert(fb_island_shape_for_display(1206, 2622, &s) && s.island.l == 415 * FB_ISLAND_Q && s.island.t == 42 * FB_ISLAND_Q);
    assert(fb_island_shape_for_display(1320, 2868, &s) && s.island.l == 472 * FB_ISLAND_Q && s.island.t == 42 * FB_ISLAND_Q);
    assert(fb_island_box(&s, 1320, 2868, 1272, 2800, &x0, &y0, &w, &h));
    printf("[PASS] Island 1320x2868 on 1272x2800: box %d,%d %dx%d\n", x0, y0, w, h);
    assert(!fb_island_shape_for_display(1125, 2436, &s));
    return 0;
}
'''


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ace6-dpu-scale-test-") as td:
        src = Path(td) / "test.c"
        exe = Path(td) / "test"
        src.write_text(HARNESS)
        subprocess.run(
            ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
             "-fsanitize=address,undefined", "-I", str(INC_DIR), str(src), "-o", str(exe)],
            check=True,
        )
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
        subprocess.run([str(exe)], check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
