#!/usr/bin/env python3
"""Host ASan+UBSan lifecycle and mutation tests for Mesa 0031/0032/0033/0034 heap/cache changes.

A tree made before 0033 gets it applied to the copies compiled here, so the test runs on the sources
the next tree is made from either way.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
PATCHES = Path(__file__).resolve().parents[1] / "rebase-26"
# patches newer than the arm64e tree may be: applied to the copies unless the tree has them already
LATER = ["0033-fd-heap-clean-one-fence-lock.patch", "0034-fd-bo-purge-on-refusal.patch"]
MESA = ROOT / "hackios-xnu-kernel/out/ios26-resume/mesa-arm64e/mesa-26.2.5"
BUILD = ROOT / "hackios-xnu-kernel/out/ios26-resume/mesa-arm64e/build"

HARNESS_C = r"""
#define _DARWIN_C_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "freedreno_drmif.h"
#include "freedreno_priv.h"

uint64_t os_page_size = 16384;

static time_t g_fake_sec = 100;
int test_clock_gettime(clockid_t clk_id, struct timespec *tp) {
    (void)clk_id;
    tp->tv_sec = g_fake_sec;
    tp->tv_nsec = 0;
    return 0;
}

static unsigned g_clock_reads;
int64_t os_time_get_nano(void) {
    g_clock_reads++;
    return (int64_t)g_fake_sec * 1000000000LL;
}

void mesa_log(unsigned level, const char *tag, const char *fmt, ...) {
    (void)level; (void)tag; (void)fmt;
}

void _simple_mtx_plain_init_once(simple_mtx_t *mtx) {
    pthread_mutex_init((pthread_mutex_t *)&mtx->mtx, NULL);
}
void simple_mtx_init(simple_mtx_t *mtx, int type) {
    (void)type;
    pthread_mutex_init((pthread_mutex_t *)&mtx->mtx, NULL);
}
static unsigned g_fence_lock_takes;
int mtx_lock(mtx_t *mtx) {
    g_fence_lock_takes += mtx == &fence_lock.mtx;
    return pthread_mutex_lock((pthread_mutex_t *)mtx) == 0 ? thrd_success : thrd_error;
}
int mtx_trylock(mtx_t *mtx) { return pthread_mutex_trylock((pthread_mutex_t *)mtx) == 0 ? thrd_success : thrd_busy; }
int mtx_unlock(mtx_t *mtx) { return pthread_mutex_unlock((pthread_mutex_t *)mtx) == 0 ? thrd_success : thrd_error; }
void util_call_once_data_slow(once_flag *flag, util_call_once_data_func func, const void *data) {
    (void)flag;
    func(data);
}

struct hash_entry *_mesa_hash_table_insert(struct hash_table *ht, const void *key, void *data) {
    (void)ht; (void)key; (void)data;
    return NULL;
}
struct hash_entry *_mesa_hash_table_search(const struct hash_table *ht, const void *key) {
    (void)ht; (void)key;
    return NULL;
}
void _mesa_hash_table_remove_key(struct hash_table *ht, const void *key) {
    (void)ht; (void)key;
}

struct fd_fence *fd_fence_ref_locked(struct fd_fence *f) { f->refcnt++; return f; }
void fd_fence_del_locked(struct fd_fence *f) { f->refcnt--; }
void fd_fence_del(struct fd_fence *f) {
    simple_mtx_lock(&fence_lock);
    f->refcnt--;
    simple_mtx_unlock(&fence_lock);
}
void fd_fence_flush(struct fd_fence *f) { (void)f; }
int fd_fence_wait(struct fd_fence *f) { (void)f; return 0; }

int drmIoctl(int fd, unsigned long req, void *arg) { (void)fd; (void)req; (void)arg; return 0; }
int drmPrimeFDToHandle(int fd, int prime_fd, uint32_t *handle) { (void)fd; (void)prime_fd; *handle = 0; return -1; }
int drmPrimeHandleToFD(int fd, uint32_t handle, uint32_t flags, int *prime_fd) { (void)fd; (void)handle; (void)flags; *prime_fd = -1; return -1; }
int annibale_drm_surface(int fd, struct annibale_drm_surface *s) { (void)fd; s->size = 65536; return 0; }

struct mock_bo {
    struct fd_bo base;
    uint32_t alloc_flags_seen;
    void *backing;
    bool counted;   /* made by mock_bo_new, so its size is in g_space_used */
};
/* the mock kernel's address space: what is reserved, and how much there is room for */
static uint64_t g_space_used, g_space_limit = UINT64_MAX;
static unsigned g_import_calls, g_import_failures;
static int g_import_errno;

static uint32_t g_next_handle = 10;
static uint64_t g_next_iova = 0x10000000ull;
static uint32_t g_backend_new_calls = 0;
static uint32_t g_backend_last_flags = 0;
static uint32_t g_backend_last_size = 0;
static uint32_t g_backend_close_calls = 0;
static uint32_t g_map_calls = 0;
static uint32_t g_unmap_calls = 0;

void *annibale_drm_map(int fd, uint32_t handle, uint64_t size) {
    (void)fd; (void)handle;
    g_map_calls++;
    return calloc(1, (size_t)size);
}
void annibale_drm_unmap(int fd, uint32_t handle, void *address) {
    (void)fd; (void)handle;
    g_unmap_calls++;
    free(address);
}

static int mock_offset(struct fd_bo *bo, uint64_t *offset) { *offset = (uint64_t)bo->handle << 32; return 0; }
static int mock_cpu_prep(struct fd_bo *bo, struct fd_pipe *pipe, uint32_t op) { (void)bo; (void)pipe; (void)op; return 0; }
static int mock_madvise(struct fd_bo *bo, int willneed) { (void)bo; return willneed; }
static uint64_t mock_iova(struct fd_bo *bo) { return bo->iova; }
static void mock_set_name(struct fd_bo *bo, const char *fmt, va_list ap) { (void)bo; (void)fmt; (void)ap; }
static void mock_destroy(struct fd_bo *bo) {
    if (((struct mock_bo *)bo)->counted) g_space_used -= bo->size;
    fd_bo_fini_common(bo);
}

static const struct fd_bo_funcs mock_funcs = {
    .offset = mock_offset,
    .map = fd_bo_map_os_mmap,
    .cpu_prep = mock_cpu_prep,
    .madvise = mock_madvise,
    .iova = mock_iova,
    .set_name = mock_set_name,
    .destroy = mock_destroy,
};

static struct fd_bo *mock_bo_new(struct fd_device *dev, uint32_t size, uint32_t flags) {
    g_backend_new_calls++;
    if (size > g_space_limit - g_space_used) {
        errno = ENOSPC;
        return NULL;
    }
    g_space_used += size;
    struct mock_bo *m = calloc(1, sizeof(*m));
    assert(m);
    m->counted = true;
    g_backend_last_flags = flags;
    g_backend_last_size = size;
    m->base.size = size;
    m->base.handle = g_next_handle++;
    m->base.iova = g_next_iova;
    g_next_iova += ((uint64_t)size + 4095ull) & ~4095ull;
    m->base.funcs = &mock_funcs;
    fd_bo_init_common(&m->base, dev);
    return &m->base;
}
static void mock_bo_close(struct fd_bo *bo) { (void)bo; g_backend_close_calls++; }
static uint32_t mock_handle_from_dmabuf(struct fd_device *dev, int fd) {
    (void)dev;
    g_import_calls++;
    if (g_import_failures) {
        g_import_failures--;
        errno = g_import_errno;
        return 0;
    }
    return 1000u + (uint32_t)fd;
}
static struct fd_bo *mock_bo_from_handle(struct fd_device *dev, uint32_t size, uint32_t handle) {
    struct mock_bo *m = calloc(1, sizeof(*m));
    assert(m);
    m->base.size = size;
    m->base.handle = handle;
    m->base.iova = g_next_iova;
    g_next_iova += size;
    m->base.funcs = &mock_funcs;
    fd_bo_init_common(&m->base, dev);
    return &m->base;
}
static const struct fd_device_funcs mock_dev_funcs = {
    .bo_new = mock_bo_new,
    .bo_from_handle = mock_bo_from_handle,
    .handle_from_dmabuf = mock_handle_from_dmabuf,
    .bo_from_dmabuf = fd_bo_from_dmabuf_drm,
    .bo_close_handle = mock_bo_close,
};

static struct fd_device *make_test_device(void) {
    struct fd_device *dev = calloc(1, sizeof(*dev));
    assert(dev);
    dev->funcs = &mock_dev_funcs;
    dev->has_cached_coherent = false;
    fd_bo_cache_init(&dev->bo_cache, false, "bo");
    fd_bo_cache_init(&dev->ring_cache, true, "ring");
    dev->ring_heap = fd_bo_heap_new(dev, RING_FLAGS);
    dev->default_heap = fd_bo_heap_new(dev, 0);
    return dev;
}

static void destroy_test_device(struct fd_device *dev) {
    fd_bo_cache_cleanup(&dev->bo_cache, 0);
    fd_bo_cache_cleanup(&dev->ring_cache, 0);
    fd_bo_heap_destroy(dev->ring_heap);
    fd_bo_heap_destroy(dev->default_heap);
    free(dev);
}

static void reset_counters(void) {
    g_backend_new_calls = 0;
    g_backend_last_flags = 0;
    g_backend_last_size = 0;
    g_backend_close_calls = 0;
    g_map_calls = 0;
    g_unmap_calls = 0;
}

int main(void) {
    struct fd_device *dev = make_test_device();
    struct fd_pipe_control ctrl = { .fence = 0 };
    struct fd_pipe fake_pipe = { .dev = dev, .refcnt = 10, .control = &ctrl };
    struct fd_fence f_busy = { .refcnt = 10, .pipe = &fake_pipe, .ufence = 5 };
    struct fd_fence f_idle = { .refcnt = 10, .pipe = &fake_pipe, .ufence = 1 };

    /* 1. ring_heap accepts 0x402 (tex_desc/samp_desc), 0x2 (zero_desc), 0x3 (bindless) when !has_cached_coherent */
    g_fake_sec = 100;
    reset_counters();
    struct fd_bo *t0 = fd_bo_new(dev, 256, FD_BO_GPUREADONLY | FD_BO_HINT_COMMAND, "tex_desc");
    assert(t0 && suballoc_bo(t0));
    assert(g_backend_new_calls == 1 && g_backend_last_size == FD_BO_HEAP_BLOCK_SIZE);
    assert(g_backend_last_flags == (FD_BO_GPUREADONLY | FD_BO_HINT_COMMAND | _FD_BO_HINT_HEAP));
    assert(g_map_calls == 1);
    struct fd_bo *t1 = fd_bo_new(dev, 64, FD_BO_GPUREADONLY | FD_BO_HINT_COMMAND, "samp_desc");
    struct fd_bo *t2 = fd_bo_new(dev, 4096, FD_BO_GPUREADONLY, "zero_desc");
    struct fd_bo *t3 = fd_bo_new(dev, 1024, FD_BO_GPUREADONLY | FD_BO_CACHED_COHERENT, "bindless");
    struct fd_bo *t4 = fd_bo_new(dev, 1024, RING_FLAGS, "ring");
    assert(t1 && suballoc_bo(t1) && t2 && suballoc_bo(t2) && t3 && suballoc_bo(t3) && t4 && suballoc_bo(t4));
    assert(g_backend_new_calls == 1 && g_map_calls == 1);
    fd_bo_del(t0); fd_bo_del(t1); fd_bo_del(t2); fd_bo_del(t3); fd_bo_del(t4);

    /* 2. default_heap accepts 0x4 (FD_BO_NOMAP, 256B aligned even after 64B alloc) while fd_bo_map()==NULL */
    reset_counters();
    struct fd_bo *pad = fd_bo_new(dev, 64, 0, "pad64");
    struct fd_bo *sh0 = fd_bo_new(dev, 768, FD_BO_NOMAP, "ir3");
    assert(pad && suballoc_bo(pad) && sh0 && suballoc_bo(sh0));
    assert(g_backend_new_calls == 1 && g_backend_last_size == FD_BO_HEAP_BLOCK_SIZE && g_map_calls == 1);
    assert((sh0->iova & 255ull) == 0);
    assert(fd_bo_map(sh0) == NULL);
    assert(sh0->prefaulted);
    uint8_t payload[64];
    memset(payload, 0x5a, sizeof(payload));
    fd_bo_upload(sh0, payload, 0, sizeof(payload));
    assert(g_map_calls == 1);
    struct fd_bo *sh1 = fd_bo_new(dev, 768, FD_BO_NOMAP, "lrz");
    assert(sh1 && suballoc_bo(sh1) && (sh1->iova & 255ull) == 0 && g_backend_new_calls == 1);
    fd_bo_del(pad); fd_bo_del(sh0); fd_bo_del(sh1);

    /* 3. FD_BO_NOMAP | FD_BO_HINT_IMAGE (0x204) and FD_BO_SHARED | FD_BO_HINT_BUFFER (0x110) stay out of heap */
    reset_counters();
    struct fd_bo *img = fd_bo_new(dev, 65536, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "img");
    struct fd_bo *shbuf = fd_bo_new(dev, 16384, FD_BO_SHARED | FD_BO_HINT_BUFFER, "mtl");
    assert(img && !suballoc_bo(img) && shbuf && !suballoc_bo(shbuf));
    assert(g_backend_new_calls == 2);
    fd_bo_del(img);
    fd_bo_del(shbuf);

    /* 4. heap_clean skips busy sa_bo head so idle sa_bos return VMA space */
    ctrl.fence = 2; /* f_idle(1) is IDLE, f_busy(5) is BUSY */
    struct fd_bo *sa_busy = fd_bo_new(dev, 65536, FD_BO_NOMAP, "sa_busy");
    assert(sa_busy && suballoc_bo(sa_busy));
    simple_mtx_lock(&fence_lock);
    fd_bo_add_fence(sa_busy, &f_busy);
    simple_mtx_unlock(&fence_lock);
    fd_bo_del(sa_busy);
    struct fd_bo *fill[60];
    for (int i = 0; i < 60; i++) {
        fill[i] = fd_bo_new(dev, 65536, FD_BO_NOMAP, "fill");
        assert(fill[i] && suballoc_bo(fill[i]));
        simple_mtx_lock(&fence_lock);
        fd_bo_add_fence(fill[i], &f_idle);
        simple_mtx_unlock(&fence_lock);
    }
    for (int i = 0; i < 60; i++)
        fd_bo_del(fill[i]);
    uint32_t before_blocks = 0;
    for (int i = 0; i < 256; i++)
        if (dev->default_heap->blocks[i]) before_blocks++;
    struct fd_bo *again[32];
    for (int i = 0; i < 32; i++) {
        again[i] = fd_bo_new(dev, 65536, FD_BO_NOMAP, "again");
        assert(again[i] && suballoc_bo(again[i]));
    }
    uint32_t after_blocks = 0;
    for (int i = 0; i < 256; i++)
        if (dev->default_heap->blocks[i]) after_blocks++;
    assert(after_blocks == before_blocks);
    for (int i = 0; i < 32; i++)
        fd_bo_del(again[i]);

    /* 4b. 0033: a freelist of busy entries is judged under one fence_lock acquisition, its room is
     * not given again while busy, and it all goes back once the fence retires */
    struct fd_bo_heap *heap = dev->default_heap;
    struct fd_bo *held[40];
    uint64_t held_iova[40];
    for (int i = 0; i < 40; i++) {
        held[i] = fd_bo_new(dev, 4096, FD_BO_NOMAP, "held");
        assert(held[i] && suballoc_bo(held[i]));
        held_iova[i] = held[i]->iova;
        simple_mtx_lock(&fence_lock);
        fd_bo_add_fence(held[i], &f_busy);
        simple_mtx_unlock(&fence_lock);
    }
    for (int i = 0; i < 40; i++)
        fd_bo_del(held[i]);
    unsigned takes = g_fence_lock_takes;
    struct fd_bo *probe = fd_bo_new(dev, 4096, FD_BO_NOMAP, "probe");
    assert(probe && suballoc_bo(probe));
    assert(g_fence_lock_takes - takes == 1);
    unsigned still_held = 0;
    foreach_bo (bo, &heap->freelist)
        for (int i = 0; i < 40; i++)
            still_held += bo->iova == held_iova[i];
    assert(still_held == 40);
    for (int i = 0; i < 40; i++)
        assert(probe->iova != held_iova[i]);
    fd_bo_del(probe);
    ctrl.fence = 6; /* f_busy(5) retires */
    struct fd_bo *after = fd_bo_new(dev, 4096, FD_BO_NOMAP, "after");
    assert(after && suballoc_bo(after) && list_is_empty(&heap->freelist));
    fd_bo_del(after);
    ctrl.fence = 2;

    /* 4d. 0033: entries a clean found busy are judged again only once a fence they wait on can have
     * retired, the oldest per pipe deciding; a clean that meets only fenceless entries takes no
     * fence_lock */
    struct fd_fence f_seven = { .refcnt = 10, .pipe = &fake_pipe, .ufence = 7 };
    struct fd_bo *older = fd_bo_new(dev, 4096, FD_BO_NOMAP, "older");
    struct fd_bo *newer = fd_bo_new(dev, 4096, FD_BO_NOMAP, "newer");
    uint64_t older_iova = older->iova, newer_iova = newer->iova;
    simple_mtx_lock(&fence_lock);
    fd_bo_add_fence(older, &f_busy);
    fd_bo_add_fence(newer, &f_seven);
    simple_mtx_unlock(&fence_lock);
    fd_bo_del(newer); /* listed first: the record has to keep the older fence whatever the order */
    fd_bo_del(older);
    struct fd_bo *p1 = fd_bo_new(dev, 4096, FD_BO_NOMAP, "p1");
    fd_bo_del(p1);
    takes = g_fence_lock_takes;
    struct fd_bo *p2 = fd_bo_new(dev, 4096, FD_BO_NOMAP, "p2");
    assert(p2 && g_fence_lock_takes == takes);
    fd_bo_del(p2);
    ctrl.fence = 6; /* the older one retires */
    struct fd_bo *p3 = fd_bo_new(dev, 4096, FD_BO_NOMAP, "p3");
    assert(p3 && g_fence_lock_takes - takes == 1);
    unsigned older_listed = 0, newer_listed = 0;
    foreach_bo (bo, &heap->freelist) {
        older_listed += bo->iova == older_iova;
        newer_listed += bo->iova == newer_iova;
    }
    assert(older_listed == 0 && newer_listed == 1);
    takes = g_fence_lock_takes;
    struct fd_bo *p4 = fd_bo_new(dev, 4096, FD_BO_NOMAP, "p4");
    assert(p4 && g_fence_lock_takes == takes);
    ctrl.fence = 8;
    struct fd_bo *p5 = fd_bo_new(dev, 4096, FD_BO_NOMAP, "p5");
    assert(p5 && list_is_empty(&heap->freelist));
    fd_bo_del(p3); fd_bo_del(p4); fd_bo_del(p5);

    /* 4e. 0033: each recorded pipe is watched, and pipes beyond the record make every clean judge all */
    enum { PIPES = 5 };
    struct fd_pipe_control pctl[PIPES];
    struct fd_pipe pipes[PIPES];
    struct fd_fence pfence[PIPES];
    struct fd_bo *per_pipe[PIPES];
    uint64_t per_pipe_iova[PIPES];
    for (unsigned n = 2; n <= PIPES; n += PIPES - 2) {
        for (unsigned i = 0; i < n; i++) {
            pctl[i] = (struct fd_pipe_control){ .fence = 0 };
            pipes[i] = (struct fd_pipe){ .dev = dev, .refcnt = 10, .control = &pctl[i] };
            pfence[i] = (struct fd_fence){ .refcnt = 10, .pipe = &pipes[i], .ufence = 5 };
            per_pipe[i] = fd_bo_new(dev, 4096, FD_BO_NOMAP, "per-pipe");
            per_pipe_iova[i] = per_pipe[i]->iova;
            simple_mtx_lock(&fence_lock);
            fd_bo_add_fence(per_pipe[i], &pfence[i]);
            simple_mtx_unlock(&fence_lock);
        }
        for (unsigned i = 0; i < n; i++)
            fd_bo_del(per_pipe[i]);
        struct fd_bo *q = fd_bo_new(dev, 4096, FD_BO_NOMAP, "q");
        fd_bo_del(q);
        for (unsigned last = n; last-- > 0;) {
            pctl[last].fence = 5; /* the last listed pipe first: the one a short record leaves out */
            q = fd_bo_new(dev, 4096, FD_BO_NOMAP, "q");
            unsigned listed = 0;
            bool last_listed = false;
            foreach_bo (bo, &heap->freelist) {
                listed++;
                last_listed |= bo->iova == per_pipe_iova[last];
            }
            assert(listed == last && !last_listed);
            fd_bo_del(q);
        }
    }

    /* 4c. 0033: one heap note in 256 reads the clock */
    unsigned clocks = g_clock_reads;
    for (int i = 0; i < 1024; i++) {
        struct fd_bo *note = fd_bo_new(dev, 256, FD_BO_GPUREADONLY | FD_BO_HINT_COMMAND, "note");
        assert(note && suballoc_bo(note));
        fd_bo_del(note);
    }
    assert(g_clock_reads - clocks <= 8);

    /* 5. 0032 bo_cache: <=3 s stays cached & reusable after cleanup, >3 s expires; busy head skipped; >112 MiB bucket; stats */
    g_fake_sec = 200;
    fd_bo_cache_cleanup(&dev->bo_cache, 0);
    reset_counters();
    struct fd_bo *c0 = fd_bo_new(dev, 65536, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "c0");
    fd_bo_del(c0);
    assert(g_backend_close_calls == 0);
    g_fake_sec = 203; /* <=3 s in 0032 bo_cache: cleanup on trig0 free must NOT expire c0 */
    struct fd_bo *trig0 = fd_bo_new(dev, 16384, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "trig0");
    fd_bo_del(trig0);
    assert(g_backend_close_calls == 0);
    reset_counters();
    struct fd_bo *c0_reuse = fd_bo_new(dev, 65536, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "c0_reuse");
    assert(c0_reuse == c0 && g_backend_new_calls == 0 && g_backend_close_calls == 0);
    fd_bo_del(c0_reuse);
    g_fake_sec = 207; /* >3 s since 203: next fd_bo_del runs cleanup and expires c0_reuse + trig0 */
    struct fd_bo *trig = fd_bo_new(dev, 32768, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "trig");
    fd_bo_del(trig);
    assert(g_backend_close_calls == 2);
    reset_counters();
    struct fd_bo *c1 = fd_bo_new(dev, 65536, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "c1");
    assert(c1 != c0 && g_backend_new_calls == 1);
    fd_bo_del(c1);

    /* 5b. find_in_bucket skips busy head and reuses trailing idle BO in the same bucket */
    ctrl.fence = 2; /* f_idle(1) is IDLE, f_busy(5) is BUSY */
    fd_bo_cache_cleanup(&dev->bo_cache, 0);
    reset_counters();
    struct fd_bo *b_busy = fd_bo_new(dev, 28u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "b_busy");
    struct fd_bo *b_idle = fd_bo_new(dev, 28u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "b_idle");
    simple_mtx_lock(&fence_lock);
    fd_bo_add_fence(b_busy, &f_busy);
    fd_bo_add_fence(b_idle, &f_idle);
    simple_mtx_unlock(&fence_lock);
    fd_bo_del(b_busy);
    fd_bo_del(b_idle);
    reset_counters();
    struct fd_bo *b_reused = fd_bo_new(dev, 28u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "b_reused");
    assert(b_reused == b_idle && g_backend_new_calls == 0);
    fd_bo_del(b_reused);

    /* 5c. 128 MiB cache_max_size keeps and reuses >112 MiB (128 MiB) BO */
    reset_counters();
    struct fd_bo *b128 = fd_bo_new(dev, 128u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "b128");
    fd_bo_del(b128);
    reset_counters();
    struct fd_bo *b128_reuse = fd_bo_new(dev, 128u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "b128_reuse");
    assert(b128_reuse == b128 && g_backend_new_calls == 0);
    fd_bo_del(b128_reuse);

    /* 5d. Verify bo_cache vs ring_cache, expired, and evicted stats via fd bo stats window flush */
    g_fake_sec = 300;
    fd_bo_cache_cleanup(&dev->bo_cache, 0);
    fd_bo_cache_cleanup(&dev->ring_cache, 0);
    struct fd_bo *rst = fd_bo_new(dev, 65536, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "rst");
    fd_bo_del(rst);
    fd_bo_cache_cleanup(&dev->bo_cache, 0);

    fflush(stdout);
    int saved_stdout = dup(STDOUT_FILENO);
    int pfd[2];
    assert(pipe(pfd) == 0);
    assert(dup2(pfd[1], STDOUT_FILENO) >= 0);
    close(pfd[1]);

    struct fd_bo *sb0 = fd_bo_new(dev, 65536, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "sb0"); /* bo_miss #1 */
    fd_bo_del(sb0);
    struct fd_bo *sb1 = fd_bo_new(dev, 65536, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "sb1"); /* bo_hit #1 */
    assert(sb1 == sb0);
    fd_bo_del(sb1);
    struct fd_bo *sr0 = fd_bo_new_ring(dev, FD_BO_HEAP_BLOCK_SIZE); /* ring_miss #1 */
    fd_bo_del(sr0);
    struct fd_bo *sr1 = fd_bo_new_ring(dev, FD_BO_HEAP_BLOCK_SIZE); /* ring_hit #1 */
    assert(sr1 == sr0);
    fd_bo_del(sr1);
    g_fake_sec = 304; /* expires sb1 (>3 s) on cleanup */
    struct fd_bo *sb2 = fd_bo_new(dev, 16384, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "sb2"); /* bo_miss #2 */
    fd_bo_del(sb2);
    g_fake_sec = 310; /* triggers stats flush + oversize (>224 MiB) eviction */
    struct fd_bo *over = fd_bo_new(dev, 240u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "over"); /* bo_miss #3, evict #1 */
    fd_bo_del(over);
    g_fake_sec = 316; /* flushes evict #1 into stats */
    struct fd_bo *sb3 = fd_bo_new(dev, 32768, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "sb3"); /* bo_miss #4 */
    fd_bo_del(sb3);

    fflush(stdout);
    assert(dup2(saved_stdout, STDOUT_FILENO) >= 0);
    close(saved_stdout);
    char stats_buf[4096];
    ssize_t nread = read(pfd[0], stats_buf, sizeof(stats_buf) - 1);
    assert(nread > 0);
    stats_buf[nread] = '\0';
    close(pfd[0]);
    unsigned sum_bo_hit = 0, sum_bo_miss = 0, sum_ring_hit = 0, sum_ring_miss = 0, sum_exp = 0, sum_evict = 0;
    for (char *line = stats_buf; line && *line; ) {
        char *next = strchr(line, '\n');
        if (next) *next = '\0';
        unsigned bh, bm, rh, rm, ex, ev;
        if (sscanf(line, "fd bo stats[%*d]: %*u ms def_heap=%*u ring_heap=%*u bo_hit=%u bo_miss=%u ring_hit=%u ring_miss=%u made=%*u (0x204=%*u 0x110=%*u 0x4=%*u 0x402=%*u other=%*u) exp=%u evict=%u",
                   &bh, &bm, &rh, &rm, &ex, &ev) == 6) {
            sum_bo_hit += bh;
            sum_bo_miss += bm;
            sum_ring_hit += rh;
            sum_ring_miss += rm;
            sum_exp += ex;
            sum_evict += ev;
        }
        line = next ? next + 1 : NULL;
    }
    assert(sum_bo_hit == 1 && sum_bo_miss == 4);
    assert(sum_ring_hit == 1 && sum_ring_miss == 1);
    assert(sum_exp == 1 && sum_evict == 1);

    /* 6. 0034: a BO the kernel refuses gives every cached BO back and is asked for once more; with
     * nothing cached it is refused at once */
    g_fake_sec = 400;
    fd_bo_cache_cleanup(&dev->bo_cache, 0);
    fd_bo_cache_cleanup(&dev->ring_cache, 0);
    struct fd_bo *k0 = fd_bo_new(dev, 8u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "k0");
    struct fd_bo *k1 = fd_bo_new(dev, 12u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "k1");
    fd_bo_del(k0);
    fd_bo_del(k1);
    g_space_limit = g_space_used + (4u << 20);
    reset_counters();
    struct fd_bo *room = fd_bo_new(dev, 16u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "room");
    assert(room && g_backend_new_calls == 2 && g_backend_close_calls == 2);
    fd_bo_del(room);
    fd_bo_cache_cleanup(&dev->bo_cache, 0);
    g_space_limit = g_space_used + (4u << 20);
    reset_counters();
    /* (no name: fd_bo_new() names what it got, NULL included) */
    assert(!fd_bo_new(dev, 16u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, NULL) && g_backend_new_calls == 1);
    g_space_limit = UINT64_MAX;

    /* 6b. 0034: an IOSurface refused for want of room does the same, once; other refusals do not */
    struct fd_bo *k2 = fd_bo_new(dev, 8u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "k2");
    fd_bo_del(k2);
    reset_counters();
    g_import_calls = 0;
    g_import_failures = 1;
    g_import_errno = ENOENT;
    assert(!fd_bo_from_dmabuf(dev, 480) && g_import_calls == 1 && g_backend_close_calls == 0);
    g_import_failures = 1;
    g_import_errno = ENOSPC;
    struct fd_bo *surface = fd_bo_from_dmabuf(dev, 481);
    assert(surface && g_import_calls == 3 && g_backend_close_calls == 1);
    fd_bo_del(surface);
    struct fd_bo *k3 = fd_bo_new(dev, 8u << 20, FD_BO_NOMAP | FD_BO_HINT_IMAGE, "k3");
    fd_bo_del(k3);
    g_import_failures = 3;
    assert(!fd_bo_from_dmabuf(dev, 482) && g_import_calls == 5 && g_backend_close_calls == 3);
    g_import_failures = 0;

    destroy_test_device(dev);
    printf("test-fd-bo-cache-reuse: ALL PASS\n");
    return 0;
}
"""


def run_build(mesa_dir: Path, build_dir: Path, overrides: dict[str, tuple[str, str]] | None = None) -> int:
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        drm_copy = tdir / "drm"
        drm_copy.mkdir()
        names = ["freedreno_bo.c", "freedreno_bo_cache.c", "freedreno_bo_heap.c", "freedreno_priv.h", "freedreno_drmif.h"]
        for fn in names:
            (drm_copy / fn).write_text((mesa_dir / "src/freedreno/drm" / fn).read_text())
        for name in LATER:
            # (--forward refuses a patch the tree has already; macOS patch answers 0 to any -R --dry-run)
            patch = ["patch", "-s", "--forward", "--fuzz=0", "--batch", "--no-backup-if-mismatch",
                     "-d", str(drm_copy), "-p4"]
            with open(PATCHES / name, "rb") as stream:
                missing = subprocess.run([*patch, "--dry-run"], stdin=stream, capture_output=True).returncode == 0
            if missing:
                with open(PATCHES / name, "rb") as stream:
                    subprocess.run(patch, stdin=stream, check=True)
        for fn in names:
            if overrides and fn in overrides:
                txt = (drm_copy / fn).read_text()
                old, new = overrides[fn]
                assert old in txt, f"mutation target missing in {fn}"
                (drm_copy / fn).write_text(txt.replace(old, new, 1))
        (tdir / "harness.c").write_text(HARNESS_C)

        incs = [
            f"-I{drm_copy}",
            f"-I{build_dir}/src/freedreno/drm",
            f"-I{mesa_dir}/src/freedreno/drm",
            f"-I{build_dir}/src/freedreno",
            f"-I{mesa_dir}/src/freedreno",
            f"-I{build_dir}/src/freedreno/registers",
            f"-I{mesa_dir}/src/freedreno/registers",
            f"-I{build_dir}/src/freedreno/registers/adreno",
            f"-I{mesa_dir}/src/freedreno/registers/adreno",
            f"-I{build_dir}/src/freedreno/common",
            f"-I{mesa_dir}/src/freedreno/common",
            f"-I{build_dir}/include",
            f"-I{mesa_dir}/include",
            f"-I{build_dir}/src",
            f"-I{mesa_dir}/src",
            f"-I{mesa_dir}/src/annibale-drm",
            f"-I{build_dir}/src/util",
            f"-I{build_dir}/src/util/format",
        ]
        defs = ["-DHAVE_PTHREAD=1", "-DHAVE_STRUCT_TIMESPEC=1", "-DHAVE_TIMESPEC_GET=1", "-DHAVE_FREEDRENO", "-D__APPLE__"]
        cflags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-missing-field-initializers", "-fsanitize=address,undefined", "-fno-sanitize=vla-bound", *defs, *incs]
        objs = []
        for fn, extra in [
            (drm_copy / "freedreno_bo_cache.c", ["-Dclock_gettime=test_clock_gettime"]),
            (drm_copy / "freedreno_bo_heap.c", []),
            (drm_copy / "freedreno_bo.c", []),
            (mesa_dir / "src/util/vma.c", []),
            (tdir / "harness.c", []),
        ]:
            obj = tdir / f"{fn.stem}.o"
            subprocess.run(["clang", "-c", *cflags, *extra, str(fn), "-o", str(obj)], check=True)
            objs.append(str(obj))
        bin_path = tdir / "test_bin"
        subprocess.run(["clang", "-fsanitize=address,undefined", *objs, "-lpthread", "-o", str(bin_path)], check=True)
        res = subprocess.run([str(bin_path)], capture_output=True, text=True)
        if not overrides:
            sys.stdout.write(res.stdout)
            if res.returncode != 0:
                sys.stderr.write(res.stderr)
        return res.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutations", action="store_true")
    ap.add_argument("--mesa-dir", type=Path, default=MESA)
    ap.add_argument("--build-dir", type=Path, default=BUILD)
    args = ap.parse_args()
    rc = run_build(args.mesa_dir, args.build_dir)
    if rc != 0:
        raise SystemExit(f"production check failed with rc={rc}")
    if args.mutations:
        mutations = {
            "ring_heap_skip_readonly": ("freedreno_bo.c", ("} else if ((alloc_flags == ring_alloc_flags) &&", "} else if (0 && (alloc_flags == ring_alloc_flags) &&")),
            "ring_demote_missing": ("freedreno_bo.c", ("if (!dev->has_cached_coherent)\n         ring_alloc_flags &= ~FD_BO_CACHED_COHERENT;", "")),
            "default_heap_skip_nomap": ("freedreno_bo.c", ("((alloc_flags == FD_BO_NOMAP) && !(flags & FD_BO_HINT_IMAGE))", "0")),
            "nomap_align_64": ("freedreno_bo_heap.c", ("(flags & FD_BO_NOMAP) ? MAX2(SUBALLOC_ALIGNMENT, 256u) : SUBALLOC_ALIGNMENT;", "SUBALLOC_ALIGNMENT;")),
            "heap_clean_break": ("freedreno_bo_heap.c", ("heap_clean_note(heap, bo);\n            continue;", "heap_clean_note(heap, bo);\n            break;")),
            "heap_clean_releases_busy": ("freedreno_bo_heap.c", ("if (state != FD_BO_STATE_IDLE) {", "if (false) {")),
            "heap_clean_without_fence_lock": ("freedreno_bo_heap.c", ("            simple_mtx_lock(&fence_lock);\n            fenced = true;", "            fenced = false;")),
            "heap_clean_locks_fenceless": ("freedreno_bo_heap.c", ("if (idle && bo->nr_fences) {", "if (idle) {")),
            "heap_clean_judges_all": ("freedreno_bo_heap.c", ("if (idle && heap->clean_tail && !heap_clean_retired(heap))", "if (idle && heap->clean_tail && !heap_clean_retired(heap) && false)")),
            "heap_clean_never_again": ("freedreno_bo_heap.c", ("if (idle && heap->clean_tail && !heap_clean_retired(heap))", "if (idle && heap->clean_tail && (heap_clean_retired(heap) || true))")),
            "heap_clean_keeps_newest": ("freedreno_bo_heap.c", ("fd_fence_before(f->ufence, heap->clean_wait[i].fence)", "fd_fence_before(heap->clean_wait[i].fence, f->ufence)")),
            "heap_clean_first_pipe_only": ("freedreno_bo_heap.c", ("for (unsigned i = 0; i < heap->clean_waits; i++) {", "for (unsigned i = 0; i < 1 && i < heap->clean_waits; i++) {")),
            "heap_clean_record_overflow": ("freedreno_bo_heap.c", ("heap->clean_waits = ARRAY_SIZE(heap->clean_wait) + 1;\n         return;", "return;")),
            "heap_notes_read_clock": ("freedreno_bo.c", ("(p_atomic_inc_return(&heap_notes) & 255) != 0", "(p_atomic_inc_return(&heap_notes) & 0) != 0")),
            "find_in_bucket_break": ("freedreno_bo_cache.c", ("if (fd_bo_state(entry) != FD_BO_STATE_IDLE) {\n         continue;\n      }", "if (fd_bo_state(entry) != FD_BO_STATE_IDLE) {\n         break;\n      }")),
            "cache_max_size_64m": ("freedreno_bo_cache.c", ("unsigned long size, cache_max_size = 128 * 1024 * 1024;", "unsigned long size, cache_max_size = 64 * 1024 * 1024;")),
            "cache_expire_1s": ("freedreno_bo_cache.c", ("if (time && ((time - bo->free_time) <= 3))", "if (time && ((time - bo->free_time) <= 1))")),
            "stats_ring_vs_bo": ("freedreno_bo_cache.c", ("is_ring_cache(cache) ? FD_BO_STAT_RING_CACHE_HIT", "0 ? FD_BO_STAT_RING_CACHE_HIT")),
            "stats_expired_missing": ("freedreno_bo_cache.c", ("fd_bo_stats_note(FD_BO_STAT_EXPIRED, (uint32_t)cnt);", "")),
            "stats_evicted_missing": ("freedreno_bo_cache.c", ("fd_bo_stats_note(FD_BO_STAT_EVICTED, 1);\n   return -1;\n}", "return -1;\n}")),
            "refusal_not_purged": ("freedreno_bo.c", ("if (!bo && bo_caches_purge(dev, size))", "if (!bo && 0)")),
            "purge_not_asked_again": ("freedreno_bo.c", ("      bo = dev->funcs->bo_new(dev, size, flags);\n#endif", "      (void)0;\n#endif")),
            "cleanup_counts_nothing": ("freedreno_bo_cache.c", ("   cache->time = time;\n   return cnt;", "   cache->time = time;\n   return 0;")),
            "import_purges_for_any_refusal": ("freedreno_bo.c", ("bool shortage = errno == ENOSPC || errno == EMFILE || errno == ENOMEM;", "bool shortage = true;")),
        }
        for name, (fn, repl) in mutations.items():
            mrc = run_build(args.mesa_dir, args.build_dir, {fn: repl})
            assert mrc != 0, f"mutation {name} escaped"
        print(f"Mesa 0031/0032/0033/0034 heap and cache mutations detected: {len(mutations)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
