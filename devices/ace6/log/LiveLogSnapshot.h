/* SPDX-License-Identifier: MIT */
#ifndef PLQ110_LIVE_LOG_SNAPSHOT_H
#define PLQ110_LIVE_LOG_SNAPSHOT_H
#include "LiveLogAbi.h"

/* Keep the immutable boot prefix and the latest full ring in time order.
 * Reject a changed cursor so bailing out never exports a mixed rotation. */
static unsigned int
plq110_live_snapshot(const struct plq110_live_source *source, unsigned char *out)
{
    for (unsigned int attempt = 0; attempt < 3; ++attempt) {
        unsigned int length = __atomic_load_n(source->length, __ATOMIC_ACQUIRE);
        unsigned int ring_at = __atomic_load_n(source->ring_at, __ATOMIC_ACQUIRE);
        unsigned char wrapped = __atomic_load_n(source->wrapped, __ATOMIC_ACQUIRE);
        if (length > PLQ110_LIVE_CAPACITY || ring_at >= PLQ110_LIVE_RING ||
            wrapped > 1 || (wrapped && length < PLQ110_LIVE_CAPACITY - 1)) {
            continue;
        }
        if (!wrapped) {
            for (unsigned int i = 0; i < length; ++i) {
                out[i] = source->log[i];
            }
        } else {
            for (unsigned int i = 0; i < PLQ110_LIVE_HEAD; ++i) {
                out[i] = source->log[i];
            }
            unsigned int tail = PLQ110_LIVE_RING - ring_at;
            for (unsigned int i = 0; i < tail; ++i) {
                out[PLQ110_LIVE_HEAD + i] = source->log[PLQ110_LIVE_HEAD + ring_at + i];
            }
            for (unsigned int i = 0; i < ring_at; ++i) {
                out[PLQ110_LIVE_HEAD + tail + i] = source->log[PLQ110_LIVE_HEAD + i];
            }
        }
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (length == __atomic_load_n(source->length, __ATOMIC_RELAXED) &&
            ring_at == __atomic_load_n(source->ring_at, __ATOMIC_RELAXED) &&
            wrapped == __atomic_load_n(source->wrapped, __ATOMIC_RELAXED)) {
            return wrapped ? PLQ110_LIVE_CAPACITY : length;
        }
    }
    return 0;
}
#endif
