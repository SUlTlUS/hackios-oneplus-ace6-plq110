/* SCSI READ CAPACITY(10), LUN 0. This code constructs/parses bytes only. */
#ifndef PLQ110_UFS_CAPACITY_H
#define PLQ110_UFS_CAPACITY_H

#include "plq110-ufs-write-guard.h"

static inline void
plq110_ufs_make_capacity10(uint8_t tag, uint8_t out[32])
{
	for (unsigned i = 0; i < 32; i++) out[i] = 0;
	out[0] = 0x01;
	out[1] = 0x40; /* device to host */
	out[3] = tag;
	out[15] = 8;
	out[16] = 0x25;
}

static inline uint32_t
plq110_ufs_be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* Reject the READ CAPACITY(10) sentinel: it needs the 16-byte command. */
static inline bool
plq110_ufs_parse_capacity10(const uint8_t data[8], uint64_t *blocks_out)
{
	if (!data || !blocks_out) return false;
	uint32_t last = plq110_ufs_be32(data);
	if (last == UINT32_MAX || last < 4 || plq110_ufs_be32(data + 4) != PLQ110_UFS_BLOCK_BYTES) return false;
	*blocks_out = (uint64_t)last + 1;
	return true;
}

#endif
