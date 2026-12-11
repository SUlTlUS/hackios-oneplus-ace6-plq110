/* Construct a bounded LUN 0 WRITE(10) UPIU. Does not submit hardware I/O. */
#ifndef PLQ110_UFS_WRITE_COMMAND_H
#define PLQ110_UFS_WRITE_COMMAND_H

#include "plq110-ufs-write-guard.h"

enum plq110_ufs_write_target {
	PLQ110_UFS_WRITE_VAR,
	PLQ110_UFS_WRITE_NVRAM,
};

static inline bool
plq110_ufs_make_write10(struct plq110_ufs_write_ranges ranges, uint64_t lun_blocks,
    enum plq110_ufs_write_target target, uint64_t offset, uint64_t length,
    uint8_t tag, bool fua, uint8_t out[32])
{
	uint32_t lba, blocks;
	struct plq110_ufs_range range;
	if (!out || !plq110_ufs_valid_write_ranges(ranges, lun_blocks)) {
		return false;
	}
	if (target == PLQ110_UFS_WRITE_VAR) {
		range = ranges.var;
	} else if (target == PLQ110_UFS_WRITE_NVRAM) {
		range = ranges.nvram;
	} else {
		return false;
	}
	if (!plq110_ufs_write_address(range, lun_blocks, offset, length, 32, &lba, &blocks)) {
		return false;
	}
	for (unsigned i = 0; i < 32; i++) {
		out[i] = 0;
	}
	out[0] = 0x01; /* UPIU command */
	out[1] = 0x20; /* host to device */
	out[2] = 0;    /* the two partitions are on LUN 0 */
	out[3] = tag;
	out[12] = (uint8_t)(length >> 24);
	out[13] = (uint8_t)(length >> 16);
	out[14] = (uint8_t)(length >> 8);
	out[15] = (uint8_t)length;
	out[16] = 0x2a; /* WRITE(10) */
	out[17] = fua ? 0x08 : 0;
	out[18] = (uint8_t)(lba >> 24);
	out[19] = (uint8_t)(lba >> 16);
	out[20] = (uint8_t)(lba >> 8);
	out[21] = (uint8_t)lba;
	out[23] = (uint8_t)(blocks >> 8);
	out[24] = (uint8_t)blocks;
	return true;
}

#endif
