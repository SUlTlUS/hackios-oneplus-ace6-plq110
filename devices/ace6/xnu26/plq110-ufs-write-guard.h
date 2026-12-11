/* Partition-scoped READ(10)/WRITE(10) address validation for PLQ110.
 * This helper does not discover partitions, issue commands, or enable writes.
 * Its caller must first validate GPT identity, CRCs and device capacity.
 */
#ifndef PLQ110_UFS_WRITE_GUARD_H
#define PLQ110_UFS_WRITE_GUARD_H

#include <stdint.h>
#include <stdbool.h>

#define PLQ110_UFS_BLOCK_BYTES 4096u
#define PLQ110_UFS_READ10_LIMIT (UINT64_C(1) << 32)

struct plq110_ufs_range {
	uint64_t start;
	uint64_t blocks;
};

struct plq110_ufs_write_ranges {
	struct plq110_ufs_range var;
	struct plq110_ufs_range nvram;
};

static inline bool
plq110_ufs_valid_range(struct plq110_ufs_range range, uint64_t lun_blocks)
{
	return range.blocks != 0 && range.start < lun_blocks &&
	       range.blocks <= lun_blocks - range.start &&
	       range.start < PLQ110_UFS_READ10_LIMIT &&
	       range.blocks <= PLQ110_UFS_READ10_LIMIT - range.start;
}

static inline bool
plq110_ufs_valid_write_ranges(struct plq110_ufs_write_ranges ranges, uint64_t lun_blocks)
{
	if (!plq110_ufs_valid_range(ranges.var, lun_blocks) ||
	    !plq110_ufs_valid_range(ranges.nvram, lun_blocks)) {
		return false;
	}
	return ranges.var.start + ranges.var.blocks <= ranges.nvram.start ||
	       ranges.nvram.start + ranges.nvram.blocks <= ranges.var.start;
}

/* offset and length are bytes relative to the selected, already validated partition. */
static inline bool
plq110_ufs_write_address(struct plq110_ufs_range range, uint64_t lun_blocks,
    uint64_t offset, uint64_t length, uint32_t max_blocks, uint32_t *lba_out, uint32_t *blocks_out)
{
	if (!lba_out || !blocks_out || !plq110_ufs_valid_range(range, lun_blocks) ||
	    length == 0 || offset % PLQ110_UFS_BLOCK_BYTES || length % PLQ110_UFS_BLOCK_BYTES) {
		return false;
	}
	uint64_t first = offset / PLQ110_UFS_BLOCK_BYTES;
	uint64_t blocks = length / PLQ110_UFS_BLOCK_BYTES;
	if (first >= range.blocks || blocks > range.blocks - first || blocks > max_blocks || blocks > UINT16_MAX) {
		return false;
	}
	*lba_out = (uint32_t)(range.start + first);
	*blocks_out = (uint32_t)blocks;
	return true;
}

#endif
