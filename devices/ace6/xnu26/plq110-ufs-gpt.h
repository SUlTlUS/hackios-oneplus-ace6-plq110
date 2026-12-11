/* Verify both GPT copies before deriving PLQ110's writable partition ranges.
 * Inputs are complete 4096-byte blocks, read from LUN 0. This deliberately
 * accepts only the 32-entry/128-byte layout measured on the target device.
 * It validates geometry, not device identity, APFS, or ownership of the data.
 */
#ifndef PLQ110_UFS_GPT_H
#define PLQ110_UFS_GPT_H

#include "plq110-ufs-write-guard.h"

struct plq110_gpt_parts {
	struct plq110_ufs_range os;
	struct plq110_ufs_write_ranges writable;
};

static inline uint32_t
plq_gpt_u32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline uint64_t
plq_gpt_u64(const uint8_t *p)
{
	return (uint64_t)plq_gpt_u32(p) | (uint64_t)plq_gpt_u32(p + 4) << 32;
}

static inline bool
plq_gpt_equal(const uint8_t *a, const uint8_t *b, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++) {
		if (a[i] != b[i]) return false;
	}
	return true;
}

static inline bool
plq_gpt_zero(const uint8_t *p, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++) {
		if (p[i] != 0) return false;
	}
	return true;
}

static inline uint32_t
plq_gpt_crc(const uint8_t *p, uint32_t n, bool header)
{
	uint32_t crc = UINT32_MAX;
	for (uint32_t i = 0; i < n; i++) {
		uint8_t byte = (header && i >= 16 && i < 20) ? 0 : p[i];
		crc ^= byte;
		for (unsigned bit = 0; bit < 8; bit++) {
			crc = (crc >> 1) ^ ((0u - (crc & 1u)) & 0xedb88320u);
		}
	}
	return ~crc;
}

static inline bool
plq_gpt_header_ok(const uint8_t *h)
{
	static const uint8_t sig[8] = { 'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T' };
	uint32_t size = plq_gpt_u32(h + 12);
	return plq_gpt_equal(h, sig, 8) && plq_gpt_u32(h + 8) == 0x10000u &&
	       size >= 92u && size <= PLQ110_UFS_BLOCK_BYTES && plq_gpt_u32(h + 20) == 0u &&
	       plq_gpt_u32(h + 16) == plq_gpt_crc(h, size, true) &&
	       plq_gpt_u32(h + 80) == 32u && plq_gpt_u32(h + 84) == 128u &&
	       !plq_gpt_zero(h + 56, 16);
}

/* Match the whole UTF-16LE field; no prefixes or hidden suffixes. */
static inline bool
plq_gpt_name(const uint8_t *entry, const char *name)
{
	unsigned i = 0;
	while (i < 36 && name[i] != 0) {
		if (entry[56 + 2 * i] != (uint8_t)name[i] || entry[57 + 2 * i] != 0) return false;
		i++;
	}
	return i < 36 && plq_gpt_zero(entry + 56 + 2 * i, 72 - 2 * i);
}

static inline bool
plq110_gpt_validate(const uint8_t *primary, const uint8_t *entries,
    const uint8_t *backup_entries, const uint8_t *backup, uint64_t lun_blocks,
    struct plq110_gpt_parts *out)
{
	struct plq110_gpt_parts found = {0};
	unsigned matched = 0;
	if (!primary || !entries || !backup_entries || !backup || !out ||
	    lun_blocks < 5 || lun_blocks > PLQ110_UFS_READ10_LIMIT ||
	    !plq_gpt_header_ok(primary) || !plq_gpt_header_ok(backup)) return false;
	uint64_t last_lba = lun_blocks - 1, first = plq_gpt_u64(primary + 40), last = plq_gpt_u64(primary + 48);
	if (plq_gpt_u64(primary + 24) != 1 || plq_gpt_u64(primary + 32) != last_lba ||
	    plq_gpt_u64(backup + 24) != last_lba || plq_gpt_u64(backup + 32) != 1 ||
	    plq_gpt_u64(primary + 72) != 2 || first < 3 || first > last ||
	    plq_gpt_u64(backup + 72) <= last || plq_gpt_u64(backup + 72) >= last_lba ||
	    plq_gpt_u64(backup + 40) != first || plq_gpt_u64(backup + 48) != last ||
	    plq_gpt_u32(primary + 12) != plq_gpt_u32(backup + 12) ||
	    !plq_gpt_equal(primary + 56, backup + 56, 16) ||
	    plq_gpt_u32(primary + 88) != plq_gpt_u32(backup + 88) ||
	    plq_gpt_crc(entries, PLQ110_UFS_BLOCK_BYTES, false) != plq_gpt_u32(primary + 88) ||
	    !plq_gpt_equal(entries, backup_entries, PLQ110_UFS_BLOCK_BYTES)) return false;

	for (unsigned i = 0; i < 32; i++) {
		const uint8_t *e = entries + 128 * i;
		if (plq_gpt_zero(e, 16)) continue;
		uint64_t start = plq_gpt_u64(e + 32), end = plq_gpt_u64(e + 40);
		if (plq_gpt_zero(e + 16, 16) || start < first || start > end || end > last) return false;
		for (unsigned j = 0; j < i; j++) {
			const uint8_t *other = entries + 128 * j;
			if (plq_gpt_zero(other, 16)) continue;
			if (plq_gpt_equal(e + 16, other + 16, 16) ||
			    (start <= plq_gpt_u64(other + 40) && plq_gpt_u64(other + 32) <= end)) return false;
		}
		struct plq110_ufs_range range = { start, end - start + 1 };
		unsigned bit = plq_gpt_name(e, "darwin") ? 1u : plq_gpt_name(e, "darwin_var") ? 2u :
		    plq_gpt_name(e, "darwin_nvram") ? 4u : 0u;
		if (bit && (matched & bit)) return false;
		matched |= bit;
		if (bit == 1) found.os = range;
		if (bit == 2) found.writable.var = range;
		if (bit == 4) found.writable.nvram = range;
	}
	if (matched != 7 || !plq110_ufs_valid_range(found.os, lun_blocks) ||
	    !plq110_ufs_valid_write_ranges(found.writable, lun_blocks)) return false;
	*out = found;
	return true;
}

/* The caller serializes the controller and supplies capacity from the device,
 * not from the GPT. The four scratch blocks remain owned by the caller.
 * read_block must complete a single 4 KiB read before returning success.
 */
typedef bool (*plq110_gpt_read_block)(void *ctx, uint32_t lba, uint8_t *dst);

static inline bool
plq110_gpt_discover(plq110_gpt_read_block read_block, void *ctx, uint64_t lun_blocks,
    uint8_t scratch[4][PLQ110_UFS_BLOCK_BYTES], struct plq110_gpt_parts *out)
{
	if (!read_block || !scratch || !out || lun_blocks < 5 || lun_blocks > PLQ110_UFS_READ10_LIMIT) return false;
	if (!read_block(ctx, 1, scratch[0]) || !read_block(ctx, 2, scratch[1]) ||
	    !read_block(ctx, (uint32_t)(lun_blocks - 1), scratch[3]) || !plq_gpt_header_ok(scratch[3])) return false;
	uint64_t backup_table = plq_gpt_u64(scratch[3] + 72);
	if (backup_table < 3 || backup_table >= lun_blocks - 1 ||
	    !read_block(ctx, (uint32_t)backup_table, scratch[2])) return false;
	return plq110_gpt_validate(scratch[0], scratch[1], scratch[2], scratch[3], lun_blocks, out);
}

#endif
