/* Partition-restricted polled writes for the PLQ110 loader's K90 mailbox.
 * All operations share the read host's single transfer slot and must be
 * serialized with reads, cache synchronization and XNU controller ownership.
 */
#ifndef PLQ110_LOADER_K90_UFS_HC_WRITE_H
#define PLQ110_LOADER_K90_UFS_HC_WRITE_H

#include "loader-k90-ufs-hc-ro.h"
#include "xnu26/plq110-ufs-write-command.h"

struct plq110_write_hc {
	struct plq110_ro_hc *host;
	struct plq110_ufs_write_ranges ranges;
};

static inline bool
plq110_write_hc_command(struct plq110_write_hc *writer, const uint8_t upiu[32], bool data_out)
{
	if (!writer || !writer->host || !upiu) return false;
	struct plq110_ro_hc *h = writer->host;
	if (!plq110_ro_hc_list_owned(h) || !h->capacity_blocks ||
	    !plq110_ufs_valid_write_ranges(writer->ranges, h->capacity_blocks)) return false;
	uint8_t expected[32] = {0};
	if (data_out) {
		uint64_t lba = (uint64_t)upiu[18] << 24 | (uint64_t)upiu[19] << 16 |
		    (uint64_t)upiu[20] << 8 | upiu[21];
		struct plq110_ufs_range r = writer->ranges.var;
		enum plq110_ufs_write_target target = PLQ110_UFS_WRITE_VAR;
		if (lba < r.start || lba - r.start >= r.blocks) {
			r = writer->ranges.nvram;
			target = PLQ110_UFS_WRITE_NVRAM;
		}
		if (lba < r.start || lba - r.start >= r.blocks ||
		    !plq110_ufs_make_write10(writer->ranges, h->capacity_blocks, target,
		    (lba - r.start) * PLQ110_UFS_BLOCK_BYTES, PLQ110_UFS_BLOCK_BYTES, 0, true, expected)) return false;
	} else {
		expected[0] = 0x01;
		expected[16] = 0x35;
	}
	for (unsigned i = 0; i < 32; i++) if (upiu[i] != expected[i]) return false;
	if (h->ops.read32(h->ctx, PLQ_RO_UTRLDBR) != 0u) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	uint8_t *ucd = h->desc + PLQ_RO_UCD_OFFSET;
	for (unsigned i = 0; i < PLQ_RO_DESC_BYTES; i++) h->desc[i] = 0;
	for (unsigned i = 0; i < 32; i++) ucd[i] = upiu[i];
	uint32_t *utrd = (uint32_t *)(void *)h->desc;
	uint32_t *prd = (uint32_t *)(void *)(ucd + PLQ_RO_PRDT_OFFSET);
	if (data_out) {
		prd[0] = (uint32_t)h->data_pa; prd[1] = (uint32_t)(h->data_pa >> 32);
		prd[3] = PLQ110_UFS_BLOCK_BYTES - 1u;
		h->ops.cache(h->ctx, h->data, PLQ110_UFS_BLOCK_BYTES);
	}
	uint64_t ucd_pa = h->desc_pa + PLQ_RO_UCD_OFFSET;
	utrd[0] = (1u << 28) | (1u << 24) | (data_out ? (1u << 25) : 0u);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa; utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
	utrd[7] = ((PLQ_RO_PRDT_OFFSET / 4u) << 16) | (data_out ? 1u : 0u);
	h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
	h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
	h->ops.write32(h->ctx, PLQ_RO_UTRLDBR, 1u);
	if (!plq110_ro_hc_wait(h, PLQ_RO_UTRLDBR, 1u, 0u)) return false;
	h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
	h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
	if ((utrd[2] & 0xffu) || ucd[512] != 0x21u || ucd[518] || ucd[519]) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	return true;
}

/* Call only with an exact, GPT-validated pair of ranges from this device. */
static inline bool
plq110_write_hc_one(struct plq110_write_hc *writer, enum plq110_ufs_write_target target,
    uint64_t offset, const uint8_t *data)
{
	if (!writer || !writer->host || !data) return false;
	struct plq110_ro_hc *h = writer->host;
	uint8_t upiu[32];
	if (!plq110_ro_hc_list_owned(h) || !h->capacity_blocks ||
	    !plq110_ufs_make_write10(writer->ranges, h->capacity_blocks, target, offset,
	    PLQ110_UFS_BLOCK_BYTES, 0, true, upiu)) return false;
	for (unsigned i = 0; i < PLQ110_UFS_BLOCK_BYTES; i++) h->data[i] = data[i];
	return plq110_write_hc_command(writer, upiu, true);
}

static inline bool
plq110_write_hc_sync(struct plq110_write_hc *writer)
{
	if (!writer || !writer->host || !writer->host->capacity_blocks ||
	    !plq110_ufs_valid_write_ranges(writer->ranges, writer->host->capacity_blocks)) return false;
	uint8_t upiu[32] = {0};
	upiu[0] = 0x01; /* command, LUN 0, no data */
	upiu[16] = 0x35; /* SYNCHRONIZE CACHE(10) */
	return plq110_write_hc_command(writer, upiu, false);
}

#endif
