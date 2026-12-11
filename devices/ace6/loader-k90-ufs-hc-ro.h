/* Read-only UFSHCI bootstrap for the K90 mailbox adapter. No platform MMIO,
 * mapping or cache implementation is supplied here. The caller must reserve
 * and validate DMA-visible memory, provide ordered register access, cache
 * clean/invalidate with completion barriers and a monotonic clock, and
 * serialize all calls against the kernel and firmware.
 * A timeout poisons this instance; its DMA memory must remain allocated.
 */
#ifndef PLQ110_LOADER_K90_UFS_HC_RO_H
#define PLQ110_LOADER_K90_UFS_HC_RO_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "xnu26/plq110-ufs-capacity.h"

#define PLQ_RO_HCS 0x30u
#define PLQ_RO_HCE 0x34u
#define PLQ_RO_UTRLBA 0x50u
#define PLQ_RO_UTRLBAU 0x54u
#define PLQ_RO_UTRLDBR 0x58u
#define PLQ_RO_UTRLRSR 0x60u
#define PLQ_RO_UTRLCNR 0x64u
#define PLQ_RO_UTMRLDBR 0x78u
#define PLQ_RO_DESC_BYTES 4096u
#define PLQ_RO_UCD_OFFSET 1024u
#define PLQ_RO_PRDT_OFFSET 1024u

struct plq110_ro_hc_ops {
	uint32_t (*read32)(void *ctx, uint32_t reg);
	void (*write32)(void *ctx, uint32_t reg, uint32_t value);
	void (*cache)(void *ctx, void *address, size_t length);
	uint64_t (*time_us)(void *ctx);
};

struct plq110_ro_hc {
	struct plq110_ro_hc_ops ops;
	void *ctx;
	uint8_t *desc, *data;
	uint64_t desc_pa, data_pa, capacity_blocks;
	bool ready, poisoned;
};

static inline bool
plq110_ro_hc_list_owned(const struct plq110_ro_hc *h)
{
	return h && h->ready && !h->poisoned && h->ops.read32 &&
	       h->ops.read32(h->ctx, PLQ_RO_UTRLBA) == (uint32_t)h->desc_pa &&
	       h->ops.read32(h->ctx, PLQ_RO_UTRLBAU) == (uint32_t)(h->desc_pa >> 32) &&
	       (h->ops.read32(h->ctx, PLQ_RO_UTRLRSR) & 1u) != 0;
}

static inline bool
plq110_ro_hc_wait(struct plq110_ro_hc *h, uint32_t reg, uint32_t mask, uint32_t want)
{
	uint64_t start = h->ops.time_us(h->ctx);
	/* The iteration bound also fails closed if a broken clock stops advancing. */
	for (uint32_t i = 0; i < 50000000u; i++) {
		if ((h->ops.read32(h->ctx, reg) & mask) == want) return true;
		if (h->ops.time_us(h->ctx) - start >= 2000000u) break;
	}
	h->ready = false;
	h->poisoned = true;
	return false;
}

/* The caller zero-initializes h and supplies distinct, pinned DMA regions. */
static inline bool
plq110_ro_hc_init(struct plq110_ro_hc *h)
{
	if (!h || h->ready || h->poisoned || !h->ops.read32 || !h->ops.write32 || !h->ops.cache ||
	    !h->ops.time_us || !h->desc || !h->data || !h->desc_pa || !h->data_pa ||
	    (h->desc_pa & 0x3fffu) || ((uintptr_t)h->desc & 0x3fffu) || (h->data_pa & 3u) ||
	    h->desc_pa > UINT64_MAX - PLQ_RO_DESC_BYTES || h->data_pa > UINT64_MAX - 4096u ||
	    !(h->desc_pa + PLQ_RO_DESC_BYTES <= h->data_pa || h->data_pa + 4096u <= h->desc_pa)) return false;
	if (!(h->ops.read32(h->ctx, PLQ_RO_HCE) & 1u) ||
	    (h->ops.read32(h->ctx, PLQ_RO_HCS) & 3u) != 3u ||
	    h->ops.read32(h->ctx, PLQ_RO_UTRLDBR) != 0u ||
	    h->ops.read32(h->ctx, PLQ_RO_UTMRLDBR) != 0u) return false;
	h->ops.write32(h->ctx, PLQ_RO_UTRLRSR, 0u);
	if (!plq110_ro_hc_wait(h, PLQ_RO_UTRLRSR, 1u, 0u)) return false;
	for (unsigned i = 0; i < PLQ_RO_DESC_BYTES; i++) h->desc[i] = 0;
	h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
	h->ops.write32(h->ctx, PLQ_RO_UTRLBA, (uint32_t)h->desc_pa);
	h->ops.write32(h->ctx, PLQ_RO_UTRLBAU, (uint32_t)(h->desc_pa >> 32));
	if (h->ops.read32(h->ctx, PLQ_RO_UTRLBA) != (uint32_t)h->desc_pa ||
	    h->ops.read32(h->ctx, PLQ_RO_UTRLBAU) != (uint32_t)(h->desc_pa >> 32)) {
		h->poisoned = true;
		return false;
	}
	h->ops.write32(h->ctx, PLQ_RO_UTRLRSR, 1u);
	if (!plq110_ro_hc_wait(h, PLQ_RO_UTRLRSR, 1u, 1u)) return false;
	h->ready = true;
	return true;
}

/* Match the PLQ110 kernel bootstrap: wake the UFS device well-known LUN,
 * then query LUN 0 readiness. A completed SCSI check condition is returned
 * to the caller; a timeout or malformed controller response poisons DMA. */
static inline bool
plq110_ro_hc_ready_cmd(struct plq110_ro_hc *h, bool start)
{
    if (!plq110_ro_hc_list_owned(h) || h->ops.read32(h->ctx, PLQ_RO_UTRLDBR)) return false;
    for (unsigned i = 0; i < PLQ_RO_DESC_BYTES; i++) h->desc[i] = 0;
    uint32_t *utrd = (uint32_t *)(void *)h->desc;
    uint8_t *ucd = h->desc + PLQ_RO_UCD_OFFSET;
    ucd[0] = 1;
    if (start) { ucd[2] = 0xd0; ucd[16] = 0x1b; ucd[20] = 0x10; }
    uint64_t ucd_pa = h->desc_pa + PLQ_RO_UCD_OFFSET;
    utrd[0] = 1u << 24;
    utrd[2] = 0x0f;
    utrd[4] = (uint32_t)ucd_pa; utrd[5] = (uint32_t)(ucd_pa >> 32);
    utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
    utrd[7] = ((PLQ_RO_PRDT_OFFSET / 4u) << 16);
    h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
    h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
    h->ops.write32(h->ctx, PLQ_RO_UTRLDBR, 1u);
    if (!plq110_ro_hc_wait(h, PLQ_RO_UTRLDBR, 1u, 0u)) return false;
    h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
    h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
    if ((utrd[2] & 0xffu) != 0 || ucd[512] != 0x21u) {
        h->ready = false; h->poisoned = true; return false;
    }
    return ucd[518] == 0 && ucd[519] == 0;
}

/* Only READ(10) and READ CAPACITY(10) on LUN 0 or LUN 4 can reach the controller. */
static inline bool
plq110_ro_hc_read_lun_one(struct plq110_ro_hc *h, uint8_t lun, uint32_t lba, bool capacity, void *out)
{
	if ((lun != 0u && lun != 4u) || !plq110_ro_hc_list_owned(h) || !out) return false;
	if ((h->ops.read32(h->ctx, PLQ_RO_UTRLDBR) & 1u) != 0u) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	uint32_t transfer = capacity ? 8u : PLQ110_UFS_BLOCK_BYTES;
	uint8_t *ucd = h->desc + PLQ_RO_UCD_OFFSET;
	for (unsigned i = 0; i < PLQ_RO_DESC_BYTES; i++) h->desc[i] = 0;
	uint32_t *utrd = (uint32_t *)(void *)h->desc;
	uint32_t *prd = (uint32_t *)(void *)(ucd + PLQ_RO_PRDT_OFFSET);
	ucd[0] = 1; ucd[1] = 0x40; ucd[2] = lun; /* command, device to host; LUN, slot 0 */
	ucd[12] = (uint8_t)(transfer >> 24); ucd[13] = (uint8_t)(transfer >> 16);
	ucd[14] = (uint8_t)(transfer >> 8); ucd[15] = (uint8_t)transfer;
	ucd[16] = capacity ? 0x25 : 0x28;
	if (!capacity) {
		ucd[18] = (uint8_t)(lba >> 24); ucd[19] = (uint8_t)(lba >> 16);
		ucd[20] = (uint8_t)(lba >> 8); ucd[21] = (uint8_t)lba;
		ucd[24] = 1;
	}
	prd[0] = (uint32_t)h->data_pa; prd[1] = (uint32_t)(h->data_pa >> 32); prd[3] = transfer - 1;
	uint64_t ucd_pa = h->desc_pa + PLQ_RO_UCD_OFFSET;
	utrd[0] = (1u << 28) | (1u << 24) | (2u << 25);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa; utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
	utrd[7] = ((PLQ_RO_PRDT_OFFSET / 4u) << 16) | 1u;
	h->ops.cache(h->ctx, h->data, transfer);
	h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
	h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
	h->ops.write32(h->ctx, PLQ_RO_UTRLDBR, 1u);
	if (!plq110_ro_hc_wait(h, PLQ_RO_UTRLDBR, 1u, 0u)) return false;
	h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
	h->ops.cache(h->ctx, h->data, transfer);
	h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
	if ((utrd[2] & 0xffu) != 0u || ucd[512] != 0x21u || ucd[518] != 0u || ucd[519] != 0u) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	uint8_t *dst = (uint8_t *)out;
	for (uint32_t i = 0; i < transfer; i++) dst[i] = h->data[i];
	return true;
}

static inline bool
plq110_ro_hc_read_one(struct plq110_ro_hc *h, uint32_t lba, bool capacity, void *out)
{
	return plq110_ro_hc_read_lun_one(h, 0u, lba, capacity, out);
}

static inline bool
plq110_ro_hc_capacity_lun(struct plq110_ro_hc *h, uint8_t lun, uint64_t *blocks)
{
	uint8_t response[8];
	uint64_t capacity;
	if ((lun != 0u && lun != 4u) || !blocks ||
	    !plq110_ro_hc_read_lun_one(h, lun, 0u, true, response) ||
	    !plq110_ufs_parse_capacity10(response, &capacity)) return false;
	if (lun == 0u) h->capacity_blocks = capacity;
	*blocks = capacity;
	return true;
}

static inline bool
plq110_ro_hc_capacity(struct plq110_ro_hc *h, uint64_t *blocks)
{
	return plq110_ro_hc_capacity_lun(h, 0u, blocks);
}

static inline bool
plq110_ro_hc_read_lun(struct plq110_ro_hc *h, uint8_t lun, uint64_t lun_blocks,
    uint32_t lba, uint32_t blocks, void *out)
{
	if (!h || (lun != 0u && lun != 4u) || !lun_blocks || !blocks || !out ||
	    (uint64_t)lba + blocks > lun_blocks) return false;
	uint8_t *dst = (uint8_t *)out;
	for (uint32_t i = 0; i < blocks; i++) {
		if (!plq110_ro_hc_read_lun_one(h, lun, lba + i, false,
		    dst + (size_t)i * PLQ110_UFS_BLOCK_BYTES)) return false;
	}
	return true;
}

static inline bool
plq110_ro_hc_read(void *ctx, uint32_t lba, uint32_t blocks, void *out)
{
	struct plq110_ro_hc *h = (struct plq110_ro_hc *)ctx;
	return h ? plq110_ro_hc_read_lun(h, 0u, h->capacity_blocks, lba, blocks, out) : false;
}

/* Read or write UFS Boot LUN attribute bBootLunEn (IDN 0x00) via Query Request UPIU. */
static inline bool
plq110_ro_hc_query_boot_lun(struct plq110_ro_hc *h, bool is_write, uint32_t write_val, uint32_t *out_val)
{
	if (!plq110_ro_hc_list_owned(h) || (is_write && write_val != 1u && write_val != 2u)) return false;
	if (h->ops.read32(h->ctx, PLQ_RO_UTRLDBR) != 0u) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	for (unsigned i = 0; i < PLQ_RO_DESC_BYTES; i++) h->desc[i] = 0;
	uint8_t *ucd = h->desc + PLQ_RO_UCD_OFFSET;
	uint32_t *utrd = (uint32_t *)(void *)h->desc;
	ucd[0] = 0x16u;
	ucd[5] = is_write ? 0x81u : 0x01u;
	ucd[12] = is_write ? 0x04u : 0x03u;
	ucd[13] = 0x00u;
	if (is_write) {
		ucd[20] = (uint8_t)(write_val >> 24);
		ucd[21] = (uint8_t)(write_val >> 16);
		ucd[22] = (uint8_t)(write_val >> 8);
		ucd[23] = (uint8_t)write_val;
	}
	uint64_t ucd_pa = h->desc_pa + PLQ_RO_UCD_OFFSET;
	utrd[0] = (1u << 28) | (1u << 24);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa; utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
	utrd[7] = (PLQ_RO_PRDT_OFFSET / 4u) << 16;
	h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
	h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
	h->ops.write32(h->ctx, PLQ_RO_UTRLDBR, 1u);
	if (!plq110_ro_hc_wait(h, PLQ_RO_UTRLDBR, 1u, 0u)) return false;
	h->ops.cache(h->ctx, h->desc, PLQ_RO_DESC_BYTES);
	h->ops.write32(h->ctx, PLQ_RO_UTRLCNR, 1u);
	if ((utrd[2] & 0xffu) != 0u || ucd[512] != 0x36u || ucd[518] != 0u ||
	    ucd[524] != (is_write ? 0x04u : 0x03u) || ucd[525] != 0x00u) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	if (out_val) {
		*out_val = ((uint32_t)ucd[532] << 24) | ((uint32_t)ucd[533] << 16) |
		    ((uint32_t)ucd[534] << 8) | (uint32_t)ucd[535];
	}
	return true;
}

static inline bool
plq110_ro_hc_boot_lun_get(struct plq110_ro_hc *h, uint32_t *lun_out)
{
	uint32_t val = 0;
	if (!lun_out || !plq110_ro_hc_query_boot_lun(h, false, 0u, &val) || val > 2u) return false;
	*lun_out = val;
	return true;
}

static inline bool
plq110_ro_hc_boot_lun_set(struct plq110_ro_hc *h, uint32_t target)
{
	uint32_t verify = 0;
	if ((target != 1u && target != 2u) ||
	    !plq110_ro_hc_query_boot_lun(h, true, target, NULL) ||
	    !plq110_ro_hc_boot_lun_get(h, &verify)) return false;
	return verify == target;
}

#endif
