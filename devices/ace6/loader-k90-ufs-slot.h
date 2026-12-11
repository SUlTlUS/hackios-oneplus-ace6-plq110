/* GPT-only write guard and LUN 4 BlockIo bridge for PLQ110 slot switching.
 * All writes are strictly limited to verified primary and backup GPT header/entry
 * LBAs on LUN 0 and LUN 4, using the shared single-slot UFSHCI host instance.
 * Partition data blocks (including boot_a, boot_b, darwin, userdata) are never
 * writable through this interface.
 */
#ifndef PLQ110_LOADER_K90_UFS_SLOT_H
#define PLQ110_LOADER_K90_UFS_SLOT_H

#include "loader-k90-ufs-write.h"

#define PLQ110_GPT_MAX_ENTRY_BLOCKS 8u

struct plq110_gpt_window {
	uint64_t lun_blocks;
	uint64_t last_usable;
	uint64_t entries_lba;
	uint64_t entry_blocks;
	uint64_t backup_entries_lba;
	uint64_t backup_lba;
	uint8_t lun;
};

struct plq110_k90_gpt_device {
	struct plq110_k90_read_device base;
	struct plq110_ro_hc *host;
	const struct plq110_gpt_window *window;
};

struct plq110_k90_part_write_device {
	struct plq110_k90_read_device base;
	struct plq110_ro_hc *host;
	uint64_t lun_blocks;
	uint8_t lun;
};

struct plq110_k90_slot_set {
	struct plq110_k90_gpt_device unit0;
	struct plq110_k90_read_device boot_a;
	struct plq110_k90_part_write_device boot_b;
	struct plq110_k90_gpt_device unit4;
};

static inline bool
plq110_gpt_window_allows_lba(const struct plq110_gpt_window *w, uint64_t lba)
{
	if (!w || (w->lun != 0u && w->lun != 4u) ||
	    w->lun_blocks < 8u || w->lun_blocks > PLQ110_UFS_READ10_LIMIT ||
	    w->entries_lba != 2u || w->entry_blocks < 1u || w->entry_blocks > PLQ110_GPT_MAX_ENTRY_BLOCKS ||
	    w->backup_lba != w->lun_blocks - 1u ||
	    w->last_usable < 2u + w->entry_blocks ||
	    w->backup_entries_lba <= w->last_usable ||
	    w->backup_entries_lba > w->backup_lba - w->entry_blocks) {
		return false;
	}
	if (lba == 1u || lba == w->backup_lba) return true;
	if (lba >= w->entries_lba && lba < w->entries_lba + w->entry_blocks) return true;
	if (lba >= w->backup_entries_lba && lba < w->backup_entries_lba + w->entry_blocks) return true;
	return false;
}

static inline bool
plq110_gpt_header_any_ok(const uint8_t *h, uint32_t *num_entries_out, uint32_t *entry_blocks_out)
{
	static const uint8_t sig[8] = { 'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T' };
	if (!h) return false;
	uint32_t size = plq_gpt_u32(h + 12);
	uint32_t num_entries = plq_gpt_u32(h + 80);
	uint32_t entry_size = plq_gpt_u32(h + 84);
	if (!plq_gpt_equal(h, sig, 8) || plq_gpt_u32(h + 8) != 0x10000u ||
	    size < 92u || size > PLQ110_UFS_BLOCK_BYTES || plq_gpt_u32(h + 20) != 0u ||
	    plq_gpt_u32(h + 16) != plq_gpt_crc(h, size, true) ||
	    entry_size != 128u || num_entries == 0u ||
	    num_entries > PLQ110_GPT_MAX_ENTRY_BLOCKS * (PLQ110_UFS_BLOCK_BYTES / 128u) ||
	    plq_gpt_zero(h + 56, 16)) {
		return false;
	}
	if (num_entries_out) *num_entries_out = num_entries;
	if (entry_blocks_out) *entry_blocks_out = (num_entries * 128u + PLQ110_UFS_BLOCK_BYTES - 1u) / PLQ110_UFS_BLOCK_BYTES;
	return true;
}

/* Parse and cross-check primary and backup GPT headers/entries for LUN 0 or LUN 4.
 * scratch needs 11 blocks: [0]=primary hdr, [1]=backup hdr, [2..9]=entries, [10]=backup tmp.
 */
static inline bool
plq110_gpt_parse_window(plq110_gpt_read_block read_block, void *ctx, uint8_t lun, uint64_t lun_blocks,
    uint8_t scratch[11][PLQ110_UFS_BLOCK_BYTES], struct plq110_gpt_window *win_out,
    struct plq110_ufs_range *boot_a_out, struct plq110_ufs_range *boot_b_out)
{
	if (!read_block || !scratch || !win_out || (lun != 0u && lun != 4u) ||
	    lun_blocks < 8u || lun_blocks > PLQ110_UFS_READ10_LIMIT ||
	    (boot_a_out && !boot_b_out) || (!boot_a_out && boot_b_out)) {
		return false;
	}
	uint8_t *prim = scratch[0], *back = scratch[1], *entries = scratch[2], *tmp = scratch[10];
	uint32_t num_entries = 0, entry_blocks = 0, back_entries = 0, back_blocks = 0;
	if (!read_block(ctx, 1u, prim) || !read_block(ctx, (uint32_t)(lun_blocks - 1u), back) ||
	    !plq110_gpt_header_any_ok(prim, &num_entries, &entry_blocks) ||
	    !plq110_gpt_header_any_ok(back, &back_entries, &back_blocks) ||
	    num_entries != back_entries || entry_blocks != back_blocks) {
		return false;
	}
	uint64_t last_lba = lun_blocks - 1u;
	uint64_t first = plq_gpt_u64(prim + 40), last = plq_gpt_u64(prim + 48);
	uint64_t entries_lba = plq_gpt_u64(prim + 72), backup_entries_lba = plq_gpt_u64(back + 72);
	if (plq_gpt_u64(prim + 24) != 1u || plq_gpt_u64(prim + 32) != last_lba ||
	    plq_gpt_u64(back + 24) != last_lba || plq_gpt_u64(back + 32) != 1u ||
	    entries_lba != 2u || first < 2u + entry_blocks || first > last ||
	    backup_entries_lba <= last || backup_entries_lba > last_lba - entry_blocks ||
	    plq_gpt_u64(back + 40) != first || plq_gpt_u64(back + 48) != last ||
	    plq_gpt_u32(prim + 12) != plq_gpt_u32(back + 12) ||
	    !plq_gpt_equal(prim + 56, back + 56, 16) ||
	    plq_gpt_u32(prim + 88) != plq_gpt_u32(back + 88)) {
		return false;
	}
	for (uint32_t b = 0; b < entry_blocks; b++) {
		if (!read_block(ctx, (uint32_t)(entries_lba + b), entries + (size_t)b * PLQ110_UFS_BLOCK_BYTES) ||
		    !read_block(ctx, (uint32_t)(backup_entries_lba + b), tmp) ||
		    !plq_gpt_equal(entries + (size_t)b * PLQ110_UFS_BLOCK_BYTES, tmp, PLQ110_UFS_BLOCK_BYTES)) {
			return false;
		}
	}
	if (plq_gpt_crc(entries, num_entries * 128u, false) != plq_gpt_u32(prim + 88)) {
		return false;
	}
	unsigned boot_found = 0;
	struct plq110_ufs_range boot_a = {0}, boot_b = {0};
	for (uint32_t i = 0; i < num_entries; i++) {
		const uint8_t *e = entries + (size_t)i * 128u;
		if (plq_gpt_zero(e, 16)) continue;
		uint64_t start = plq_gpt_u64(e + 32), end = plq_gpt_u64(e + 40);
		if (plq_gpt_zero(e + 16, 16) || start < first || start > end || end > last) return false;
		for (uint32_t j = 0; j < i; j++) {
			const uint8_t *o = entries + (size_t)j * 128u;
			if (plq_gpt_zero(o, 16)) continue;
			if (plq_gpt_equal(e + 16, o + 16, 16) ||
			    (start <= plq_gpt_u64(o + 40) && plq_gpt_u64(o + 32) <= end)) {
				return false;
			}
		}
		if (boot_a_out) {
			struct plq110_ufs_range r = { start, end - start + 1u };
			unsigned bit = plq_gpt_name(e, "boot_a") ? 1u : plq_gpt_name(e, "boot_b") ? 2u : 0u;
			if (bit && (boot_found & bit)) return false;
			boot_found |= bit;
			if (bit == 1u) boot_a = r;
			if (bit == 2u) boot_b = r;
		}
	}
	if (boot_a_out) {
		if (boot_found != 3u ||
		    !plq110_ufs_valid_range(boot_a, lun_blocks) ||
		    !plq110_ufs_valid_range(boot_b, lun_blocks)) {
			return false;
		}
		*boot_a_out = boot_a;
		*boot_b_out = boot_b;
	}
	win_out->lun = lun;
	win_out->lun_blocks = lun_blocks;
	win_out->last_usable = last;
	win_out->entries_lba = entries_lba;
	win_out->entry_blocks = entry_blocks;
	win_out->backup_entries_lba = backup_entries_lba;
	win_out->backup_lba = last_lba;
	return true;
}

static inline bool
plq110_write_hc_lun_block_raw(struct plq110_ro_hc *h, uint8_t lun, uint64_t lba, const uint8_t *data)
{
	if (!h || !data || !plq110_ro_hc_list_owned(h) || lba >= PLQ110_UFS_READ10_LIMIT) {
		return false;
	}
	if (h->ops.read32(h->ctx, PLQ_RO_UTRLDBR) != 0u) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	for (unsigned i = 0; i < PLQ110_UFS_BLOCK_BYTES; i++) h->data[i] = data[i];
	uint8_t *ucd = h->desc + PLQ_RO_UCD_OFFSET;
	for (unsigned i = 0; i < PLQ_RO_DESC_BYTES; i++) h->desc[i] = 0;
	ucd[0] = 0x01u;
	ucd[1] = 0x20u;
	ucd[2] = lun;
	ucd[12] = (uint8_t)(PLQ110_UFS_BLOCK_BYTES >> 24);
	ucd[13] = (uint8_t)(PLQ110_UFS_BLOCK_BYTES >> 16);
	ucd[14] = (uint8_t)(PLQ110_UFS_BLOCK_BYTES >> 8);
	ucd[15] = (uint8_t)PLQ110_UFS_BLOCK_BYTES;
	ucd[16] = 0x2au; /* WRITE(10) */
	ucd[17] = 0x08u; /* FUA */
	ucd[18] = (uint8_t)(lba >> 24);
	ucd[19] = (uint8_t)(lba >> 16);
	ucd[20] = (uint8_t)(lba >> 8);
	ucd[21] = (uint8_t)lba;
	ucd[24] = 1u;
	uint32_t *utrd = (uint32_t *)(void *)h->desc;
	uint32_t *prd = (uint32_t *)(void *)(ucd + PLQ_RO_PRDT_OFFSET);
	prd[0] = (uint32_t)h->data_pa;
	prd[1] = (uint32_t)(h->data_pa >> 32);
	prd[3] = PLQ110_UFS_BLOCK_BYTES - 1u;
	uint64_t ucd_pa = h->desc_pa + PLQ_RO_UCD_OFFSET;
	utrd[0] = (1u << 28) | (1u << 24) | (1u << 25);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa;
	utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
	utrd[7] = ((PLQ_RO_PRDT_OFFSET / 4u) << 16) | 1u;
	h->ops.cache(h->ctx, h->data, PLQ110_UFS_BLOCK_BYTES);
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

static inline bool
plq110_write_hc_gpt_block(struct plq110_ro_hc *h, const struct plq110_gpt_window *w,
    uint64_t lba, const uint8_t *data)
{
	if (!w || !plq110_gpt_window_allows_lba(w, lba)) return false;
	return plq110_write_hc_lun_block_raw(h, w->lun, lba, data);
}

static inline bool
plq110_write_hc_lun4_block(struct plq110_ro_hc *h, uint64_t abs_lba, uint64_t lun_blocks, const uint8_t *data)
{
	if (abs_lba >= lun_blocks) return false;
	return plq110_write_hc_lun_block_raw(h, 4u, abs_lba, data);
}

static inline bool
plq110_write_hc_sync_lun(struct plq110_ro_hc *h, uint8_t lun)
{
	if ((lun != 0u && lun != 4u) || !plq110_ro_hc_list_owned(h)) return false;
	if (h->ops.read32(h->ctx, PLQ_RO_UTRLDBR) != 0u) {
		h->ready = false; h->poisoned = true;
		return false;
	}
	uint8_t *ucd = h->desc + PLQ_RO_UCD_OFFSET;
	for (unsigned i = 0; i < PLQ_RO_DESC_BYTES; i++) h->desc[i] = 0;
	ucd[0] = 0x01u;
	ucd[2] = lun;
	ucd[16] = 0x35u; /* SYNCHRONIZE CACHE(10) */
	uint64_t ucd_pa = h->desc_pa + PLQ_RO_UCD_OFFSET;
	uint32_t *utrd = (uint32_t *)(void *)h->desc;
	utrd[0] = (1u << 28) | (1u << 24);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa;
	utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
	utrd[7] = (PLQ_RO_PRDT_OFFSET / 4u) << 16;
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

static efi_status EFIAPI
plq110_k90_gpt_write_blocks(efi_block_io *io, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
	if (!io || !buf) return EFI_ERROR_BIT | 2u;
	struct plq110_k90_gpt_device *d = (struct plq110_k90_gpt_device *)(void *)io;
	if (io->media != &d->base.media || media_id != d->base.media.media_id ||
	    !d->host || !d->window || !size || size > BLOCK_BUFFER_SIZE || size % PLQ110_UFS_BLOCK_BYTES) {
		return EFI_ERROR_BIT | 2u;
	}
	uint64_t blocks = size / PLQ110_UFS_BLOCK_BYTES;
	if (lba >= d->window->lun_blocks || blocks > d->window->lun_blocks - lba) {
		return EFI_ERROR_BIT | 2u;
	}
	for (uint64_t i = 0; i < blocks; i++) {
		if (!plq110_gpt_window_allows_lba(d->window, lba + i)) return EFI_ERROR_BIT | 8u;
	}
	const uint8_t *data = (const uint8_t *)buf;
	for (uint64_t i = 0; i < blocks; i++) {
		if (!plq110_write_hc_gpt_block(d->host, d->window, lba + i,
		    data + (size_t)i * PLQ110_UFS_BLOCK_BYTES)) {
			return EFI_ERROR_BIT | 7u;
		}
	}
	return 0;
}

static efi_status EFIAPI
plq110_k90_gpt_flush(efi_block_io *io)
{
	if (!io) return EFI_ERROR_BIT | 2u;
	struct plq110_k90_gpt_device *d = (struct plq110_k90_gpt_device *)(void *)io;
	if (io->media != &d->base.media || !d->host || !d->window) return EFI_ERROR_BIT | 2u;
	return plq110_write_hc_sync_lun(d->host, d->window->lun) ? 0 : (EFI_ERROR_BIT | 7u);
}

static efi_status EFIAPI
plq110_k90_boot_b_write_blocks(efi_block_io *io, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
	if (!io || !buf) return EFI_ERROR_BIT | 2u;
	struct plq110_k90_part_write_device *d = (struct plq110_k90_part_write_device *)(void *)io;
	if (io->media != &d->base.media || media_id != d->base.media.media_id ||
	    !d->host || d->lun != 4u || !size || size > (4u << 20) || (size % PLQ110_UFS_BLOCK_BYTES) != 0u) {
		return EFI_ERROR_BIT | 2u;
	}
	uint64_t blocks = size / PLQ110_UFS_BLOCK_BYTES;
	if (lba >= d->base.range.blocks || blocks > d->base.range.blocks - lba ||
	    d->base.range.start > d->lun_blocks || lba + blocks > d->lun_blocks - d->base.range.start) {
		return EFI_ERROR_BIT | 8u;
	}
	const uint8_t *data = (const uint8_t *)buf;
	for (uint64_t i = 0; i < blocks; i++) {
		if (!plq110_write_hc_lun4_block(d->host, d->base.range.start + lba + i, d->lun_blocks,
		    data + (size_t)i * PLQ110_UFS_BLOCK_BYTES)) {
			return EFI_ERROR_BIT | 7u;
		}
	}
	return 0;
}

static efi_status EFIAPI
plq110_k90_boot_b_flush(efi_block_io *io)
{
	if (!io) return EFI_ERROR_BIT | 2u;
	struct plq110_k90_part_write_device *d = (struct plq110_k90_part_write_device *)(void *)io;
	if (io->media != &d->base.media || !d->host || d->lun != 4u) return EFI_ERROR_BIT | 2u;
	return plq110_write_hc_sync_lun(d->host, 4u) ? 0 : (EFI_ERROR_BIT | 7u);
}

struct plq110_k90_lun4_ctx {
	struct plq110_ro_hc *host;
	uint64_t blocks;
};

static inline bool
plq110_k90_lun4_read(void *opaque, uint32_t lba, uint32_t blocks, void *dst)
{
	struct plq110_k90_lun4_ctx *c = (struct plq110_k90_lun4_ctx *)opaque;
	return c && plq110_ro_hc_read_lun(c->host, 4u, c->blocks, lba, blocks, dst);
}

static inline bool
plq110_k90_lun4_read_block(void *opaque, uint32_t lba, uint8_t *dst)
{
	return plq110_k90_lun4_read(opaque, lba, 1u, dst);
}

static inline void
plq110_k90_init_ro_dev(struct plq110_k90_read_device *d, uint32_t media_id,
    struct plq110_ufs_range range, bool logical, plq110_k90_raw_read read_fn, void *ctx)
{
	uint8_t *p = (uint8_t *)(void *)d;
	for (size_t i = 0; i < sizeof(*d); i++) p[i] = 0;
	d->range = range;
	d->read = read_fn;
	d->ctx = ctx;
	d->media.media_id = media_id;
	d->media.present = 1;
	d->media.logical = logical ? 1u : 0u;
	d->media.read_only = 1;
	d->media.block_size = PLQ110_UFS_BLOCK_BYTES;
	d->media.io_align = 1;
	d->media.last_block = range.blocks - 1u;
	d->io.revision = 0x00010000ULL;
	d->io.media = &d->media;
	d->io.read_blocks = plq110_k90_read_blocks;
	d->io.write_blocks = plq110_k90_reject_write;
	d->io.flush_blocks = plq110_k90_read_flush;
}

static inline void
plq110_k90_fill_part(struct loader_block_part *part, const char *name,
    struct plq110_ufs_range range, uint8_t unit_lun, bool whole)
{
	plq110_k90_part(part, name, range, whole);
	part->unit = unit_lun;
	part->lun = unit_lun;
}

static inline bool
plq110_k90_attach_slots(struct loader_block *page, struct plq110_k90_write_set *lun0_set,
    struct plq110_k90_slot_set *slot_set, struct plq110_gpt_window *lun0_win,
    struct plq110_gpt_window *lun4_win, struct plq110_ro_hc *host,
    struct plq110_k90_lun4_ctx *lun4_ctx, uint64_t lun4_blocks, efi_block_io **bios,
    uint8_t scratch[11][PLQ110_UFS_BLOCK_BYTES])
{
	if (!page || !lun0_set || !slot_set || !lun0_win || !lun4_win || !host || !lun4_ctx || !bios ||
	    !scratch || page->magic != BLOCK_MAGIC || page->parts != 4u || BLOCK_MAX_PARTS < 7 ||
	    !plq110_ro_hc_list_owned(host) || !host->capacity_blocks ||
	    lun4_blocks < 8u || lun4_blocks > PLQ110_UFS_READ10_LIMIT) {
		return false;
	}
	struct plq110_k90_read_adapter lun0_ad = { plq110_ro_hc_read, host };
	if (!plq110_gpt_parse_window(plq110_k90_read_gpt_block, &lun0_ad, 0u, host->capacity_blocks,
	    scratch, lun0_win, NULL, NULL)) {
		return false;
	}
	lun4_ctx->host = host;
	lun4_ctx->blocks = lun4_blocks;
	struct plq110_ufs_range boot_a = {0}, boot_b = {0};
	if (!plq110_gpt_parse_window(plq110_k90_lun4_read_block, lun4_ctx, 4u, lun4_blocks,
	    scratch, lun4_win, &boot_a, &boot_b)) {
		return false;
	}
	slot_set->unit0.base = lun0_set->device[3].base;
	slot_set->unit0.base.media.read_only = 0;
	slot_set->unit0.base.io.media = &slot_set->unit0.base.media;
	slot_set->unit0.base.io.write_blocks = plq110_k90_gpt_write_blocks;
	slot_set->unit0.base.io.flush_blocks = plq110_k90_gpt_flush;
	slot_set->unit0.host = host;
	slot_set->unit0.window = lun0_win;
	bios[3] = &slot_set->unit0.base.io;

	struct plq110_ufs_range unit4_r = { 0u, lun4_blocks };
	plq110_k90_init_ro_dev(&slot_set->boot_a, 5u, boot_a, true, plq110_k90_lun4_read, lun4_ctx);
	plq110_k90_init_ro_dev(&slot_set->boot_b.base, 6u, boot_b, true, plq110_k90_lun4_read, lun4_ctx);
	slot_set->boot_b.base.media.read_only = 0;
	slot_set->boot_b.base.io.media = &slot_set->boot_b.base.media;
	slot_set->boot_b.base.io.write_blocks = plq110_k90_boot_b_write_blocks;
	slot_set->boot_b.base.io.flush_blocks = plq110_k90_boot_b_flush;
	slot_set->boot_b.host = host;
	slot_set->boot_b.lun_blocks = lun4_blocks;
	slot_set->boot_b.lun = 4u;
	plq110_k90_init_ro_dev(&slot_set->unit4.base, 7u, unit4_r, false, plq110_k90_lun4_read, lun4_ctx);
	slot_set->unit4.base.media.read_only = 0;
	slot_set->unit4.base.io.write_blocks = plq110_k90_gpt_write_blocks;
	slot_set->unit4.base.io.flush_blocks = plq110_k90_gpt_flush;
	slot_set->unit4.host = host;
	slot_set->unit4.window = lun4_win;

	plq110_k90_fill_part(&page->part[4], "boot_a", boot_a, 4u, false);
	plq110_k90_fill_part(&page->part[5], "boot_b", boot_b, 4u, false);
	plq110_k90_fill_part(&page->part[6], "unit4", unit4_r, 4u, true);
	page->parts = 7u;
	bios[4] = &slot_set->boot_a.io;
	bios[5] = &slot_set->boot_b.base.io;
	bios[6] = &slot_set->unit4.base.io;
	return true;
}

#endif
