/* Read-only BlockIo adapters for the existing K90 mailbox. The backend must
 * serialize controller access, enforce LUN 0, handle DMA safely, and copy
 * bytes to arbitrary destination memory before returning. No firmware handle
 * is installed here; callers attach the four io pointers to block_bios[]. */
#ifndef PLQ110_LOADER_K90_UFS_READ_H
#define PLQ110_LOADER_K90_UFS_READ_H

#include "loader-k90-ufs-bridge.h"

typedef bool (*plq110_k90_raw_read)(void *ctx, uint32_t lba, uint32_t blocks, void *dst);

struct plq110_k90_read_device {
	efi_block_io io; /* first: BlockIo callback receives this address */
	efi_block_media media;
	struct plq110_ufs_range range;
	plq110_k90_raw_read read;
	void *ctx;
};

struct plq110_k90_read_set {
	struct plq110_k90_read_device device[4];
};

static efi_status EFIAPI
plq110_k90_read_blocks(efi_block_io *io, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
	if (!io || !buf) return EFI_ERROR_BIT | 2u;
	struct plq110_k90_read_device *d = (struct plq110_k90_read_device *)(void *)io;
	if (io->media != &d->media || media_id != d->media.media_id || !d->read ||
	    !size || size > BLOCK_BUFFER_SIZE || size % PLQ110_UFS_BLOCK_BYTES) return EFI_ERROR_BIT | 2u;
	uint64_t blocks = size / PLQ110_UFS_BLOCK_BYTES;
	if (lba >= d->range.blocks || blocks > d->range.blocks - lba ||
	    d->range.start >= PLQ110_UFS_READ10_LIMIT ||
	    lba > PLQ110_UFS_READ10_LIMIT - d->range.start ||
	    blocks > PLQ110_UFS_READ10_LIMIT - d->range.start - lba) return EFI_ERROR_BIT | 2u;
	uint8_t *out = (uint8_t *)buf;
	while (blocks) {
		uint32_t n = blocks > 32 ? 32 : (uint32_t)blocks;
		if (!d->read(d->ctx, (uint32_t)(d->range.start + lba), n, out)) return EFI_ERROR_BIT | 7u;
		lba += n;
		blocks -= n;
		out += n * PLQ110_UFS_BLOCK_BYTES;
	}
	return 0;
}

static efi_status EFIAPI
plq110_k90_reject_write(efi_block_io *io, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
	(void)io; (void)media_id; (void)lba; (void)size; (void)buf;
	return EFI_ERROR_BIT | 8u;
}

static efi_status EFIAPI
plq110_k90_read_flush(efi_block_io *io)
{
	return io ? 0 : (EFI_ERROR_BIT | 2u);
}

static inline bool
plq110_k90_bind_read_only(struct plq110_k90_read_set *set, const struct loader_block *page,
    plq110_k90_raw_read read, void *ctx)
{
	if (!set || !page || !read || page->magic != BLOCK_MAGIC || page->version != BLOCK_VERSION ||
	    page->size != sizeof(*page) || page->parts != 4 || page->part[3].flags != BLOCK_PART_UNIT ||
	    page->part[3].start_lba != 0 || !page->part[3].blocks ||
	    page->part[3].blocks > PLQ110_UFS_READ10_LIMIT) return false;
	for (unsigned i = 0; i < 4; i++) {
		struct plq110_ufs_range r = {page->part[i].start_lba, page->part[i].blocks};
		if (page->part[i].unit != 0 || page->part[i].lun != 0 ||
		    page->part[i].block_size != PLQ110_UFS_BLOCK_BYTES ||
		    (i < 3 && (page->part[i].flags || !plq110_ufs_valid_range(r, page->part[3].blocks)))) return false;
	}
	uint8_t *bytes = (uint8_t *)(void *)set;
	for (size_t i = 0; i < sizeof(*set); i++) bytes[i] = 0;
	for (unsigned i = 0; i < 4; i++) {
		struct plq110_k90_read_device *d = &set->device[i];
		d->range.start = page->part[i].start_lba;
		d->range.blocks = page->part[i].blocks;
		d->read = read;
		d->ctx = ctx;
		d->media.media_id = i + 1;
		d->media.present = 1;
		d->media.logical = i < 3;
		d->media.read_only = 1;
		d->media.block_size = PLQ110_UFS_BLOCK_BYTES;
		d->media.io_align = 1;
		d->media.last_block = d->range.blocks - 1;
		d->io.revision = 0x00010000ULL;
		d->io.media = &d->media;
		d->io.read_blocks = plq110_k90_read_blocks;
		d->io.write_blocks = plq110_k90_reject_write;
		d->io.flush_blocks = plq110_k90_read_flush;
	}
	return true;
}

struct plq110_k90_read_adapter {
	plq110_k90_raw_read read;
	void *ctx;
};

static inline bool
plq110_k90_read_gpt_block(void *opaque, uint32_t lba, uint8_t *dst)
{
	struct plq110_k90_read_adapter *adapter = (struct plq110_k90_read_adapter *)opaque;
	return adapter->read(adapter->ctx, lba, 1, dst);
}

/* Prepare a read-only diagnostic mailbox. The caller may publish it and set
 * block_enabled only after storage ownership and cache visibility are proved.
 * hc_pa=0 prevents K90's native driver from registering writable ranges. */
static inline bool
plq110_k90_start_read_only(struct loader_block *page, struct plq110_k90_read_set *set,
    efi_block_io *bios[4], const struct plq110_k90_ufs_offer *offer,
    plq110_k90_raw_read read, void *ctx, uint64_t capacity,
    uint8_t scratch[4][PLQ110_UFS_BLOCK_BYTES])
{
	if (!page || !set || !bios || !offer || !read || !scratch) return false;
	struct plq110_k90_read_adapter adapter = {read, ctx};
	if (!plq110_k90_prepare_block(page, offer, plq110_k90_read_gpt_block, &adapter, capacity, scratch)) return false;
	if (!plq110_k90_bind_read_only(set, page, read, ctx)) {
		page->magic = 0;
		return false;
	}
	page->native.hc_pa = 0;
	for (unsigned i = 0; i < 4; i++) bios[i] = &set->device[i].io;
	return true;
}

#endif
