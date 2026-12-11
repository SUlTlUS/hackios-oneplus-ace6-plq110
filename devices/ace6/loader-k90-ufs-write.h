/* K90 BlockIo mailbox adapters backed by the PLQ110 restricted UFS writer. */
#ifndef PLQ110_LOADER_K90_UFS_WRITE_H
#define PLQ110_LOADER_K90_UFS_WRITE_H

#include "loader-k90-ufs-read.h"
#include "loader-k90-ufs-hc-write.h"

struct plq110_k90_write_device {
	struct plq110_k90_read_device base;
	struct plq110_write_hc *writer;
	enum plq110_ufs_write_target target;
	bool writable;
};

struct plq110_k90_write_set {
	struct plq110_k90_write_device device[4];
};

static efi_status EFIAPI
plq110_k90_write_blocks(efi_block_io *io, uint32_t media_id, uint64_t lba, uint64_t size, void *buf)
{
	if (!io || !buf) return EFI_ERROR_BIT | 2u;
	struct plq110_k90_write_device *d = (struct plq110_k90_write_device *)(void *)io;
	if (io->media != &d->base.media || media_id != d->base.media.media_id || !d->writable || !d->writer ||
	    !size || size > BLOCK_BUFFER_SIZE || size % PLQ110_UFS_BLOCK_BYTES) return EFI_ERROR_BIT | 2u;
	uint64_t blocks = size / PLQ110_UFS_BLOCK_BYTES;
	if (lba >= d->base.range.blocks || blocks > d->base.range.blocks - lba) return EFI_ERROR_BIT | 2u;
	const uint8_t *data = (const uint8_t *)buf;
	for (uint64_t i = 0; i < blocks; i++) {
		if (!plq110_write_hc_one(d->writer, d->target, (lba + i) * PLQ110_UFS_BLOCK_BYTES,
		    data + (size_t)i * PLQ110_UFS_BLOCK_BYTES)) return EFI_ERROR_BIT | 7u;
	}
	return 0;
}

static efi_status EFIAPI
plq110_k90_write_flush(efi_block_io *io)
{
	if (!io) return EFI_ERROR_BIT | 2u;
	struct plq110_k90_write_device *d = (struct plq110_k90_write_device *)(void *)io;
	if (io->media != &d->base.media) return EFI_ERROR_BIT | 2u;
	return !d->writable || plq110_write_hc_sync(d->writer) ? 0 : (EFI_ERROR_BIT | 7u);
}

static inline bool
plq110_k90_bind_writable(struct plq110_k90_write_set *set, const struct loader_block *page,
    struct plq110_write_hc *writer)
{
	if (!set || !page || !writer || !writer->host || !plq110_ro_hc_list_owned(writer->host) ||
	    writer->host->capacity_blocks != page->part[3].blocks || page->native.hc_pa != 0x1d84000ULL ||
	    writer->ranges.var.start != page->part[1].start_lba || writer->ranges.var.blocks != page->part[1].blocks ||
	    writer->ranges.nvram.start != page->part[2].start_lba || writer->ranges.nvram.blocks != page->part[2].blocks ||
	    !plq110_ufs_valid_write_ranges(writer->ranges, writer->host->capacity_blocks)) return false;
	struct plq110_k90_read_set readonly;
	if (!plq110_k90_bind_read_only(&readonly, page, plq110_ro_hc_read, writer->host)) return false;
	for (unsigned i = 0; i < 4; i++) {
		struct plq110_k90_write_device *d = &set->device[i];
		d->base = readonly.device[i];
		d->base.io.media = &d->base.media;
		d->writer = writer;
		d->writable = i == 1 || i == 2;
		d->target = i == 2 ? PLQ110_UFS_WRITE_NVRAM : PLQ110_UFS_WRITE_VAR;
		if (d->writable) {
			d->base.media.read_only = 0;
			d->base.io.write_blocks = plq110_k90_write_blocks;
		}
		d->base.io.flush_blocks = plq110_k90_write_flush;
	}
	return true;
}

/* Prepare but do not publish: the caller sets block_enabled and transfers
 * controller ownership only after proving the board-specific conditions. */
static inline bool
plq110_k90_start_writable(struct loader_block *page, struct plq110_k90_write_set *set,
    struct plq110_write_hc *writer, efi_block_io *bios[4], const struct plq110_k90_ufs_offer *offer,
    struct plq110_ro_hc *host, uint8_t scratch[4][PLQ110_UFS_BLOCK_BYTES])
{
	if (!page || !set || !writer || !bios || !offer || !host || !scratch ||
	    !plq110_ro_hc_list_owned(host) || !host->capacity_blocks || offer->previous_list_pa != host->desc_pa) return false;
	struct plq110_k90_read_adapter adapter = {plq110_ro_hc_read, host};
	if (!plq110_k90_prepare_block(page, offer, plq110_k90_read_gpt_block, &adapter, host->capacity_blocks, scratch)) return false;
	writer->host = host;
	writer->ranges.var = (struct plq110_ufs_range){page->part[1].start_lba, page->part[1].blocks};
	writer->ranges.nvram = (struct plq110_ufs_range){page->part[2].start_lba, page->part[2].blocks};
	if (!plq110_k90_bind_writable(set, page, writer)) {
		page->magic = 0;
		return false;
	}
	for (unsigned i = 0; i < 4; i++) bios[i] = &set->device[i].base.io;
	return true;
}

#endif
