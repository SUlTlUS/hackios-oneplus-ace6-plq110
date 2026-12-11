/* Prepare the existing K90 storage mailbox from a verified PLQ110 LUN 0 GPT.
 * Include after the K90 loader's struct loader_block declaration. No hardware
 * command or firmware service is called here: the supplied reader must run
 * while the controller is serialized, before ownership is given to XNU.
 *
 * The caller must get capacity from the device and prove that both reserved
 * areas and the serving transfer list are outside XNU-managed memory. It
 * must also install working BlockIo callbacks and controller handback before
 * publishing or using the mailbox. This helper alone enables no device I/O.
 * K90's native kernel can enable writes based on these partition names even
 * if the BlockIo adapters are read-only. A read-only diagnostic must also
 * disable native writes in the kernel before publishing this mailbox.
 */
#ifndef PLQ110_LOADER_K90_UFS_BRIDGE_H
#define PLQ110_LOADER_K90_UFS_BRIDGE_H

#include <stddef.h>
#include "xnu26/plq110-ufs-gpt.h"

struct plq110_k90_ufs_offer {
	uint64_t buffer_pa, area_pa, previous_list_pa;
	uint32_t buffer_size, area_size;
};

static inline bool
plq110_k90_regions_disjoint(uint64_t a, uint64_t an, uint64_t b, uint64_t bn)
{
	return an && bn && a <= UINT64_MAX - an && b <= UINT64_MAX - bn &&
	       (a + an <= b || b + bn <= a);
}

static inline void
plq110_k90_part(struct loader_block_part *part, const char *name,
    struct plq110_ufs_range range, bool whole)
{
	unsigned i = 0;
	while (name[i] && i + 1 < sizeof(part->name)) {
		part->name[i] = name[i];
		i++;
	}
	part->name[i] = 0;
	part->block_size = PLQ110_UFS_BLOCK_BYTES;
	part->blocks = range.blocks;
	part->start_lba = range.start;
	part->unit = 0;
	part->lun = 0;
	part->flags = whole ? BLOCK_PART_UNIT : 0;
}

/* target is caller-owned and is changed only after discovery succeeds. */
static inline bool
plq110_k90_prepare_block(struct loader_block *target, const struct plq110_k90_ufs_offer *offer,
    plq110_gpt_read_block read_block, void *ctx, uint64_t capacity,
    uint8_t scratch[4][PLQ110_UFS_BLOCK_BYTES])
{
	struct plq110_gpt_parts parts;
	if (!target || !offer || !offer->buffer_pa || !offer->area_pa || !offer->previous_list_pa ||
	    offer->buffer_size != BLOCK_BUFFER_SIZE ||
	    (offer->buffer_pa & 0xfffu) || (offer->area_pa & 0x3ffu) ||
	    (offer->previous_list_pa & 0x3fffu) || offer->area_size < 0x11000u ||
	    !plq110_k90_regions_disjoint(offer->buffer_pa, offer->buffer_size, offer->area_pa, offer->area_size) ||
	    !plq110_k90_regions_disjoint(offer->buffer_pa, offer->buffer_size, offer->previous_list_pa, 4096u) ||
	    !plq110_k90_regions_disjoint(offer->area_pa, offer->area_size, offer->previous_list_pa, 4096u) ||
	    !plq110_gpt_discover(read_block, ctx, capacity, scratch, &parts)) return false;

	/* The loader's globals are not published to XNU until the caller cleans the
	 * cache and explicitly enables the service and its ownership protocol. */
	uint8_t *bytes = (uint8_t *)(void *)target;
	for (size_t i = 0; i < sizeof(*target); i++) bytes[i] = 0;
	struct plq110_ufs_range unit = { 0, capacity };
	plq110_k90_part(&target->part[0], "darwin", parts.os, false);
	plq110_k90_part(&target->part[1], "darwin_var", parts.writable.var, false);
	plq110_k90_part(&target->part[2], "darwin_nvram", parts.writable.nvram, false);
	plq110_k90_part(&target->part[3], "unit0", unit, true);
	target->magic = BLOCK_MAGIC;
	target->version = BLOCK_VERSION;
	target->size = sizeof(*target);
	target->parts = 4;
	target->buffer_pa = offer->buffer_pa;
	target->buffer_size = offer->buffer_size;
	target->native.hc_pa = 0x1d84000ULL;
	target->native.area_pa = offer->area_pa;
	target->native.area_size = offer->area_size;
	target->native.ucd_offset = 0x1000u;
	target->native.ucd_size = 0x800u;
	target->native.slots = 32u;
	target->native.uefi_utrlba = (uint32_t)offer->previous_list_pa;
	target->native.uefi_utrlbau = (uint32_t)(offer->previous_list_pa >> 32);
	return true;
}

#endif
