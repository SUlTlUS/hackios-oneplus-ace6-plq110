/* PLQ110 UEFI adapter for K90's existing block mailbox. Included after the
 * K90 block service globals. This path requires the PLQ110 firmware memory
 * map and an idle, initialized UFSHCI controller inherited from boot.
 */
#ifndef PLQ110_LOADER_K90_UFS_UEFI_H
#define PLQ110_LOADER_K90_UFS_UEFI_H

#include "loader-k90-ufs-slot.h"

static uint8_t plq_k90_desc_storage[16384u + PLQ_RO_DESC_BYTES];
static uint8_t plq_k90_data_storage[8192u];
static uint8_t plq_k90_gpt_scratch[4][PLQ110_UFS_BLOCK_BYTES];
static uint8_t plq_k90_slot_scratch[11][PLQ110_UFS_BLOCK_BYTES];
static struct plq110_ro_hc plq_k90_host;
static struct plq110_write_hc plq_k90_writer;
static struct plq110_k90_write_set plq_k90_devices;
static struct plq110_gpt_window plq_k90_lun0_win, plq_k90_lun4_win;
static struct plq110_k90_slot_set plq_k90_slot_devices;
static struct plq110_k90_lun4_ctx plq_k90_lun4_ctx;
static efi_block_io *plq_k90_unit0_bio, *plq_k90_unit4_bio, *plq_k90_boot_b_bio;

static uint32_t
plq_k90_mmio_read(void *ctx, uint32_t reg)
{
	(void)ctx;
	uint32_t value = *(volatile uint32_t *)(uintptr_t)(HC_PA + reg);
	__asm__ volatile("dsb sy" ::: "memory");
	return value;
}

static void
plq_k90_mmio_write(void *ctx, uint32_t reg, uint32_t value)
{
	(void)ctx;
	__asm__ volatile("dsb sy" ::: "memory");
	*(volatile uint32_t *)(uintptr_t)(HC_PA + reg) = value;
	__asm__ volatile("dsb sy" ::: "memory");
}

static void
plq_k90_cache(void *ctx, void *address, size_t bytes)
{
	(void)ctx;
	flush_dcache((uint64_t)(uintptr_t)address, (uint64_t)(uintptr_t)address + bytes);
}

static uint64_t
plq_k90_time_us(void *ctx)
{
	(void)ctx;
	uint64_t ticks = READ_SYSREG(CNTVCT_EL0), freq = READ_SYSREG(CNTFRQ_EL0);
	return (ticks / freq) * 1000000ULL + (ticks % freq) * 1000000ULL / freq;
}

static int
plq_k90_wait_reg(uint32_t reg, uint32_t mask, uint32_t value, uint64_t timeout)
{
    uint64_t start = plq_k90_time_us(NULL);
    while ((plq_k90_mmio_read(NULL, reg) & mask) != value) {
        if (plq_k90_time_us(NULL) - start >= timeout) return 0;
        __asm__ volatile("yield");
    }
    return 1;
}

static int
plq_k90_uic(uint32_t cmd, uint32_t arg)
{
    if (!plq_k90_wait_reg(0x30u, 1u << 3, 1u << 3, 50000)) return 0;
    plq_k90_mmio_write(NULL, 0x20u, 1u << 10);
    plq_k90_mmio_write(NULL, 0x94u, arg);
    plq_k90_mmio_write(NULL, 0x90u, cmd);
    return plq_k90_wait_reg(0x20u, 1u << 10, 1u << 10, 100000) &&
           !(plq_k90_mmio_read(NULL, 0x98u) & 0xffu);
}

static int
plq_k90_link_ready(void)
{
    if (!(plq_k90_mmio_read(NULL, 0x34u) & 1u) ||
        (plq_k90_mmio_read(NULL, 0x30u) & 3u) != 3u ||
        plq_k90_mmio_read(NULL, 0x58u) != 0u) return 0;
    if (plq_k90_uic(0x03u, 0x15710000u)) return 1;
    plq_k90_mmio_write(NULL, 0x20u, 1u << 6);
    if (plq_k90_uic(0x18u, 0u))
        (void)plq_k90_wait_reg(0x20u, 1u << 6, 1u << 6, 100000);
    plq_k90_mmio_write(NULL, 0x20u, 1u << 6);
    return plq_k90_uic(0x03u, 0x15710000u);
}

static int
plq_k90_identity(uint64_t address, int writable)
{
	uint64_t old, r, w, after;
	__asm__ volatile("mrs %0, par_el1" : "=r"(old));
	__asm__ volatile("at s1e1r,%1\n isb\n mrs %0,par_el1" : "=&r"(r) : "r"(address) : "memory");
	__asm__ volatile("at s1e1w,%1\n isb\n mrs %0,par_el1" : "=&r"(w) : "r"(address) : "memory");
	__asm__ volatile("msr par_el1,%1\n isb\n mrs %0,par_el1" : "=&r"(after) : "r"(old) : "memory");
	uint64_t pa = address & ~4095ULL, mask = 0x0000fffffffff000ULL;
	return old == after && !(r & 1) && (r & mask) == pa &&
	       (w & 1 ? !writable : (w & mask) == pa);
}

static int
plq_k90_loader_region(const uint8_t *map, uint64_t map_size, uint64_t stride, uint64_t at, uint64_t bytes)
{
	if (!bytes || at > ~0ULL - bytes) return 0;
	unsigned owners = 0;
	for (uint64_t off = 0; off < map_size; off += stride) {
		const efi_memory_descriptor *d = (const void *)(map + off);
		if (d->pages > (~0ULL - d->phys_start) / 4096ULL) return 0;
		if (at >= d->phys_start && at + bytes <= d->phys_start + d->pages * 4096ULL) {
			if (d->type < 1 || d->type > 4) return 0;
			owners++;
		}
	}
	if (owners != 1) return 0;
	for (uint64_t p = at & ~4095ULL; p < at + bytes; p += 4096ULL) {
		if (!plq_k90_identity(p, 1)) return 0;
	}
	return 1;
}

/* The PLQ110 launcher claims this high-memory window before StartImage. */
static int
plq_k90_reserved_window(void)
{
	static uint8_t map[65536];
	uint64_t size = sizeof(map), key = 0, stride = 0;
	uint32_t version = 0;
	if (EFI_ERROR(BS->get_memory_map(&size, map, &key, &stride, &version)) ||
	    !size || size > sizeof(map) || stride < sizeof(efi_memory_descriptor) || stride > 256 ||
	    (stride & 7) || size % stride || version != 1) return 0;
	unsigned found = 0;
	for (uint64_t off = 0; off < size; off += stride) {
		const efi_memory_descriptor *d = (const void *)(map + off);
		if (d->pages > (~0ULL - d->phys_start) / 4096ULL) return 0;
		uint64_t end = d->phys_start + d->pages * 4096ULL;
		if (d->phys_start < 0xa80000000ULL && end > 0x900000000ULL) {
			if (d->type != EfiLoaderData || d->phys_start != 0x900000000ULL || end != 0xa80000000ULL) return 0;
			found++;
		}
	}
	return found == 1;
}

/* A failure does not publish the block page. The host retains DMA memory if
 * a command timed out; the caller must not restart it in the same boot. */
static int
plq_k90_storage_start(void)
{
	static uint8_t map[65536];
	uint64_t size = sizeof(map), key = 0, stride = 0;
	uint32_t version = 0;
	uintptr_t desc = ((uintptr_t)plq_k90_desc_storage + 0x3fffu) & ~(uintptr_t)0x3fffu;
	uintptr_t data = ((uintptr_t)plq_k90_data_storage + 0xfffu) & ~(uintptr_t)0xfffu;
	if (block_enabled || plq_k90_host.poisoned || READ_SYSREG(CurrentEL) != 4 ||
	    (READ_SYSREG(MIDR_EL1) & 0xff00fff0ULL) != 0x51000010ULL || READ_SYSREG(CNTFRQ_EL0) != 19200000ULL) {
		print("PLQ UFS reject CPU or state\n"); return 0;
	}
	if (!plq_k90_identity(HC_PA, 1) || !plq_k90_identity(HC_PA + 0x2fff, 1)) {
		print("PLQ UFS reject MMIO translation\n"); return 0;
	}
	if (EFI_ERROR(BS->get_memory_map(&size, map, &key, &stride, &version)) ||
	    !size || size > sizeof(map) || stride < sizeof(efi_memory_descriptor) || stride > 256 ||
	    (stride & 7) || size % stride || version != 1) {
		print("PLQ UFS reject memory map size=%x stride=%x ver=%x\n", size, stride, (uint64_t)version); return 0;
	}
	const struct { uintptr_t at; uint64_t bytes; } regions[] = {
		{desc, PLQ_RO_DESC_BYTES}, {data, PLQ110_UFS_BLOCK_BYTES},
		{(uintptr_t)hc_area, sizeof(hc_area)}, {(uintptr_t)block_buffer, sizeof(block_buffer)},
		{(uintptr_t)&block_shared, sizeof(block_shared)}
	};
	for (unsigned i = 0; i < sizeof(regions) / sizeof(regions[0]); i++) {
		if (!plq_k90_loader_region(map, size, stride, regions[i].at, regions[i].bytes)) {
			print("PLQ UFS reject region %d at=%x size=%x\n", (uint64_t)i, (uint64_t)regions[i].at, regions[i].bytes); return 0;
		}
	}
	plq_k90_host.ops = (struct plq110_ro_hc_ops){plq_k90_mmio_read, plq_k90_mmio_write, plq_k90_cache, plq_k90_time_us};
	plq_k90_host.desc = (uint8_t *)desc;
	plq_k90_host.data = (uint8_t *)data;
	plq_k90_host.desc_pa = desc;
	plq_k90_host.data_pa = data;
	uint64_t capacity;
	if (!plq_k90_link_ready()) { print("PLQ UFS link failed hcs=%x hce=%x\n", (uint64_t)plq_k90_mmio_read(NULL, 0x30), (uint64_t)plq_k90_mmio_read(NULL, 0x34)); return 0; }
	if (!plq110_ro_hc_init(&plq_k90_host)) { print("PLQ UFS HCI init failed\n"); return 0; }
	int started = plq110_ro_hc_ready_cmd(&plq_k90_host, true);
	if (plq_k90_host.poisoned) { print("PLQ UFS START STOP transport failed\n"); return 0; }
	int ready = plq110_ro_hc_ready_cmd(&plq_k90_host, false);
	if (!ready && !plq_k90_host.poisoned) ready = plq110_ro_hc_ready_cmd(&plq_k90_host, false);
	print("PLQ UFS wake=%d ready=%d\n", (uint64_t)started, (uint64_t)ready);
	if (!ready) return 0;
	if (!plq110_ro_hc_capacity(&plq_k90_host, &capacity)) { print("PLQ UFS capacity failed poisoned=%d utrd=%x rsp=%x status=%x/%x\n", (uint64_t)plq_k90_host.poisoned, (uint64_t)((uint32_t *)desc)[2], (uint64_t)((uint8_t *)desc)[1536], (uint64_t)((uint8_t *)desc)[1542], (uint64_t)((uint8_t *)desc)[1543]);
		print("PLQ UFS sense=%x %x %x %x %x %x %x %x\n", (uint64_t)((uint8_t *)desc)[1568], (uint64_t)((uint8_t *)desc)[1569], (uint64_t)((uint8_t *)desc)[1570], (uint64_t)((uint8_t *)desc)[1571], (uint64_t)((uint8_t *)desc)[1572], (uint64_t)((uint8_t *)desc)[1573], (uint64_t)((uint8_t *)desc)[1582], (uint64_t)((uint8_t *)desc)[1583]); return 0; }
	print("PLQ UFS capacity blocks=%x\n", capacity);
	struct plq110_k90_ufs_offer offer = {
		(uintptr_t)block_buffer, (uintptr_t)hc_area, desc, BLOCK_BUFFER_SIZE, sizeof(hc_area)
	};
	efi_block_io *bios[7] = {0};
	if (!plq110_k90_start_writable(&block_shared, &plq_k90_devices, &plq_k90_writer, bios,
	    &offer, &plq_k90_host, plq_k90_gpt_scratch)) { print("PLQ UFS GPT or block binding failed\n"); return 0; }
	for (unsigned i = 0; i < 4; i++) block_bios[i] = bios[i];
	uint64_t lun4_capacity = 0;
	uint32_t boot_lun = 0;
	if (plq110_ro_hc_capacity_lun(&plq_k90_host, 4u, &lun4_capacity) &&
	    plq110_k90_attach_slots(&block_shared, &plq_k90_devices, &plq_k90_slot_devices,
	    &plq_k90_lun0_win, &plq_k90_lun4_win, &plq_k90_host, &plq_k90_lun4_ctx,
	    lun4_capacity, bios, plq_k90_slot_scratch)) {
		block_bios[3] = bios[3];
		block_bios[4] = bios[4];
		block_bios[5] = bios[5];
		block_bios[6] = bios[6];
		plq_k90_unit0_bio = bios[3];
		plq_k90_unit4_bio = bios[6];
		plq_k90_boot_b_bio = bios[5];
		if (plq110_ro_hc_boot_lun_get(&plq_k90_host, &boot_lun)) {
			print("PLQ UFS lun4 blocks=%x boot_lun=%d\n", lun4_capacity, (uint64_t)boot_lun);
		} else {
			print("PLQ UFS lun4 blocks=%x boot_lun=unknown\n", lun4_capacity);
		}
	} else {
		print("PLQ UFS LUN4 slot attach skipped (poisoned=%d)\n", (uint64_t)plq_k90_host.poisoned);
	}
	if (plq_k90_host.poisoned) {
		print("PLQ UFS LUN4 poisoned controller\n");
		return 0;
	}
	block_darwin_var_part = 1;
	block_darwin_nvram_part = 2;
	hc_uefi_lo = (uint32_t)desc;
	hc_uefi_hi = (uint32_t)((uint64_t)desc >> 32);
	hc_known = 1;
	clean_dcache((uint64_t)(uintptr_t)&block_shared, (uint64_t)(uintptr_t)&block_shared + sizeof(block_shared));
	block_enabled = 1;
	return 1;
}

#endif
