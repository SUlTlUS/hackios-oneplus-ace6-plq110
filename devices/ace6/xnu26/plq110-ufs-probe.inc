/* Read-only MMIO hardware probe for SM8750 UFS clocks and controller on PLQ110.
 * Reads only non-destructive GCC and UFSHCI status registers (zero writes, zero
 * clear-on-read UIC error registers, zero UFS commands). */

extern bool plq110_board_profile(void);
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);

static inline uint32_t
plq_rd32(vm_offset_t base, uint32_t off)
{
	return *(volatile const uint32_t *)(uintptr_t)(base + (vm_offset_t)off);
}

void plq110_ufs_probe(void);

__attribute__((noinline)) void
plq110_ufs_probe(void)
{
	if (!plq110_board_profile()) {
		return;
	}

	vm_offset_t gcc = ml_io_map((vm_offset_t)0x174000ULL, (vm_size_t)0x4000);
	if (gcc == 0) {
		printf("PLQ110 UFS GCC MAP FAILED\n");
		return;
	}

	vm_offset_t mem_gcc = ml_io_map((vm_offset_t)0x19e000ULL, (vm_size_t)0x1000);
	uint32_t gdscr     = plq_rd32(gcc, 0x3004);
	uint32_t mem_gdscr = mem_gcc != 0 ? plq_rd32(mem_gcc, 0x0000) : 0xffffffffu;
	uint32_t axi_cb    = plq_rd32(gcc, 0x3018);
	uint32_t ahb_cb    = plq_rd32(gcc, 0x3028);
	uint32_t tx0_cb    = plq_rd32(gcc, 0x302c);
	uint32_t rx0_cb    = plq_rd32(gcc, 0x3030);
	uint32_t uni_cb    = plq_rd32(gcc, 0x306c);
	uint32_t rx1_cb    = plq_rd32(gcc, 0x30d8);
	uint32_t aggr_cb   = plq_rd32(gcc, 0x30f0);

	printf("PLQ110 UFS GCC GDSC=%08x/%08x AHB=%08x AXI=%08x AGGR=%08x UNI=%08x SYM=%08x/%08x/%08x\n",
	    gdscr, mem_gdscr, ahb_cb, axi_cb, aggr_cb, uni_cb, tx0_cb, rx0_cb, rx1_cb);

	bool gdsc_on = (gdscr & (1u << 31)) != 0;
	bool ahb_ready = ((ahb_cb & (1u << 31)) == 0) || ((ahb_cb & 3u) == 3u);
	if (!gdsc_on || !ahb_ready) {
		printf("PLQ110 UFS HC SKIPPED GDSC_OFF_OR_AHB_OFF\n");
		return;
	}

	vm_offset_t hc = ml_io_map((vm_offset_t)0x1d84000ULL, (vm_size_t)0x3000);
	if (hc == 0) {
		printf("PLQ110 UFS HC MAP FAILED\n");
		return;
	}

	uint32_t cap   = plq_rd32(hc, 0x00);
	uint32_t ver   = plq_rd32(hc, 0x08);
	uint32_t is    = plq_rd32(hc, 0x20);
	uint32_t ie    = plq_rd32(hc, 0x24);
	uint32_t hcs   = plq_rd32(hc, 0x30);
	uint32_t hce   = plq_rd32(hc, 0x34);
	uint32_t ba    = plq_rd32(hc, 0x50);
	uint32_t bau   = plq_rd32(hc, 0x54);
	uint32_t dbr   = plq_rd32(hc, 0x58);
	uint32_t rsr   = plq_rd32(hc, 0x60);
	uint32_t cnr   = plq_rd32(hc, 0x64);
	uint32_t tmba  = plq_rd32(hc, 0x70);
	uint32_t tmbau = plq_rd32(hc, 0x74);
	uint32_t tmrsr = plq_rd32(hc, 0x80);

	printf("PLQ110 UFS HC CAP=%08x VER=%08x HCE=%08x HCS=%08x IS=%08x IE=%08x\n",
	    cap, ver, hce, hcs, is, ie);
	printf("PLQ110 UFS TR BA=%08x:%08x RSR=%08x DBR=%08x CNR=%08x TM=%08x:%08x/%08x\n",
	    bau, ba, rsr, dbr, cnr, tmbau, tmba, tmrsr);
}
