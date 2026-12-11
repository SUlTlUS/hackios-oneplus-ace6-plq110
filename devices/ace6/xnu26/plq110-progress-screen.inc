/* Passive native-XNU progress. The first three sites only update ordinary BSS.
 * Each label occupies a fixed cell range and represents an independent event.
 * No user-mode result, terminal reset, EFI service, or MMIO endpoint here. */
#include <pexpert/device_tree.h>

extern bool plq110_board_profile(void);
uint32_t plq110_progress_mask;
uint32_t plq110_progress_last_painted;

__attribute__((noinline)) void
plq110_progress_note(unsigned bit)
{
	if (bit && bit <= 64 && (bit & (bit - 1)) == 0) {
		(void)__atomic_fetch_or(&plq110_progress_mask, bit, __ATOMIC_RELAXED);
	}
}

__attribute__((noinline)) static bool
plq110_progress_id(uint8_t token[8])
{
	DTEntry chosen;
	const void *p;
	unsigned n = 0;
	if (!plq110_board_profile() || SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
	    SecureDTGetProperty(chosen, "plq110-run-id", &p, &n) != kSuccess || n != 8) { return false; }
	memcpy(token, p, 8);
	unsigned any = 0;
	for (unsigned i = 0; i < 8; i++) { any |= token[i]; }
	return any != 0;
}

__attribute__((noinline)) static void
plq110_progress_text(char *line, uint32_t mask, const uint8_t token[8])
{
	static const char hex[] = "0123456789abcdef";
	static const struct { unsigned char at, size, bit; } labels[] = {
		{28,2,1}, {31,2,2}, {34,2,4}, {37,2,8}, {40,3,16}, {44,3,32}, {48,4,64}
	};
	memcpy(line, "PLQ110 0000000000000000 XNU PE VM FB VC BSD MD0 APFS", 52);
	for (unsigned i = 0; i < 8; i++) {
		line[7+2*i] = hex[token[i] >> 4]; line[8+2*i] = hex[token[i] & 15];
	}
	for (unsigned i = 0; i < sizeof(labels)/sizeof(labels[0]); i++) {
		if (!(mask & labels[i].bit)) { memset(line + labels[i].at, '-', labels[i].size); }
	}
}

__attribute__((noinline)) void
plq110_progress_show(void)
{
	enum { row = 2, count = 52 };
	_Static_assert(ISO_CHAR_HEIGHT == 16 && ISO_CHAR_WIDTH == 8, "unexpected glyph geometry");
	char line[count];
	uint8_t token[8];
	const uint64_t base = 0xfc800000ULL;
	const uint64_t first = row * 16U * 5088U;
	const uint64_t last = (row * 16U + 15U) * 5088U + count * 8U * 4U - 1;
	if (!vm_initialized || !gc_initialized || !gc_enabled || !gc_acquired || gc_graphics_boot ||
	    disableConsoleOutput || console_is_serial() || !plq110_progress_id(token) ||
	    !lck_ticket_lock_try(&vcputc_lock, &vconsole_lck_grp)) { return; }
	if (!vm_initialized || !gc_initialized || !gc_enabled || !gc_acquired || gc_graphics_boot ||
	    disableConsoleOutput || !vc_rendered_font || gc_ops.paint_char != vc_paint_char ||
	    vinfo.v_width != 1272 || vinfo.v_height != 2800 || vinfo.v_rotate != 0 ||
	    vinfo.v_rowbytes != 5088 || vinfo.v_depth != 32 || vinfo.v_columns < count ||
	    vinfo.v_rows <= row || lastVideoMapSize != 0xd98000 || !lastVideoVirt ||
	    vinfo.v_baseaddr != lastVideoVirt || (vinfo.v_physaddr && vinfo.v_physaddr != base) ||
	    PAGE_SIZE != 16384 || (lastVideoVirt & 16383) || lastVideoVirt > (vm_offset_t)-1 - last) { goto out; }
	/* The linked native 8x16, 32-bit renderer addresses this single visible
	 * glyph row. Check every already-mapped page in its hull and the last
	 * glyph byte. The rounded tail of the GOP aperture is never accessed. */
	for (uint64_t off = first & ~16383ULL; off <= last; off += 16384) {
		if (kvtophys(lastVideoVirt + off) != base + off) { goto out; }
	}
	if (kvtophys(lastVideoVirt + last) != base + last) { goto out; }
	plq110_progress_note(8);
	uint32_t mask = __atomic_load_n(&plq110_progress_mask, __ATOMIC_RELAXED);
	plq110_progress_text(line, mask, token);
	for (unsigned i = 0; i < count; i++) { gc_paint_char(i, row, line[i], ATTR_NONE); }
	__atomic_store_n(&plq110_progress_last_painted, mask, __ATOMIC_RELEASE);
out:
	VCPUTC_LOCK_UNLOCK();
}
