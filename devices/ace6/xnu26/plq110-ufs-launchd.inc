/* Standalone strictly read-only UFSHCI 4.0 BSD block driver + PLQ1LOG5 console exporter for PLQ110 Step 2.
 * Issues only Device W-LUN SSU (0x1b), LUN 0 TUR (0x00), and bounded READ(10) (0x28). */
#include <stdarg.h>

extern bool plq110_board_profile(void);
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);
extern __attribute__((noreturn)) void plq110_os_reset_after_display(void);
extern uint32_t annibale_frames_shown;
extern void annibale_input_init(void);
extern void annibale_cpufreq_init(void);
extern void annibale_battery_init(void);
extern void annibale_lx_net_early(void);
extern void mhi_pcie_init(void);
extern void adreno8_init(void);
extern bool annibale_gpu_accepting(void);
extern void plq110_ramoops_early_init(void);
extern void plq110_ramoops_mark(uint32_t stage);
extern uint32_t annibale_gpu_irqs(void);
extern uint32_t annibale_gpu_retired(void);
extern uint32_t adreno8_step;
extern uint32_t adreno8_speed_bin, adreno8_speed_asked, adreno8_speeds_count;
extern void annibale_gpu_speed(uint32_t *mhz, uint32_t *changes);
extern bool annibale_gpu_temperature(int32_t *tenths);
extern void annibale_spmi_lock(void);
extern void annibale_spmi_unlock(void);
extern uint32_t processor_avail_count;
extern bool annibale_sta_present(void);
extern bool annibale_sta_powered(void);
extern void plq110_input_stop(void);
extern void plq110_input_stats(uint32_t *t_ready, uint32_t *t_frames, uint32_t *t_down,
    uint32_t *t_bad, uint32_t *b_ready, uint32_t *b_samples);

struct plq_loader_live {
	uint64_t magic;
	uint64_t heartbeat;
	const char *log;
	const uint32_t *log_len;
	const uint32_t *log_ring_at;
	const bool *log_wrapped;
	uint64_t log_head;
	uint64_t log_ring;
};
extern struct plq_loader_live loader_live;

#define PLQ_UFS_HC_PHYS       0x1d84000ULL
#define PLQ_UFS_HC_SIZE       0x3000u
#define PLQ_RAMOOPS_PHYS      0x880000000ULL
#define PLQ_RAMOOPS_SIZE      0x240000u
#define PLQ_RAMOOPS_PMSG_OFF  0x40000u

#define PLQ_HC_IS             0x20u
#define PLQ_HC_HCS            0x30u
#define PLQ_HC_HCE            0x34u
#define PLQ_HC_UTRLBA         0x50u
#define PLQ_HC_UTRLBAU        0x54u
#define PLQ_HC_UTRLDBR        0x58u
#define PLQ_HC_UTRLRSR        0x60u
#define PLQ_HC_UTRLCNR        0x64u

#define PLQ_UFS_BLOCK         4096u
#define PLQ_UFS_PAGE_BYTES    16384u
#define PLQ_UFS_DATA_PAGES    8u
#define PLQ_UFS_MAX_BLKS      32u
#define PLQ_UFS_ALLOC_BYTES   196608u

#define PLQ_LOG5_FRAME_BYTES  8192u
#define PLQ_LOG5_HDR_BYTES    16u
#define PLQ_LOG5_MAX_PAYLOAD  (PLQ_LOG5_FRAME_BYTES - PLQ_LOG5_HDR_BYTES)
#define PLQ_LOG5_CONSOLE_COPIES 31u
#define PLQ_LOG5_PMSG_COPIES    255u

struct plq_state {
	vm_offset_t hc, roops;
	uint8_t *dma_va, *data_va, *frame;
	uint64_t dma_pa, data_pa[PLQ_UFS_DATA_PAGES], pstart[2], pblks[2], os_blks, io_bytes;
	uint32_t bsize[2];
	uint32_t uic_a3, last_st, busy, rflush_busy;
	uint32_t io_o, io_c, io_r, io_b, io_e;
	uint32_t log_start;
	bool ready;
};
_Static_assert(sizeof(struct plq_state) <= 256u, "plq_state");

static struct plq_state *plq;
static vm_offset_t plq_roops_va;
static uint32_t plq_rflush_busy;
static uint32_t plq_boot_stage;
static uint8_t plq_log5_frame[PLQ_LOG5_FRAME_BYTES];
static char plq_diag_tail[3200u];
static uint32_t plq_warm_state;

static bool
plq_line_want(const char *s, uint32_t n)
{
	struct plq_pref {
		const char *p;
		uint8_t len;
	};
	static const struct plq_pref prefs[] = {
		{ "PLQ110 ", 7u },
		{ "pcie:", 5u },
		{ "lx:", 3u },
		{ "ath12k", 6u },
		{ "wifi:", 5u },
		{ "net:", 4u },
		{ "adreno8:", 8u },
		{ "Annibale", 8u },
		{ "flip:", 5u },
		{ "MiniIOMobileFramebuffer:", 24u },
		{ "cpufreq:", 8u },
		{ "battery:", 8u },
		{ "PANIC", 5u },
		{ "panic", 5u },
	};
	if (n == 0u) {
		return false;
	}
	if (s[0] == '[') {
		uint32_t lim = n < 24u ? n : 24u;
		for (uint32_t i = 1u; i + 2u <= lim; i++) {
			if (s[i] == ']' && s[i + 1u] == ':') {
				i += 2u;
				if (i < n && s[i] == ' ') {
					i++;
				}
				s += i;
				n -= i;
				break;
			}
		}
	}
	for (uint32_t i = 0u; i < (uint32_t)(sizeof(prefs) / sizeof(prefs[0])); i++) {
		if (n >= prefs[i].len && memcmp(s, prefs[i].p, prefs[i].len) == 0) {
			return true;
		}
	}
	return false;
}

static void
plq_diag_collect(const char *lbuf, uint32_t cur_len, bool wrapped, uint32_t ring_at,
    char *dst, uint32_t *pos, uint32_t diag_budget)
{
	uint32_t seg_st[3] = { 0u, 0u, 0u }, seg_en[3] = { 0u, 0u, 0u }, nsegs = 0u;
	if (!wrapped) {
		uint32_t end = cur_len <= 1572864u ? cur_len : 1572864u;
		seg_st[0] = 0u;
		seg_en[0] = end;
		nsegs = 1u;
	} else {
		uint32_t head_sz = (uint32_t)loader_live.log_head;
		uint32_t ring_sz = (uint32_t)loader_live.log_ring;
		if (head_sz > 1572864u) {
			head_sz = 1572864u;
		}
		seg_st[0] = 0u;
		seg_en[0] = head_sz;
		nsegs = 1u;
		if (ring_sz > 0u && ring_at <= ring_sz && (uint64_t)head_sz + ring_sz <= 1572864ULL) {
			seg_st[1] = head_sz + ring_at;
			seg_en[1] = head_sz + ring_sz;
			seg_st[2] = head_sz;
			seg_en[2] = head_sz + ring_at;
			nsegs = 3u;
		}
	}

	uint32_t head_lim = diag_budget / 2u;
	uint32_t head_used = 0u;
	uint32_t dt_cap = diag_budget > head_lim + 7u ? diag_budget - head_lim - 7u : 0u;
	if (dt_cap > (uint32_t)sizeof(plq_diag_tail)) {
		dt_cap = (uint32_t)sizeof(plq_diag_tail);
	}
	uint32_t dt_at = 0u, dt_used = 0u;
	bool head_full = false;
	char line[256u];
	uint32_t llen = 0u;

	for (uint32_t s = 0u; s < nsegs; s++) {
		for (uint32_t idx = seg_st[s]; idx < seg_en[s]; idx++) {
			char ch = lbuf[idx];
			if (ch == '\n') {
				if (llen > 0u && plq_line_want(line, llen)) {
					uint32_t take = llen < 255u ? llen : 255u;
					uint32_t rec_len = take + 1u;
					if (!head_full && head_used + rec_len <= head_lim) {
						memcpy(dst + *pos, line, take);
						dst[*pos + take] = '\n';
						*pos += rec_len;
						head_used += rec_len;
					} else {
						head_full = true;
						if (dt_cap > 0u) {
							for (uint32_t i = 0u; i < take; i++) {
								plq_diag_tail[dt_at] = line[i];
								dt_at = (dt_at + 1u) % dt_cap;
								if (dt_used < dt_cap) {
									dt_used++;
								}
							}
							plq_diag_tail[dt_at] = '\n';
							dt_at = (dt_at + 1u) % dt_cap;
							if (dt_used < dt_cap) {
								dt_used++;
							}
						}
					}
				}
				llen = 0u;
			} else if (ch != '\r' && ch != '\0') {
				if (llen < (uint32_t)sizeof(line)) {
					line[llen++] = ch;
				}
			}
		}
	}
	if (llen > 0u && plq_line_want(line, llen)) {
		uint32_t take = llen < 255u ? llen : 255u;
		uint32_t rec_len = take + 1u;
		if (!head_full && head_used + rec_len <= head_lim) {
			memcpy(dst + *pos, line, take);
			dst[*pos + take] = '\n';
			*pos += rec_len;
		} else if (dt_cap > 0u) {
			for (uint32_t i = 0u; i < take; i++) {
				plq_diag_tail[dt_at] = line[i];
				dt_at = (dt_at + 1u) % dt_cap;
				if (dt_used < dt_cap) {
					dt_used++;
				}
			}
			plq_diag_tail[dt_at] = '\n';
			dt_at = (dt_at + 1u) % dt_cap;
			if (dt_used < dt_cap) {
				dt_used++;
			}
		}
	}
	if (dt_used > 0u) {
		memcpy(dst + *pos, "\n--D--\n", 7u);
		*pos += 7u;
		if (dt_used < dt_cap) {
			memcpy(dst + *pos, plq_diag_tail, dt_used);
			*pos += dt_used;
		} else {
			uint32_t first = dt_cap - dt_at;
			memcpy(dst + *pos, plq_diag_tail + dt_at, first);
			memcpy(dst + *pos + first, plq_diag_tail, dt_at);
			*pos += dt_cap;
		}
	}
}

__attribute__((noinline)) static uint32_t
plq_hc_rd(uint32_t off)
{
	return *(volatile const uint32_t *)(uintptr_t)(plq->hc + (vm_offset_t)off);
}

__attribute__((noinline)) static void
plq_hc_wr(uint32_t off, uint32_t val)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(uintptr_t)(plq->hc + (vm_offset_t)off) = val;
	__asm__ volatile ("dsb sy" ::: "memory");
}

void plq110_ramoops_flush_console(void);

__attribute__((noinline)) void
plq110_ramoops_early_init(void)
{
	if (plq_roops_va == 0) {
		plq_roops_va = ml_io_map((vm_offset_t)PLQ_RAMOOPS_PHYS, (vm_size_t)PLQ_RAMOOPS_SIZE);
	}
}

__attribute__((noinline)) void
plq110_ramoops_mark(uint32_t stage)
{
	__atomic_store_n(&plq_boot_stage, stage, __ATOMIC_RELEASE);
	plq110_ramoops_early_init();
	plq110_ramoops_flush_console();
}

__attribute__((noinline)) void
plq110_ramoops_flush_console(void)
{
	vm_offset_t roops = plq_roops_va;
	if (roops == 0) {
		return;
	}
	if (os_atomic_xchg(&plq_rflush_busy, 1u, acquire) != 0u) {
		return;
	}

	struct plq_state *s = plq;
	uint8_t *fr = plq_log5_frame;
	memset(fr, 0, PLQ_LOG5_FRAME_BYTES);
	char *dst = (char *)(fr + PLQ_LOG5_HDR_BYTES);

	uint32_t cur_len = 0u, ring_at = 0u;
	bool wrapped = false;
	const char *lbuf = NULL;
	if (loader_live.magic == 0x214556494c554e58ULL &&
	    loader_live.log != NULL && loader_live.log_len != NULL) {
		lbuf = loader_live.log;
		cur_len = *loader_live.log_len;
		if (loader_live.log_wrapped != NULL) {
			wrapped = *loader_live.log_wrapped;
		}
		if (loader_live.log_ring_at != NULL) {
			ring_at = *loader_live.log_ring_at;
		}
	}

	uint32_t stg = __atomic_load_n(&plq_boot_stage, __ATOMIC_ACQUIRE);
	uint32_t io_o = s != NULL ? s->io_o : 0u;
	uint32_t io_c = s != NULL ? s->io_c : 0u;
	uint32_t io_r = s != NULL ? s->io_r : 0u;
	uint32_t io_b = s != NULL ? s->io_b : 0u;
	uint64_t io_bytes = s != NULL ? s->io_bytes : 0ULL;
	uint32_t io_e = s != NULL ? s->io_e : 0u;
	uint32_t last_st = s != NULL ? s->last_st : 0u;
	uint32_t log_start = s != NULL ? s->log_start : 0u;

	uint32_t t_ready = 0, t_frames = 0, t_down = 0, t_bad = 0, b_ready = 0, b_samples = 0;
	plq110_input_stats(&t_ready, &t_frames, &t_down, &t_bad, &b_ready, &b_samples);
	uint32_t gpu_mhz = 0u, gpu_chg = 0u;
	int32_t gpu_t = 0;
	annibale_gpu_speed(&gpu_mhz, &gpu_chg);
	bool gpu_t_ok = annibale_gpu_temperature(&gpu_t);
	int hlen = snprintf(dst, 256u,
	    "PLQ110 UFS IO STG=%u O=%u C=%u R=%u B=%u BY=%llu E=%u L=%06x F=%u CPU=%u GPU=%u/%u/%u/%u BIN=%u/%u/%d(%u) WRM=%u T=%u/%u/%u/%u B=%u/%u WI=%u/%u LOG=%u W=%u R=%u\n",
	    stg, io_o, io_c, io_r, io_b, io_bytes, io_e, last_st,
	    annibale_frames_shown, processor_avail_count,
	    (uint32_t)annibale_gpu_accepting(), adreno8_step, annibale_gpu_irqs(), annibale_gpu_retired(),
	    adreno8_speed_bin, gpu_mhz, (int)gpu_t, (uint32_t)gpu_t_ok, plq_warm_state,
	    t_ready, t_frames, t_down, t_bad, b_ready, b_samples,
	    (uint32_t)annibale_sta_present(), (uint32_t)annibale_sta_powered(),
	    cur_len, (uint32_t)wrapped, ring_at);
	uint32_t pos = (hlen > 0 && (uint32_t)hlen < 256u) ? (uint32_t)hlen : 0u;
	uint32_t rem = PLQ_LOG5_MAX_PAYLOAD - pos;

	if (lbuf != NULL && rem > 0u) {
		uint32_t end = cur_len <= 1572864u ? cur_len : 1572864u;
		uint32_t start = log_start < end ? log_start : 0u;
		uint32_t avail = end - start;
		if (!wrapped && avail <= rem) {
			memcpy(dst + pos, lbuf + start, avail);
			pos += avail;
		} else {
			uint32_t diag_budget = rem > 3600u ? 6400u : rem;
			plq_diag_collect(lbuf, cur_len, wrapped, ring_at, dst, &pos, diag_budget);
			rem = PLQ_LOG5_MAX_PAYLOAD - pos;
			if (rem > 14u) {
				memcpy(dst + pos, "\n--- TAIL ---\n", 14u);
				pos += 14u;
				rem -= 14u;
			}
			if (!wrapped && rem > 0u) {
				uint32_t take = avail < rem ? avail : rem;
				memcpy(dst + pos, lbuf + (end - take), take);
				pos += take;
			} else if (wrapped && rem > 0u) {
				uint32_t head_sz = (uint32_t)loader_live.log_head;
				uint32_t ring_sz = (uint32_t)loader_live.log_ring;
				if (ring_sz > 0u && ring_at <= ring_sz) {
					uint32_t take = rem <= ring_sz ? rem : ring_sz;
					if (ring_at >= take) {
						memcpy(dst + pos, lbuf + head_sz + (ring_at - take), take);
					} else {
						uint32_t first = take - ring_at;
						memcpy(dst + pos, lbuf + head_sz + (ring_sz - first), first);
						memcpy(dst + pos + first, lbuf + head_sz, ring_at);
					}
					pos += take;
				}
			}
		}
	}

	uint32_t h = 0x811c9dc5u;
	for (uint32_t i = 0u; i < pos; i++) {
		h = (h ^ fr[PLQ_LOG5_HDR_BYTES + i]) * 0x01000193u;
	}
	uint32_t *hdr = (uint32_t *)(void *)fr;
	hdr[0] = ((uint32_t)'1' << 24) | ((uint32_t)'Q' << 16) | ((uint32_t)'L' << 8) | (uint32_t)'P';
	hdr[1] = ((uint32_t)'5' << 24) | ((uint32_t)'G' << 16) | ((uint32_t)'O' << 8) | (uint32_t)'L';
	hdr[2] = pos;
	hdr[3] = h;

	volatile uint32_t *z0 = (volatile uint32_t *)(uintptr_t)roops;
	z0[0] = 0x43474244u; /* "DBGC" */
	z0[1] = 0u;
	z0[2] = 0x3a000u;
	for (uint32_t c = 0u; c < PLQ_LOG5_CONSOLE_COPIES; c++) {
		uint32_t base_w = 3u + c * (PLQ_LOG5_FRAME_BYTES / 4u);
		for (uint32_t w = 0u; w < (PLQ_LOG5_FRAME_BYTES / 4u); w++) {
			z0[base_w + w] = hdr[w];
		}
	}
	volatile uint32_t *z1 = (volatile uint32_t *)(uintptr_t)(roops + (vm_offset_t)PLQ_RAMOOPS_PMSG_OFF);
	z1[0] = 0x43474244u; /* "DBGC" */
	z1[1] = 0u;
	z1[2] = 0x0e0000u;
	for (uint32_t c = 0u; c < PLQ_LOG5_PMSG_COPIES; c++) {
		uint32_t base_w = 3u + c * (PLQ_LOG5_FRAME_BYTES / 4u);
		for (uint32_t w = 0u; w < (PLQ_LOG5_FRAME_BYTES / 4u); w++) {
			z1[base_w + w] = hdr[w];
		}
	}
	__asm__ volatile ("dsb sy" ::: "memory");
	os_atomic_store(&plq_rflush_busy, 0u, release);
}

__attribute__((noinline)) static bool
plq_ufs_wait_mask(uint32_t reg, uint32_t mask, uint32_t want, uint64_t timeout_us)
{
	uint64_t start = mach_absolute_time(), ns = 0, limit_ns = timeout_us * 1000ULL;

	while ((plq_hc_rd(reg) & mask) != want) {
		absolutetime_to_nanoseconds(mach_absolute_time() - start, &ns);
		if (ns >= limit_ns) {
			return false;
		}
		__builtin_arm_yield();
	}
	return true;
}

__attribute__((noinline)) static bool
plq_uic_cmd(uint32_t cmd, uint32_t arg1)
{
	if (!plq_ufs_wait_mask(PLQ_HC_HCS, 1u << 3, 1u << 3, 50000ULL)) {
		return false;
	}
	plq_hc_wr(PLQ_HC_IS, 1u << 10);
	plq_hc_wr(0x94u, arg1);
	plq_hc_wr(0x90u, cmd);
	bool ok = plq_ufs_wait_mask(PLQ_HC_IS, 1u << 10, 1u << 10, 100000ULL);
	uint32_t a2 = plq_hc_rd(0x98u);
	plq->uic_a3 = plq_hc_rd(0x9cu);
	return ok && (a2 & 0xffu) == 0u;
}

__attribute__((noinline)) static int
plq_ufs_exec_ro(uint8_t op, uint32_t lba, uint32_t nblks)
{
	struct plq_state *s = plq;
	if (s == NULL || !s->ready) {
		return ENXIO;
	}
	uint32_t is_rd = (op == 0x28u), is_ssu = (op == 0x1bu);
	if (!is_rd && !is_ssu && op != 0u) {
		return EPERM;
	}
	if (is_rd != 0u && (nblks == 0u || nblks > PLQ_UFS_MAX_BLKS)) {
		return EINVAL;
	}

	uint32_t ucd_off = 0x0400u + (is_rd << 11);
	uint8_t *ucd = s->dma_va + ucd_off;
	uint32_t xfer = is_rd ? (nblks * PLQ_UFS_BLOCK) : 0u;
	uint32_t prdt_cnt = 0u;
	memset(ucd, 0, 1024u + PLQ_UFS_DATA_PAGES * 16u);
	*(uint32_t *)(void *)ucd = 0x01u | (is_rd << 14) | ((is_ssu ? 0xd0u : 0u) << 16) | (is_rd << 24);
	ucd[12] = (uint8_t)(xfer >> 24);
	ucd[13] = (uint8_t)(xfer >> 16);
	ucd[14] = (uint8_t)(xfer >> 8);
	ucd[15] = (uint8_t)xfer;
	ucd[16] = op;
	if (is_ssu != 0u) {
		ucd[20] = 0x10u;
	} else if (is_rd != 0u) {
		ucd[18] = (uint8_t)(lba >> 24);
		ucd[19] = (uint8_t)(lba >> 16);
		ucd[20] = (uint8_t)(lba >> 8);
		ucd[21] = (uint8_t)lba;
		ucd[23] = (uint8_t)(nblks >> 8);
		ucd[24] = (uint8_t)nblks;

		uint32_t left = xfer;
		volatile uint32_t *prd = (volatile uint32_t *)(void *)(ucd + 1024u);
		for (uint32_t p = 0u; left > 0u && p < PLQ_UFS_DATA_PAGES; p++) {
			uint32_t chunk = left > PLQ_UFS_PAGE_BYTES ? PLQ_UFS_PAGE_BYTES : left;
			uint64_t pa = s->data_pa[p];
			prd[p * 4u + 0u] = (uint32_t)pa;
			prd[p * 4u + 1u] = (uint32_t)(pa >> 32);
			prd[p * 4u + 2u] = 0u;
			prd[p * 4u + 3u] = chunk - 1u;
			left -= chunk;
			prdt_cnt++;
		}
		FlushPoC_DcacheRegion((vm_offset_t)s->data_va, xfer);
	}

	uint64_t ucd_pa = s->dma_pa + (uint64_t)ucd_off;
	volatile uint32_t *utrd = (volatile uint32_t *)(void *)(s->dma_va + (is_rd << 5));
	utrd[0] = (1u << 24) | (is_rd << 26);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa;
	utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
	utrd[7] = ((1024u / 4u) << 16) | prdt_cnt;

	FlushPoC_DcacheRegion((vm_offset_t)s->dma_va, PLQ_UFS_PAGE_BYTES);
	uint32_t bit = 1u << is_rd;
	if ((plq_hc_rd(PLQ_HC_UTRLDBR) & bit) != 0u) {
		return EBUSY;
	}
	plq_hc_wr(PLQ_HC_UTRLCNR, bit);
	plq_hc_wr(PLQ_HC_UTRLDBR, bit);

	bool ok = plq_ufs_wait_mask(PLQ_HC_UTRLDBR, bit, 0u, 2000000ULL);
	FlushPoC_DcacheRegion((vm_offset_t)s->dma_va, PLQ_UFS_PAGE_BYTES);
	if (is_rd != 0u) {
		FlushPoC_DcacheRegion((vm_offset_t)s->data_va, xfer);
	}
	if (!ok) {
		return ETIMEDOUT;
	}
	plq_hc_wr(PLQ_HC_UTRLCNR, bit);

	uint32_t st_val = ((utrd[2] & 0xffu) << 16) | ((uint32_t)ucd[518] << 8) | (uint32_t)ucd[519];
	s->last_st = st_val;
	return st_val == 0u ? 0 : EIO;
}

__attribute__((noinline)) static bool
plq_gpt_name_eq(const uint8_t *entry, const char *ascii)
{
	for (uint32_t i = 0u; i < 16u; i++) {
		uint8_t ch = (uint8_t)ascii[i];
		if (entry[56u + 2u * i] != ch || entry[57u + 2u * i] != 0u) {
			return false;
		}
		if (ch == 0u) {
			return true;
		}
	}
	return true;
}

__attribute__((noinline)) static int
plq_part_ok(dev_t dev)
{
	struct plq_state *s = plq;
	uint32_t m = (uint32_t)minor(dev);
	return (s != NULL && s->ready && m < 2u && s->pblks[m] != 0ULL) ? (int)m : -1;
}

static int
plq_ufs_open(dev_t dev, int flags, int fmt __unused, proc_t p __unused)
{
	if (plq_part_ok(dev) < 0) {
		return ENXIO;
	}
	if ((flags & FWRITE) != 0) {
		return EROFS;
	}
	if ((flags & FREAD) == 0) {
		return EACCES;
	}
	plq->io_o++;
	return 0;
}

static int
plq_ufs_close(dev_t dev __unused, int flags __unused, int fmt __unused, proc_t p __unused)
{
	plq->io_c++;
	plq110_ramoops_flush_console();
	return 0;
}

static int
plq_ufs_psize(dev_t dev)
{
	int m = plq_part_ok(dev);
	return m < 0 ? -1 : (int)plq->bsize[m];
}

static int
plq_ufs_ioctl(dev_t dev, u_long cmd, caddr_t arg, int flags __unused, proc_t p __unused)
{
	int m = plq_part_ok(dev);
	if (m < 0) {
		return ENXIO;
	}
	struct plq_state *s = plq;
	uint32_t *u32 = (uint32_t *)(void *)arg;
	uint64_t *u64 = (uint64_t *)(void *)arg;
	switch (cmd) {
	case DKIOCGETBLOCKSIZE:
		*u32 = s->bsize[m];
		return 0;
	case DKIOCSETBLOCKSIZE:
		if (*u32 < 512u || *u32 > PLQ_UFS_BLOCK || (*u32 & (*u32 - 1u)) != 0u) {
			return EINVAL;
		}
		s->bsize[m] = *u32;
		return 0;
	case DKIOCGETPHYSICALBLOCKSIZE:
		*u32 = PLQ_UFS_BLOCK;
		return 0;
	case DKIOCGETBLOCKCOUNT:
		*u64 = (s->pblks[m] << 12) / s->bsize[m];
		return 0;
	case DKIOCISWRITABLE:
		*u32 = 0u;
		return 0;
	case DKIOCGETMAXBLOCKCOUNTREAD:
		*u64 = (PLQ_UFS_MAX_BLKS * PLQ_UFS_BLOCK) / s->bsize[m];
		return 0;
	case DKIOCGETMAXSEGMENTBYTECOUNTREAD:
		*u64 = PLQ_UFS_MAX_BLKS * PLQ_UFS_BLOCK;
		return 0;
	default:
		return ENOTTY;
	}
}

static void
plq_ufs_strategy(buf_t bp)
{
	struct plq_state *s = plq;
	int m = plq_part_ok(buf_device(bp));
	uint32_t n = (uint32_t)buf_count(bp);
	int err = 0;

	if (m < 0) {
		err = ENXIO;
		goto done;
	}
	if ((buf_flags(bp) & B_READ) == 0) {
		err = EROFS;
		goto done;
	}
	uint64_t off = (uint64_t)buf_blkno(bp) * (uint64_t)s->bsize[m];
	uint64_t limit = s->pblks[m] << 12;
	if (off >= limit) {
		err = (off == limit) ? 0 : EINVAL;
		buf_setresid(bp, n);
		if (err != 0) {
			buf_seterror(bp, err);
		}
		buf_biodone(bp);
		return;
	}
	if ((uint64_t)n > limit - off) {
		n = (uint32_t)(limit - off);
	}
	if (n == 0u) {
		goto done;
	}

	caddr_t data = (caddr_t)buf_dataptr(bp);
	bool mapped = false;
	if (data == NULL) {
		if (buf_map(bp, &data) != 0 || data == NULL) {
			err = ENOMEM;
			goto done;
		}
		mapped = true;
	}

	uint8_t *dst = (uint8_t *)data;
	uint32_t rem = n;
	for (uint32_t sp = 0u; sp < 64u; sp++) {
		if (os_atomic_xchg(&s->busy, 1u, acquire) == 0u) {
			goto got_lock;
		}
		__builtin_arm_yield();
	}
	while (os_atomic_xchg(&s->busy, 1u, acquire) != 0u) {
		IOSleep(1);
	}
got_lock:
	while (rem > 0u) {
		uint32_t lba = (uint32_t)(s->pstart[m] + (off >> 12));
		uint32_t skew = (uint32_t)(off & (PLQ_UFS_BLOCK - 1u));
		uint32_t blks = (skew + rem + PLQ_UFS_BLOCK - 1u) >> 12;
		if (blks > PLQ_UFS_MAX_BLKS) {
			blks = PLQ_UFS_MAX_BLKS;
		}
		if ((uint64_t)lba - s->pstart[m] + blks > s->pblks[m]) {
			blks = (uint32_t)(s->pblks[m] - ((uint64_t)lba - s->pstart[m]));
		}
		err = plq_ufs_exec_ro(0x28u, lba, blks);
		if (err != 0) {
			break;
		}
		uint32_t avail = blks * PLQ_UFS_BLOCK - skew;
		uint32_t take = avail < rem ? avail : rem;
		memcpy(dst, s->data_va + skew, take);
		dst += take;
		off += take;
		rem -= take;
		s->io_b += blks;
	}
	s->io_r++;
	if (err == 0) {
		s->io_bytes += n;
	} else {
		s->io_e++;
	}
	if ((err != 0 && s->io_e <= 4u) || (s->io_r & 1023u) == 1u) {
		plq110_ramoops_flush_console();
	}
	os_atomic_store(&s->busy, 0u, release);
	if (mapped) {
		buf_unmap(bp);
	}

done:
	buf_setresid(bp, (uint32_t)buf_count(bp) - (err == 0 ? n : 0u));
	if (err != 0) {
		buf_seterror(bp, err);
	}
	buf_biodone(bp);
}

static const struct bdevsw plq_ufs_bdevsw = {
	.d_open = plq_ufs_open,
	.d_close = plq_ufs_close,
	.d_strategy = plq_ufs_strategy,
	.d_ioctl = plq_ufs_ioctl,
	.d_dump = eno_dump,
	.d_psize = plq_ufs_psize,
	.d_type = D_DISK,
};

void plq_console_watchdog(void *arg __unused, wait_result_t wr __unused);

__attribute__((noinline)) static bool
plq_spmi_wr1(vm_offset_t ch_va, uint8_t reg, uint8_t val)
{
	uint32_t status = 0u;
	uint64_t start = mach_absolute_time(), ns = 0ULL;
	annibale_spmi_lock();
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(uintptr_t)(ch_va + 0x10u) = (uint32_t)val;
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(uintptr_t)(ch_va + 0x00u) = ((uint32_t)reg << 4);
	__asm__ volatile ("dsb sy" ::: "memory");
	for (;;) {
		status = *(volatile const uint32_t *)(uintptr_t)(ch_va + 0x08u);
		if ((status & 1u) != 0u) {
			break;
		}
		absolutetime_to_nanoseconds(mach_absolute_time() - start, &ns);
		if (ns >= 2000000ULL) {
			break;
		}
		__builtin_arm_yield();
	}
	annibale_spmi_unlock();
	return (status & 0xfu) == 1u;
}

__attribute__((noinline)) static void
plq110_set_pmic_warm_reset(void)
{
	static vm_offset_t arb_core, arb_cnfg, hlos_out;
	static uint32_t hlos_ch;
	if (arb_core == 0) {
		arb_core = ml_io_map((vm_offset_t)0x0c400000UL, (vm_size_t)0x3000UL);
		arb_cnfg = ml_io_map((vm_offset_t)0x0c42d000UL, (vm_size_t)0x4000UL);
	}
	if (arb_core == 0 || arb_cnfg == 0) {
		plq_warm_state = 2u;
		return;
	}
	if (hlos_out == 0) {
		uint32_t ch = 1024u;
		bool any_match = false;
		for (uint32_t c = 0u; c < 1024u; c++) {
			uint32_t v = *(volatile const uint32_t *)(uintptr_t)(arb_core + 0x2000u + 4u * c);
			if (((v >> 8) & 0xfffu) == 0x013u) {
				any_match = true;
				if ((*(volatile const uint32_t *)(uintptr_t)(arb_cnfg + 4u * c) & 7u) == 0u) {
					ch = c;
					break;
				}
			}
		}
		if (ch == 1024u) {
			plq_warm_state = any_match ? 3u : 2u;
			return;
		}
		vm_offset_t out = ml_io_map((vm_offset_t)(0x0c500000UL + 0x1000UL * (uint64_t)ch), (vm_size_t)0x1000UL);
		if (out == 0) {
			plq_warm_state = 4u;
			return;
		}
		hlos_ch = ch;
		hlos_out = out;
	}
	bool ok = plq_spmi_wr1(hlos_out, 0x53u, 0x00u);
	delay_for_interval(1000, NSEC_PER_USEC);
	if (ok) {
		ok = plq_spmi_wr1(hlos_out, 0x52u, 0x01u);
		delay_for_interval(200, NSEC_PER_USEC);
	}
	if (ok) {
		ok = plq_spmi_wr1(hlos_out, 0x53u, 0x80u);
		delay_for_interval(1000, NSEC_PER_USEC);
	}
	plq_warm_state = ok ? 1u : 4u;
	printf("PLQ110 PON WARM=%u ch=%u\n", plq_warm_state, hlos_ch);
}

__attribute__((noinline)) void
plq_console_watchdog(void *arg __unused, wait_result_t wr __unused)
{
	for (uint32_t tick = 0u; tick < 60u; tick++) {
		IOSleep(2000);
		plq110_ramoops_flush_console();
	}
	printf("PLQ110 WATCHDOG 120S RESET\n");
	plq110_input_stop();
	plq110_set_pmic_warm_reset();
	plq110_ramoops_flush_console();
	plq110_os_reset_after_display();
}

uint64_t ufs_darwin_bytes, ufs_darwin_var_bytes;

void plq110_ufs_ro_init(void);

__attribute__((noinline)) void
plq110_ufs_ro_init(void)
{
	if (plq != NULL) {
		return;
	}
	plq110_ramoops_mark(40u);
	uint8_t *raw;
	if (!plq110_board_profile() ||
	    (raw = kalloc_data(PLQ_UFS_ALLOC_BYTES, Z_WAITOK)) == NULL) {
		return;
	}

	memset(raw, 0, PLQ_UFS_ALLOC_BYTES);
	struct plq_state *s = (struct plq_state *)(void *)raw;
	s->frame = plq_log5_frame;
	s->bsize[0] = PLQ_UFS_BLOCK;
	s->bsize[1] = PLQ_UFS_BLOCK;
	if (loader_live.magic == 0x214556494c554e58ULL && loader_live.log_len != NULL) {
		uint32_t cur = *loader_live.log_len;
		s->log_start = cur > 512u ? cur - 512u : 0u;
	}
	plq = s;

	plq110_ramoops_early_init();
	s->roops = plq_roops_va;
	s->hc = ml_io_map((vm_offset_t)PLQ_UFS_HC_PHYS, (vm_size_t)PLQ_UFS_HC_SIZE);
	if (s->hc == 0 || (plq_hc_rd(PLQ_HC_HCE) & 1u) == 0u ||
	    (plq_hc_rd(PLQ_HC_HCS) & 3u) != 3u || plq_hc_rd(PLQ_HC_UTRLDBR) != 0u) {
		goto out_flush;
	}

	bool pg1_ok = plq_uic_cmd(0x03u, 0x15710000u);
	if (!pg1_ok) {
		plq_hc_wr(PLQ_HC_IS, 1u << 6);
		if (plq_uic_cmd(0x18u, 0u)) {
			(void)plq_ufs_wait_mask(PLQ_HC_IS, 1u << 6, 1u << 6, 100000ULL);
		}
		plq_hc_wr(PLQ_HC_IS, 1u << 6);
		pg1_ok = plq_uic_cmd(0x03u, 0x15710000u);
	}

	uintptr_t aligned = ((uintptr_t)raw + 512u + (uintptr_t)(PLQ_UFS_PAGE_BYTES - 1u)) &
	    ~(uintptr_t)(PLQ_UFS_PAGE_BYTES - 1u);
	s->dma_va = (uint8_t *)aligned;
	s->data_va = s->dma_va + PLQ_UFS_PAGE_BYTES;
	if ((s->dma_pa = kvtophys((vm_offset_t)s->dma_va)) == 0ULL) {
		goto out_flush;
	}
	for (uint32_t p = 0u; p < PLQ_UFS_DATA_PAGES; p++) {
		if ((s->data_pa[p] = kvtophys((vm_offset_t)(s->data_va + (size_t)p * PLQ_UFS_PAGE_BYTES))) == 0ULL) {
			goto out_flush;
		}
	}
	FlushPoC_DcacheRegion((vm_offset_t)s->dma_va, PLQ_UFS_PAGE_BYTES);
	FlushPoC_DcacheRegion((vm_offset_t)s->data_va, PLQ_UFS_DATA_PAGES * PLQ_UFS_PAGE_BYTES);

	plq_hc_wr(PLQ_HC_UTRLRSR, 0u);
	if (!plq_ufs_wait_mask(PLQ_HC_UTRLRSR, 1u, 0u, 5000ULL)) {
		goto out_flush;
	}
	plq_hc_wr(PLQ_HC_UTRLBA, (uint32_t)s->dma_pa);
	plq_hc_wr(PLQ_HC_UTRLBAU, (uint32_t)(s->dma_pa >> 32));
	plq_hc_wr(PLQ_HC_UTRLRSR, 1u);
	if (!plq_ufs_wait_mask(PLQ_HC_UTRLRSR, 1u, 1u, 5000ULL)) {
		goto out_flush;
	}

	s->ready = true;
	(void)plq_ufs_exec_ro(0x1bu, 0u, 0u);
	uint32_t sst = s->last_st;
	int err = plq_ufs_exec_ro(0x00u, 0u, 0u);
	if (err != 0) {
		err = plq_ufs_exec_ro(0x00u, 0u, 0u);
	}
	printf("PLQ110 UFS LINK %u/%08x SSU=%06x TUR=%06x/%d\n",
	    (uint32_t)pg1_ok, s->uic_a3, sst, s->last_st, err);
	if (plq_ufs_exec_ro(0x28u, 1u, 1u) == 0) {
		const uint32_t *hdr32 = (const uint32_t *)(const void *)s->data_va;
		if (hdr32[0] != 0x20494645u) {
			goto fail;
		}
		for (uint32_t sec = 0u; sec < 4u; sec++) {
			if (plq_ufs_exec_ro(0x28u, 2u + sec, 1u) != 0) {
				break;
			}
			for (uint32_t j = 0u; j < 32u; j++) {
				const uint8_t *e = s->data_va + j * 128u;
				const uint64_t *e64 = (const uint64_t *)(const void *)e;
				uint64_t st = e64[4], end_lba = e64[5];
				if (st == 0ULL || end_lba < st) {
					continue;
				}
				if (plq_gpt_name_eq(e, "darwin")) {
					s->pstart[0] = st;
					s->pblks[0] = end_lba - st + 1ULL;
				} else if (plq_gpt_name_eq(e, "darwin_var")) {
					s->pstart[1] = st;
					s->pblks[1] = end_lba - st + 1ULL;
				}
			}
			if (s->pblks[0] && s->pblks[1]) {
				break;
			}
		}
		if (s->pblks[0] == 0ULL || plq_ufs_exec_ro(0x28u, (uint32_t)s->pstart[0], 1u) != 0) {
			goto fail;
		}
		uint32_t nxsb = ((uint32_t)'B' << 24) | ((uint32_t)'S' << 16) | ((uint32_t)'X' << 8) | (uint32_t)'N';
		const uint32_t *sb32 = (const uint32_t *)(const void *)s->data_va;
		const uint64_t *sb64 = (const uint64_t *)(const void *)s->data_va;
		uint64_t os_blks = sb64[5];
		if (sb32[8] != nxsb || os_blks == 0ULL || os_blks > s->pblks[0]) {
			goto fail;
		}
		/* Keep full darwin GPT partition size in s->pblks[0] so APFS can mount c=1 & c=2 cryptexes. */
		s->os_blks = os_blks;
		ufs_darwin_bytes = s->pblks[0] << 12;
		ufs_darwin_var_bytes = 0ULL;
		int bmaj = bdevsw_add(-1, &plq_ufs_bdevsw);
		if (bmaj >= 0) {
			(void)devfs_make_node(makedev(bmaj, 0), DEVFS_BLOCK, UID_ROOT, GID_WHEEL, 0440, "osroot0");
			(void)devfs_make_node(makedev(bmaj, 0), DEVFS_BLOCK, UID_ROOT, GID_WHEEL, 0440, "ufs_darwin");
			if (s->pblks[1] != 0ULL) {
				(void)devfs_make_node(makedev(bmaj, 1), DEVFS_BLOCK, UID_ROOT, GID_WHEEL, 0440, "ufs_darwin_var");
			}
		}
		printf("PLQ110 UFS DEV OS=%llu+%llu/%llu VAR=%llu+%llu M=%d\n",
		    s->pstart[0], s->pblks[0], s->os_blks, s->pstart[1], s->pblks[1], bmaj);
		thread_t wd = THREAD_NULL;
		if (kernel_thread_start(plq_console_watchdog, NULL, &wd) == KERN_SUCCESS && wd != THREAD_NULL) {
			thread_deallocate(wd);
		}
		plq110_ramoops_mark(41u);
		plq110_set_pmic_warm_reset();
		annibale_input_init();
		plq110_ramoops_mark(42u);
		annibale_cpufreq_init();
		annibale_battery_init();
		annibale_lx_net_early();
		mhi_pcie_init();
		plq110_ramoops_mark(43u);
		adreno8_init();
		plq110_ramoops_mark(44u);
		goto out_flush;
	}
fail:
	s->ready = false;
out_flush:
	plq110_ramoops_flush_console();
}

bool annibale_ufs_dev(dev_t dev __unused);
bool annibale_ufs_dev(dev_t dev __unused) { return false; }
void annibale_ufs_report(const char *when __unused);
void annibale_ufs_report(const char *when __unused) {}
void annibale_var_save_on_return(void);
void annibale_var_save_on_return(void) {}
bool annibale_ufs_var_info(uint64_t *size_bytes_out __unused);
bool annibale_ufs_var_info(uint64_t *size_bytes_out __unused) { return false; }
int annibale_ufs_var_io(bool do_write __unused, uint64_t offset __unused, void *buf __unused, uint64_t len __unused);
int annibale_ufs_var_io(bool do_write __unused, uint64_t offset __unused, void *buf __unused, uint64_t len __unused) { return ENXIO; }
int annibale_ufs_part_read(const char *part_name __unused, uint64_t offset __unused, void *buf __unused, uint64_t len __unused);
int annibale_ufs_part_read(const char *part_name __unused, uint64_t offset __unused, void *buf __unused, uint64_t len __unused) { return ENXIO; }
bool annibale_ufs_fat16_path_read(const char *path __unused, uint64_t *size_out __unused, volatile void *dst_buf __unused, uint64_t dst_cap __unused);
bool annibale_ufs_fat16_path_read(const char *path __unused, uint64_t *size_out __unused, volatile void *dst_buf __unused, uint64_t dst_cap __unused) { return false; }
bool annibale_ufs_fat16_fw_read(const char *name __unused, uint64_t *size_out __unused, volatile void *dst_buf __unused, uint64_t dst_cap __unused);
bool annibale_ufs_fat16_fw_read(const char *name __unused, uint64_t *size_out __unused, volatile void *dst_buf __unused, uint64_t dst_cap __unused) { return false; }
int annibale_klog_write(const void *buf __unused, uint64_t len __unused);
int annibale_klog_write(const void *buf __unused, uint64_t len __unused) { return ENXIO; }
uint64_t annibale_nvram_bytes(void);
uint64_t annibale_nvram_bytes(void) { return 0ULL; }
int annibale_nvram_io(bool do_write __unused, uint64_t offset __unused, void *buf __unused, uint64_t len __unused);
int annibale_nvram_io(bool do_write __unused, uint64_t offset __unused, void *buf __unused, uint64_t len __unused) { return ENXIO; }
int annibale_nvram_flush(void);
int annibale_nvram_flush(void) { return ENXIO; }
void annibale_ufs_init(void);
void annibale_ufs_init(void) { plq110_ufs_ro_init(); }
