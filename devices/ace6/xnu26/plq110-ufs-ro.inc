/* Standalone strictly read-only UFSHCI 4.0 BSD block driver for PLQ110.
 * Issues only Device W-LUN SSU (0x1b), LUN 0 TUR (0x00), and bounded READ(10) (0x28). */
#include <stdarg.h>

extern bool plq110_board_profile(void);
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);

#define PLQ_UFS_HC_PHYS       0x1d84000ULL
#define PLQ_UFS_HC_SIZE       0x3000u
#define PLQ_RAMOOPS_PHYS      0x880000000ULL
#define PLQ_RAMOOPS_SIZE      0x40000u

#define PLQ_HC_IS             0x20u
#define PLQ_HC_HCS            0x30u
#define PLQ_HC_HCE            0x34u
#define PLQ_HC_UTRLBA         0x50u
#define PLQ_HC_UTRLBAU        0x54u
#define PLQ_HC_UTRLDBR        0x58u
#define PLQ_HC_UTRLRSR        0x60u
#define PLQ_HC_UTRLCNR        0x64u

#define PLQ_HC_IS_FATAL       ((1u << 2) | (1u << 11) | (1u << 12) | (1u << 16) | (1u << 17))
#define PLQ_UFS_BLOCK         4096u
#define PLQ_UFS_SECTOR        512u
#define PLQ_UFS_DMA_BYTES     32768u
#define PLQ_UFS_PAGE_BYTES    16384u
#define PLQ_UFS_DATA_OFF      0x2000u

struct plq_state {
	vm_offset_t hc, roops;
	uint8_t *dma_va, *rlog;
	uint64_t dma_pa, pstart[2], pblks[2], io_bytes;
	uint32_t rpos, uic_a3, last_st, busy, io_o, io_c, io_r, io_b, io_e;
	bool ready;
};
_Static_assert(sizeof(struct plq_state) <= 256u, "plq_state");

static struct plq_state *plq;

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

__attribute__((noinline)) static void
plq_log(const char *fmt, ...)
{
	struct plq_state *s = plq;
	if (s == NULL || s->rlog == NULL || s->rpos >= 2047u) {
		return;
	}
	char *dst = (char *)(s->rlog + s->rpos);
	uint32_t rem = 2048u - s->rpos;
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(dst, rem, fmt, ap);
	va_end(ap);
	if (n > 0) {
		uint32_t un = (uint32_t)n;
		s->rpos += un < rem ? un : rem - 1u;
	}
}

__attribute__((noinline)) static void
plq_ramoops_flush(void)
{
	struct plq_state *s = plq;
	if (s == NULL || s->roops == 0 || s->rlog == NULL) {
		return;
	}
	uint32_t len = s->rpos > 16u ? s->rpos - 16u : 0u;
	uint32_t h = 0x811c9dc5u;
	for (uint32_t i = 0u; i < len; i++) {
		h = (h ^ s->rlog[16u + i]) * 0x01000193u;
	}
	uint32_t *hdr = (uint32_t *)(void *)s->rlog;
	hdr[0] = 0x31514c50u;
	hdr[1] = 0x34474f4cu;
	hdr[2] = len;
	hdr[3] = h;

	volatile uint32_t *z = (volatile uint32_t *)(uintptr_t)s->roops;
	z[0] = 0x43474244u;
	z[1] = 0u;
	z[2] = 0x3f000u;
	for (uint32_t w = 0u; w < 126u * 512u; w++) {
		z[3u + w] = hdr[w & 511u];
	}
	__asm__ volatile ("dsb sy" ::: "memory");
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
plq_ufs_exec_ro(uint8_t op, uint32_t lba)
{
	struct plq_state *s = plq;
	if (s == NULL || !s->ready) {
		return ENXIO;
	}
	uint32_t is_rd = (op == 0x28u), is_ssu = (op == 0x1bu);
	if (!is_rd && !is_ssu && op != 0u) {
		return EPERM;
	}

	uint32_t ucd_off = 0x0400u + (is_rd << 11);
	uint8_t *ucd = s->dma_va + ucd_off;
	memset(ucd, 0, 1056u);
	*(uint32_t *)(void *)ucd = 0x01u | (is_rd << 14) | ((is_ssu ? 0xd0u : 0u) << 16) | (is_rd << 24);
	ucd[14] = (uint8_t)(is_rd << 4);
	ucd[16] = op;
	if (is_ssu != 0u) {
		ucd[20] = 0x10u;
	} else if (is_rd != 0u) {
		ucd[18] = (uint8_t)(lba >> 24);
		ucd[19] = (uint8_t)(lba >> 16);
		ucd[20] = (uint8_t)(lba >> 8);
		ucd[21] = (uint8_t)lba;
		ucd[24] = 1u;

		uint64_t buf_pa = s->dma_pa + PLQ_UFS_DATA_OFF;
		volatile uint32_t *prd = (volatile uint32_t *)(void *)(ucd + 1024u);
		prd[0] = (uint32_t)buf_pa;
		prd[1] = (uint32_t)(buf_pa >> 32);
		prd[3] = PLQ_UFS_BLOCK - 1u;
	}

	uint64_t ucd_pa = s->dma_pa + (uint64_t)ucd_off;
	volatile uint32_t *utrd = (volatile uint32_t *)(void *)(s->dma_va + (is_rd << 5));
	utrd[0] = (1u << 24) | (is_rd << 26);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa;
	utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = ((512u / 4u) << 16) | (512u / 4u);
	utrd[7] = ((1024u / 4u) << 16) | is_rd;

	FlushPoC_DcacheRegion((vm_offset_t)s->dma_va, PLQ_UFS_PAGE_BYTES);
	uint32_t bit = 1u << is_rd;
	if ((plq_hc_rd(PLQ_HC_UTRLDBR) & bit) != 0u) {
		return EBUSY;
	}
	plq_hc_wr(PLQ_HC_UTRLCNR, bit);
	plq_hc_wr(PLQ_HC_UTRLDBR, bit);

	bool ok = plq_ufs_wait_mask(PLQ_HC_UTRLDBR, bit, 0u, 2000000ULL);
	FlushPoC_DcacheRegion((vm_offset_t)s->dma_va, PLQ_UFS_PAGE_BYTES);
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

__attribute__((noinline)) static void
plq_ufs_log_io(void)
{
	struct plq_state *s = plq;
	plq_log("PLQ110 UFS IO O=%u C=%u R=%u B=%u BY=%llu E=%u L=%06x\n",
	    s->io_o, s->io_c, s->io_r, s->io_b, s->io_bytes, s->io_e, s->last_st);
	plq_ramoops_flush();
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
	plq_ufs_log_io();
	return 0;
}

static int
plq_ufs_psize(dev_t dev)
{
	return plq_part_ok(dev) < 0 ? -1 : (int)PLQ_UFS_SECTOR;
}

static int
plq_ufs_ioctl(dev_t dev, u_long cmd, caddr_t arg, int flags __unused, proc_t p __unused)
{
	int m = plq_part_ok(dev);
	if (m < 0) {
		return ENXIO;
	}
	uint32_t *u32 = (uint32_t *)(void *)arg;
	switch (cmd) {
	case DKIOCGETBLOCKSIZE:
		*u32 = PLQ_UFS_SECTOR;
		return 0;
	case DKIOCSETBLOCKSIZE:
		return *u32 == PLQ_UFS_SECTOR ? 0 : EINVAL;
	case DKIOCGETBLOCKCOUNT:
		*(uint64_t *)(void *)arg = plq->pblks[m] << 3;
		return 0;
	case DKIOCISWRITABLE:
		*u32 = 0u;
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
	uint64_t blk = (uint64_t)buf_blkno(bp);
	uint64_t off = blk << 9;
	uint64_t limit = s->pblks[m] << 12;
	if (blk > (s->pblks[m] << 3) || (n & 511u) != 0u || n > limit - off) {
		err = EIO;
		goto done;
	}
	if (n == 0u) {
		goto done;
	}
	uint8_t *dst = (uint8_t *)buf_dataptr(bp);
	if (dst == NULL) {
		err = EIO;
		goto done;
	}

	uint32_t rem = n;
	while (os_atomic_xchg(&s->busy, 1u, acquire) != 0u) {
		IOSleep(1);
	}
	while (rem > 0u) {
		uint32_t lba = (uint32_t)(s->pstart[m] + (off >> 12));
		uint32_t skew = (uint32_t)(off & (PLQ_UFS_BLOCK - 1u));
		err = plq_ufs_exec_ro(0x28u, lba);
		if (err != 0) {
			break;
		}
		uint32_t take = PLQ_UFS_BLOCK - skew;
		if (take > rem) {
			take = rem;
		}
		memcpy(dst, s->dma_va + PLQ_UFS_DATA_OFF + skew, take);
		dst += take;
		off += take;
		rem -= take;
		s->io_b++;
	}
	s->io_r++;
	if (err == 0) {
		s->io_bytes += n;
	} else {
		s->io_e++;
	}
	if ((err != 0 && s->io_e == 1u) || (s->io_r & 511u) == 1u) {
		plq_ufs_log_io();
	}
	os_atomic_store(&s->busy, 0u, release);

done:
	buf_setresid(bp, err ? n : 0);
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

uint64_t ufs_darwin_bytes, ufs_darwin_var_bytes;

void plq110_ufs_ro_init(void);

__attribute__((noinline)) void
plq110_ufs_ro_init(void)
{
	uint8_t *raw;
	if (!plq110_board_profile() ||
	    (raw = kalloc_data(PLQ_UFS_DMA_BYTES + 4096u, Z_WAITOK)) == NULL) {
		return;
	}

	memset(raw, 0, PLQ_UFS_DMA_BYTES + 4096u);
	struct plq_state *s = (struct plq_state *)(void *)raw;
	s->rlog = raw + 256u;
	s->rpos = 16u;
	plq = s;

	s->roops = ml_io_map((vm_offset_t)PLQ_RAMOOPS_PHYS, (vm_size_t)PLQ_RAMOOPS_SIZE);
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

	uint64_t dma_pa = 0ULL;
	uintptr_t aligned = ((uintptr_t)raw + 2304u + (uintptr_t)(PLQ_UFS_PAGE_BYTES - 1u)) &
	    ~(uintptr_t)(PLQ_UFS_PAGE_BYTES - 1u);
	if ((dma_pa = kvtophys((vm_offset_t)aligned)) == 0ULL) {
		goto out_flush;
	}
	s->dma_va = (uint8_t *)aligned;
	s->dma_pa = dma_pa;
	FlushPoC_DcacheRegion((vm_offset_t)s->dma_va, PLQ_UFS_PAGE_BYTES);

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
	(void)plq_ufs_exec_ro(0x1bu, 0u);
	uint32_t sst = s->last_st;
	int err = plq_ufs_exec_ro(0x00u, 0u);
	if (err != 0) {
		err = plq_ufs_exec_ro(0x00u, 0u);
	}
	plq_log("PLQ110 UFS LINK %u/%08x SSU=%06x TUR=%06x/%d\n",
	    (uint32_t)pg1_ok, s->uic_a3, sst, s->last_st, err);
	if (plq_ufs_exec_ro(0x28u, 1u) == 0) {
		const uint32_t *hdr32 = (const uint32_t *)(const void *)(s->dma_va + PLQ_UFS_DATA_OFF);
		if (hdr32[0] != 0x20494645u) {
			goto fail;
		}
		for (uint32_t sec = 0u; sec < 4u; sec++) {
			if (plq_ufs_exec_ro(0x28u, 2u + sec) != 0) {
				break;
			}
			for (uint32_t j = 0u; j < 32u; j++) {
				const uint8_t *e = s->dma_va + PLQ_UFS_DATA_OFF + j * 128u;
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
		if (s->pblks[0] == 0ULL || plq_ufs_exec_ro(0x28u, (uint32_t)s->pstart[0]) != 0) {
			goto fail;
		}
		uint32_t nxsb = ((uint32_t)'B' << 24) | ((uint32_t)'S' << 16) | ((uint32_t)'X' << 8) | (uint32_t)'N';
		const uint32_t *sb32 = (const uint32_t *)(const void *)(s->dma_va + PLQ_UFS_DATA_OFF);
		const uint64_t *sb64 = (const uint64_t *)(const void *)(s->dma_va + PLQ_UFS_DATA_OFF);
		uint64_t os_blks = sb64[5];
		if (sb32[8] != nxsb || os_blks == 0ULL || os_blks > s->pblks[0]) {
			goto fail;
		}
		s->pblks[0] = os_blks;
		ufs_darwin_bytes = os_blks << 12;
		ufs_darwin_var_bytes = s->pblks[1] << 12;
		int bmaj = bdevsw_add(-1, &plq_ufs_bdevsw);
		if (bmaj >= 0) {
			(void)devfs_make_node(makedev(bmaj, 0), DEVFS_BLOCK, UID_ROOT, GID_WHEEL, 0400, "osroot0");
			(void)devfs_make_node(makedev(bmaj, 0), DEVFS_BLOCK, UID_ROOT, GID_WHEEL, 0400, "ufs_darwin");
			if (s->pblks[1] != 0ULL) {
				(void)devfs_make_node(makedev(bmaj, 1), DEVFS_BLOCK, UID_ROOT, GID_WHEEL, 0400, "ufs_darwin_var");
			}
		}
		plq_log("PLQ110 UFS DEV OS=%llu+%llu VAR=%llu+%llu M=%d\n",
		    s->pstart[0], os_blks, s->pstart[1], s->pblks[1], bmaj);
		printf("PLQ110 UFS\n");
		goto out_flush;
	}
fail:
	s->ready = false;
out_flush:
	plq_ramoops_flush();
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
