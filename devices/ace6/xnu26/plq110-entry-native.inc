/* Private PLQ110 single-CPU screen grant. No EFI references or permanent
 * mappings. The first two stages are set in start.s; after MMU activation
 * XNU reads the hardware translations before it regards memory as writable. */
#define PLX_R(reg) ({ uint64_t _q; __asm__ volatile("mrs %0," #reg : "=r"(_q) :: "memory"); _q; })
#define PLX_MASK 0x0000fffffffff000ULL
#define PLX_LINK_VIRT 0xfffffff004000000ULL
#define PLX_RAM 0x900000000ULL
#define PLX_FB 0xfc800000ULL
#define PLX_STRIDE 5088U
#define PLX_Y 884U
#define PLX_X 160U
#define PLX_W 192U
#define PLX_H 20U
/* state, both bootstrap roots, both permanent roots, successful native VA */
volatile uint64_t plq110_entry_record[6] __attribute__((used,aligned(8),section("__DATA,__data"))) = {0};
_Static_assert(sizeof(plq110_entry_record)==48,"unexpected entry record");
_Static_assert(PLX_X>=144 && PLX_X+PLX_W<=400 && PLX_Y>=832 && PLX_Y+PLX_H<=912,"GOP grant bounds");
_Static_assert(PLX_Y>3*16 && (PLX_X*4U)%64==0 && (PLX_W*4U)%64==0,"draw outside console or unaligned footprint");

/* The CPU0 path masks IRQ/FIQ throughout these brief PAR transactions. */
static __attribute__((noinline)) bool
plq110_entry_page(uint64_t a, uint64_t pa, uint8_t want)
{
    if (PLX_R(CurrentEL)!=4 || PLX_R(MPIDR_EL1)!=0x80000000ULL ||
        !(PLX_R(SCTLR_EL1)&1) || (PLX_R(DAIF)&0xc0)!=0xc0) { return false; }
    uint64_t saved=PLX_R(PAR_EL1),r,w,restored;
    __asm__ volatile("at s1e1r,%3\n isb\n mrs %0,par_el1\n"
                     "at s1e1w,%3\n isb\n mrs %1,par_el1\n"
                     "msr par_el1,%4\n isb\n mrs %2,par_el1"
                     :"=&r"(r),"=&r"(w),"=&r"(restored):"r"(a),"r"(saved):"memory");
    return saved==restored && !((r|w)&1) && (a&4095)==(pa&4095) &&
        (r&PLX_MASK)==(pa&PLX_MASK) && (w&PLX_MASK)==(pa&PLX_MASK) &&
        (r>>56)==want && (w>>56)==want;
}

static bool plq110_entry_data(uint64_t a)
{
    return a>=PLX_LINK_VIRT && a-PLX_LINK_VIRT<0x180000000ULL &&
        plq110_entry_page(a, a-PLX_LINK_VIRT+PLX_RAM, 0xff);
}

/* Before the old PE progress note's first LSE, check the exact BSS word's
 * live, writable Normal-WB mapping on the actual bootstrap tables. No LSE
 * or early I/O is required for the new receipt. */
__attribute__((noinline)) bool plq110_entry_bss(void)
{
    return plq110_entry_data((uint64_t)&plq110_progress_mask);
}

__attribute__((noinline)) void plq110_entry_arm(void)
{
    if (!plq110_entry_bss() || !plq110_entry_data((uint64_t)plq110_entry_record) ||
        !plq110_entry_data((uint64_t)&plq110_entry_record[5]) || plq110_entry_record[0]!=3 ||
        (PLX_R(TTBR0_EL1)&PLX_MASK)!=plq110_entry_record[1] ||
        (PLX_R(TTBR1_EL1)&PLX_MASK)!=plq110_entry_record[2]) { return; }
    plq110_entry_record[0]=7;
}

__attribute__((noinline)) void plq110_entry_vm(uint64_t low, uint64_t high)
{
    if (!plq110_entry_data((uint64_t)plq110_entry_record) || !plq110_entry_data((uint64_t)&plq110_entry_record[5]) ||
        plq110_entry_record[0]!=7 || ((low|high)&4095) || low==high ||
        low<PLX_ARGS_PA+0x4000 || high<PLX_ARGS_PA+0x4000 || low>=0xa80000000ULL || high>=0xa80000000ULL ||
        low==plq110_entry_record[1] || high==plq110_entry_record[2] ||
        (PLX_R(TTBR0_EL1)&PLX_MASK)!=low || (PLX_R(TTBR1_EL1)&PLX_MASK)!=high) { return; }
    plq110_entry_record[3]=low; plq110_entry_record[4]=high; plq110_entry_record[0]=15;
}

/* Called on the first native ml_io_map_unmappable mapping, before text/VC
 * acquisition. Only the exact previously released GOP strip is donated.
 * The kernel's VM_WIMG_WCOMB mapping on this build must resolve to 0x44.
 * Validate both ends of each <4KiB row before the first native pixel store. */
static __attribute__((noinline)) void plq110_entry_native(void)
{
    uint8_t token[8]; uint64_t current=0;
    if (plq110_entry_record[0]!=15 || !plq110_progress_id(token) ||
        !lastVideoVirt || (lastVideoVirt&16383) || PAGE_SIZE!=16384 ||
        lastVideoMapSize!=0xd98000 || vinfo.v_physaddr!=PLX_FB || vinfo.v_baseaddr!=lastVideoVirt ||
        vinfo.v_rotate || vinfo.v_width!=1272 || vinfo.v_height!=2800 || vinfo.v_rowbytes!=PLX_STRIDE ||
        vinfo.v_depth!=32 || lastVideoVirt>(uint64_t)-1 - 0xd98000 ||
        (PLX_R(TTBR0_EL1)&PLX_MASK)!=plq110_entry_record[3] ||
        (PLX_R(TTBR1_EL1)&PLX_MASK)!=plq110_entry_record[4]) { return; }
    __builtin_memcpy(&current,token,8); if (current!=PLX_ENTRY_GRANT) { return; }
    for (unsigned y=0; y<PLX_H; y++) {
        uint64_t off=(y+PLX_Y)*PLX_STRIDE+4*PLX_X, end=off+4*PLX_W-1;
        if (!plq110_entry_page(lastVideoVirt+off, PLX_FB+off, 0x44) ||
            !plq110_entry_page(lastVideoVirt+end, PLX_FB+end, 0x44)) { return; }
    }
    for (unsigned y=0; y<PLX_H; y++) {
        volatile uint32_t *p=(volatile uint32_t *)(lastVideoVirt+(y+PLX_Y)*PLX_STRIDE+4*PLX_X);
        for (unsigned x=0; x<PLX_W; x++) {
            p[x]=(x%32<24 && x<160) ? (x<64?0xffffffU:0x68ff9eU) : 0;
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    plq110_entry_record[5]=lastVideoVirt; plq110_entry_record[0]=31;
}
