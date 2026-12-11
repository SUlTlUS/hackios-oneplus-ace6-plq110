/* Fixed no-disk CP16 loader. Only read typed globals in the owned kernel image. */
static unsigned plq_cache_ready;
static int plq_cache_tree(const uint8_t *p,uint32_t n)
{
    const uint8_t *q;
    if (n==sizeof(plq_cache_dt0)) q=plq_cache_dt0;
    else if (n==sizeof(plq_cache_dt1)) q=plq_cache_dt1;
    else return 0;
    for (uint32_t i=0;i<n;i++) {
        if ((968<=i && i<1032) || (n==sizeof(plq_cache_dt1) && 1356<=i && i<1364)) continue;
        if (p[i]!=q[i]) return 0;
    }
    return 1;
}
/* The inherited EFI return stub finishes with PAN and UAO clear. Only
 * accept an entry with those values. Read a PSTATE field only when the
 * corresponding architectural feature is implemented.
 */
static int plq_cache_protection(void)
{
    uint64_t mmfr1=READ_SYSREG(ID_AA64MMFR1_EL1),mmfr2=READ_SYSREG(ID_AA64MMFR2_EL1);
    if (((mmfr1>>20)&15) && READ_SYSREG(S3_0_C4_C2_3)) return 0; /* PAN */
    if (((mmfr2>>4)&15) && READ_SYSREG(S3_0_C4_C2_4)) return 0;  /* UAO */
    return 1;
}
static int plq_cache_cpu(void)
{
    return READ_SYSREG(CurrentEL)==4 && plq_cache_protection() && READ_SYSREG(MPIDR_EL1)==0x80000000ULL &&
           READ_SYSREG(MIDR_EL1)==0x514f0014 && READ_SYSREG(CNTFRQ_EL0)==19200000 &&
           READ_SYSREG(CNTKCTL_EL1)==0 && READ_SYSREG(CSSELR_EL1)==2 &&
           (READ_SYSREG(DAIF)&0xc0)==0xc0 && READ_SYSREG(SPSel)==1 &&
           READ_SYSREG(ID_AA64MMFR2_EL1)==0x1221011112101011ULL &&
           READ_SYSREG(ID_AA64ISAR0_EL1)==0x1221111110212120ULL &&
           READ_SYSREG(ID_AA64DFR0_EL1)==0xf010305709ULL && READ_SYSREG(CLIDR_EL1)==0x2000023;
}
#define PLQ_CACHE_U32(A) (*(const volatile uint32_t *)(uintptr_t)(A))
#define PLQ_CACHE_U64(A) (*(const volatile uint64_t *)(uintptr_t)(A))
static int plq_cache_initial(void)
{
    return PLQ_CACHE_U32(0x9031ee658ULL)==0xffffffffU &&
           PLQ_CACHE_U64(0x9031cc7c0ULL)==0 && PLQ_CACHE_U32(0x903fdfcd4ULL)==0 &&
           PLQ_CACHE_U32(0x903fdfcc0ULL)==0 && PLQ_CACHE_U64(0x903fdfcc8ULL)==0;
}
static int plq_cache_readback(void)
{
    static const uint32_t expect[12]={1,0,131072,0,65536,0,4,64,12,12582912,12582912,65536};
    const volatile uint32_t *cache=(const volatile uint32_t *)(uintptr_t)0x903fdfcd4ULL;
    __asm__ volatile("dsb sy; isb":::"memory");
    if (PLQ_CACHE_U64(0x9031cc7c0ULL)!=0xfffffff007fdfcd4ULL || PLQ_CACHE_U32(0x903fdfcc0ULL)!=0 ||
        PLQ_CACHE_U64(0x903fdfcc8ULL)!=2 || PLQ_CACHE_U32(0x9031ee658ULL)!=4 ||
        PLQ_CACHE_U32(0x9031cd120ULL)!=12 || PLQ_CACHE_U32(0x903de06d0ULL)!=256) return 0;
    for (unsigned i=0;i<12;i++) if (cache[i]!=expect[i]) return 0;
    print("PLQ110 CP16 cache L1D=%x L1I=%x L2=%x line=%x ways=%x colors=%x page_shift=%x\n",
          (uint64_t)cache[4],(uint64_t)cache[2],(uint64_t)cache[9],(uint64_t)cache[7],
          (uint64_t)cache[8],(uint64_t)PLQ_CACHE_U32(0x903de06d0ULL),(uint64_t)PLQ_CACHE_U32(0x9031cd120ULL));
    return 1;
}
