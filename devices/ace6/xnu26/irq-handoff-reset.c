/* SPDX-License-Identifier: MIT
 * PLQ110 non-returning OS test only. No C runtime, EFI, storage, timer
 * interrupt, secondary CPU, or writable hardware controller is used.
 * Board SMCCC conduit: /soc/psci, arm,psci-1.0, method "smc".
 */
#define PLQ_RESET_HZ 19200000ULL
#define PLQ_RESET_TICKS (75ULL*PLQ_RESET_HZ)
#define PLQ_RESET_STALL 131072u
volatile struct plq_reset_report {
    uint64_t magic, stage, version, features, freq, started, elapsed, attempts, result;
} plq110_reset_receipt={0x3154535251364c50ULL,0,0,0,0,0,0,0,0};

static __inline__ __attribute__((always_inline)) uint64_t
plq_psci_fixed(uint64_t id, uint64_t arg1)
{
    register uint64_t x0 __asm__("x0")=id, x1 __asm__("x1")=arg1;
    register uint64_t x2 __asm__("x2")=0, x3 __asm__("x3")=0;
    register uint64_t x4 __asm__("x4")=0, x5 __asm__("x5")=0;
    register uint64_t x6 __asm__("x6")=0, x7 __asm__("x7")=0;
    __asm__ volatile("smc #0" : "+r"(x0),"+r"(x1),"+r"(x2),"+r"(x3),
                     "+r"(x4),"+r"(x5),"+r"(x6),"+r"(x7)
                     : : "x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","cc","memory");
    return x0;
}

__attribute__((noinline,noreturn)) void
plq110_os_reset_after_display(void)
{
    __asm__ volatile("msr DAIFSet, #3\n dsb sy\n isb" ::: "memory");
    /* The user-authorized close-down is available on the boot CPU only,
     * after the paired EBS succeeded. It never calls the former loader. */
    if (loader_stub_slot[0]!=0x545352444c554e58ULL || loader_stub_slot[1] ||
        loader_stub_slot[2]!=PLQ_EBS_TOKEN || loader_stub_slot[3]!=0x18fc000000ULL ||
        (PLQ_X(MPIDR_EL1)&0xff00ffffffULL) || plq110_reset_receipt.stage) goto terminal;
    plq110_reset_receipt.stage=1;
    uint64_t frequency=PLQ_X(CNTFRQ_EL0);
    plq110_reset_receipt.freq=frequency;
    if (frequency!=PLQ_RESET_HZ) { plq110_reset_receipt.stage=0x81;goto terminal; }
    int32_t version=(int32_t)plq_psci_fixed(0x84000000,0);
    plq110_reset_receipt.version=(uint32_t)version;
    if (version<0x10000) { plq110_reset_receipt.stage=0x82;goto terminal; }
    int32_t features=(int32_t)plq_psci_fixed(0x8400000a,0x84000009);
    plq110_reset_receipt.features=(uint32_t)features;
    if (features!=0) { plq110_reset_receipt.stage=0x83;goto terminal; }
    plq110_reset_receipt.stage=2;
    __asm__ volatile("isb" ::: "memory");
    uint64_t start=PLQ_X(CNTVCT_EL0),last=start,elapsed=0;
    plq110_reset_receipt.started=start;
    uint32_t unchanged=0;
    /* CNTVCT is independent of IRQ masks. No programming of the timer.
     * The sample bounds turn a stalled or jumping counter into a recorded
     * terminal condition instead of resetting prematurely. */
    while (elapsed<PLQ_RESET_TICKS) {
        __asm__ volatile("yield\n isb" ::: "memory");
        uint64_t now=PLQ_X(CNTVCT_EL0);
        if (now-last>PLQ_RESET_HZ || (now==last && ++unchanged==PLQ_RESET_STALL)) {
            plq110_reset_receipt.stage=0x84;goto terminal;
        }
        if (now!=last) unchanged=0;
        last=now;elapsed=now-start;
    }
    plq110_reset_receipt.elapsed=elapsed;
    if (plq110_reset_receipt.attempts) goto terminal;
    plq110_reset_receipt.stage=3;plq110_reset_receipt.attempts=1;
    __asm__ volatile("dsb sy" ::: "memory");
    /* When accepted, SYSTEM_RESET does not return. If firmware returns for
     * any reason, park without retrying or selecting a different mechanism. */
    plq110_reset_receipt.result=plq_psci_fixed(0x84000009,0);
    plq110_reset_receipt.stage=4;
terminal:
    __asm__ volatile("dsb sy" ::: "memory");
    for (;;) __asm__ volatile("wfi" ::: "memory");
}
