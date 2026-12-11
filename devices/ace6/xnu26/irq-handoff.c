/* SPDX-License-Identifier: MIT
 * Included only by the PLQ110 single-CPU, post-ExitBootServices kernel.
 * The supplier is assumed to have transferred this CPU and its normal-world
 * timer, with all other CPUs off and no agent concurrently modifying NS GIC
 * configuration. A token in the old EFI return slot is meaningful only for
 * the paired, separately inspected, non-returning loader.
 */
#define PLQ_EBS_TOKEN 0x3153424536514c50ULL
#define PLQ_BIT27 (1U << 27)
#define PLQ_ATTEMPTS 65536U
#define PLQ_X(name) __builtin_arm_rsr64(#name)
#define PLQ_W(name, value) __builtin_arm_wsr64(#name, (uint64_t)(value))
#define PLQ_CTL_RWP (1U << 31)
#define PLQ_RD_RWP (1U << 3)
enum plq_irq_reason {
    PLQ_BAD_HANDOFF=1, PLQ_CPU, PLQ_DT, PLQ_DISTRIBUTOR, PLQ_REDISTRIBUTOR,
    PLQ_LOCAL_OWNERS, PLQ_SPI_OWNERS, PLQ_ESPI_OWNERS, PLQ_CPU_INTERFACE,
    PLQ_TIMER_SOURCE, PLQ_WAKE_TIMEOUT, PLQ_DISTRIBUTOR_TIMEOUT,
    PLQ_REDISTRIBUTOR_TIMEOUT, PLQ_TIMER_READBACK, PLQ_UNOWNED_INTERRUPT,
    PLQ_UNEXPECTED_ACKNOWLEDGE, PLQ_UNOWNED_SGI, PLQ_UNOWNED_SPI,
    PLQ_CPU_OFF, PLQ_BAD_PUBLICATION
};

/* Written in ordinary kernel RAM. No firmware service is legal here. */
volatile struct plq_irq_report {
    uint64_t magic, phase, reason, detail, dctl, rctl, waker, source, timer_calls;
} plq110_irq_receipt = { 0x3156525149514c50ULL, 0, 0, 0, 0, 0, 0, 0, 0 };
extern uint64_t loader_stub_slot[4];
static uint32_t plq_ready;
/* The normal OS build may link a bounded, framebuffer-only implementation. */
__attribute__((weak,noinline)) void
plq110_irq_notice(uint32_t phase, uint32_t reason) { (void)phase; (void)reason; }
static void
plq_phase(uint32_t phase)
{
    plq110_irq_receipt.phase=phase;
    __asm__ volatile("dsb ishst" ::: "memory");
    plq110_irq_notice(phase,0);
}
__attribute__((noreturn,noinline)) static void
plq_stop(uint32_t reason, uint64_t detail)
{
    __asm__ volatile("msr DAIFSet, #3" ::: "memory");
    plq110_irq_receipt.detail=detail;
    plq110_irq_receipt.reason=reason;
    plq110_irq_receipt.phase=0xff;
    __asm__ volatile("dsb sy" ::: "memory");
    plq110_irq_notice(0xff,reason);
    /* A deliberate terminal stop for a recorded failure. No device polling,
     * further acknowledge, EFI, panic persistence or speculative recovery. */
    for (;;) { __asm__ volatile("wfi" ::: "memory"); }
}

static void
plq_wait(vm_offset_t addr, uint32_t mask, uint32_t value, uint32_t reason)
{
    for (uint32_t i=0;i<PLQ_ATTEMPTS;i++) {
        if ((gic_read32(addr)&mask)==value) return;
    }
    plq_stop(reason,gic_read32(addr));
}

static void
plq_ownership(vm_offset_t rd)
{
    /* CPU0 has no extended PPIs (measured full GICR_TYPER == 1).
     * Keep LPIs off. Reject other enabled/active PPIs and SGIs, and any
     * visible enabled/active SPI including GICv3.1's separate ESPI range.
     * Reads do not acknowledge a pending interrupt. No source is masked
     * to force a passing result. A pending, disabled foreign source stays so. */
    uint32_t rctl=gic_read32(rd);
    plq110_irq_receipt.rctl=rctl;
    if ((rctl&1) || (*(volatile uint64_t *)(rd+GICR_TYPER))!=1)
        plq_stop(PLQ_REDISTRIBUTOR,rctl);
    if ((gic_read32(rd+GICR_IGROUPR0)&PLQ_BIT27)==0 ||
        (gic_read32(rd+GICR_IGRPMODR0)&PLQ_BIT27)!=0 ||
        (gic_read32(rd+GICR_ISENABLER0)&~PLQ_BIT27)!=0 ||
         gic_read32(rd+GICR_SGI_BASE+0x300)!=0)
        plq_stop(PLQ_LOCAL_OWNERS,0);
    for (uint32_t i=1;i<32;i++) {
        const uint32_t valid=(i==31)?0x0fffffffu:0xffffffffu;
        if ((gic_read32(gicd_base+0x100+i*4) | gic_read32(gicd_base+0x300+i*4))&valid)
            plq_stop(PLQ_SPI_OWNERS,i);
    }
    /* The measured TYPER has ESPI=1 and ESPI_range=31: INTIDs 4096..5119. */
    for (uint32_t i=0;i<32;i++) {
        if (gic_read32(gicd_base+0x1200+i*4) | gic_read32(gicd_base+0x1a00+i*4))
            plq_stop(PLQ_ESPI_OWNERS,i);
    }
}

static void
plq_cpu_init(int cpu)
{
    vm_offset_t rd;
    if (loader_stub_slot[0]!=0x545352444c554e58ULL || loader_stub_slot[1] ||
        loader_stub_slot[2]!=PLQ_EBS_TOKEN || loader_stub_slot[3]!=0x18fc000000ULL)
        plq_stop(PLQ_BAD_HANDOFF,loader_stub_slot[2]);
    if (cpu!=0 || ml_get_cpu_count()!=1 || (PLQ_X(MPIDR_EL1)&0xff00ffffffULL)!=0 ||
        (PLQ_X(DAIF)&0xc0)!=0xc0) plq_stop(PLQ_CPU,cpu);
    if (!gicd_base || !gicr_base || gicr_stride!=0x40000 || gicr_size!=0x200000)
        plq_stop(PLQ_DT,gicr_stride);
    rd=gicr_base;
    if (gic_read32(gicd_base+4)!=0xf96b011fu) plq_stop(PLQ_DISTRIBUTOR,gic_read32(gicd_base+4));
    plq_wait(gicd_base,PLQ_CTL_RWP,0,PLQ_DISTRIBUTOR_TIMEOUT);
    uint32_t dctl=gic_read32(gicd_base);
    plq110_irq_receipt.dctl=dctl;
    if ((dctl&~2u)!=0xd0u) plq_stop(PLQ_DISTRIBUTOR,dctl);
    if (!(PLQ_X(ICC_SRE_EL1)&1) || PLQ_X(ICC_CTLR_EL1)!=0x88400 ||
        PLQ_X(ICC_AP1R0_EL1) || PLQ_X(ICC_IGRPEN1_EL1))
        plq_stop(PLQ_CPU_INTERFACE,PLQ_X(ICC_CTLR_EL1));
    if (PLQ_X(CNTFRQ_EL0)!=19200000) plq_stop(PLQ_TIMER_SOURCE,PLQ_X(CNTFRQ_EL0));
    plq_ownership(rd);
    plq_phase(1);
    /* Leave physical and secure timers untouched. fiq_context_init turns
     * the EL1 virtual timer back on after PE_init_cpu returns. Preserve a
     * still-future kernel comparator, disarm an expired firmware comparator
     * with an initial 1 s deadline. XNU's timer queue then programs its own. */
    plq110_irq_receipt.source=PLQ_X(CNTV_CTL_EL0);
    PLQ_W(CNTV_CTL_EL0,2); __asm__ volatile("isb" ::: "memory");
    if ((int64_t)(PLQ_X(CNTV_CVAL_EL0)-PLQ_X(CNTVCT_EL0))<=0)
        PLQ_W(CNTV_TVAL_EL0,19200000);
    __asm__ volatile("isb" ::: "memory");
    uint32_t waker=gic_read32(rd+GICR_WAKER);
    plq110_irq_receipt.waker=waker;
    if (waker&2u) gic_write32(rd+GICR_WAKER,waker&~2u);
    plq_wait(rd+GICR_WAKER,6,0,PLQ_WAKE_TIMEOUT);
    /* Disable and clear only the now-deasserted PPI27 from the old owner. */
    gic_write32(rd+GICR_ICENABLER0,PLQ_BIT27);
    plq_wait(rd,PLQ_RD_RWP,0,PLQ_REDISTRIBUTOR_TIMEOUT);
    gic_write32(rd+GICR_ICPENDR0,PLQ_BIT27);
    plq_wait(rd+GICR_SGI_BASE+0x200,PLQ_BIT27,0,PLQ_TIMER_READBACK);
    plq_phase(2);
    *(volatile uint8_t *)(rd+GICR_IPRIORITYR(27))=0xa0;
    if (*(volatile uint8_t *)(rd+GICR_IPRIORITYR(27))!=0xa0) plq_stop(PLQ_TIMER_READBACK,1);
    gicr_cpu_base[0]=rd;
    ml_install_interrupt_handler(NULL,0,NULL,gic_irq_handler,NULL);
    gic_write32(rd+GICR_ISENABLER0,PLQ_BIT27);
    plq_wait(rd+GICR_ISENABLER0,PLQ_BIT27,PLQ_BIT27,PLQ_TIMER_READBACK);
    /* All normal-world SPIs/ESPIs and unrelated CPU interrupts remain
     * disabled, LPIs are off. No group, affinity, SPI enable or route writes. */
    plq_ownership(rd);
    if (dctl!=0xd2u) gic_write32(gicd_base,dctl|2);
    plq_wait(gicd_base,PLQ_CTL_RWP|2,2,PLQ_DISTRIBUTOR_TIMEOUT);
    if (gic_read32(gicd_base)!=0xd2u) plq_stop(PLQ_DISTRIBUTOR,gic_read32(gicd_base));
    /* Combined priority drop/deactivation required. Do not modify AP1R or
     * priority grouping, and do not touch Group0. */
    PLQ_W(ICC_PMR_EL1,0xf8);
    __asm__ volatile("dsb sy\n isb" ::: "memory");
    if (PLQ_X(ICC_PMR_EL1)!=0xf8) plq_stop(PLQ_CPU_INTERFACE,PLQ_X(ICC_PMR_EL1));
    plq_ready=1;
    PLQ_W(ICC_IGRPEN1_EL1,1); __asm__ volatile("isb" ::: "memory");
    if (!(PLQ_X(ICC_IGRPEN1_EL1)&1)) plq_stop(PLQ_CPU_INTERFACE,3);
    plq_phase(3);
}

static void
plq_timer_irq(void)
{
    if (!plq_ready) plq_stop(PLQ_BAD_PUBLICATION,0);
    uint32_t highest=(uint32_t)PLQ_X(ICC_HPPIR1_EL1)&0xffffff;
    if (highest>=1020 && highest<=1023) return;
    if (highest!=27) plq_stop(PLQ_UNOWNED_INTERRUPT,highest);
    uint64_t iar=PLQ_X(ICC_IAR1_EL1);
    uint32_t id=(uint32_t)iar&0xffffff;
    if (id>=1020 && id<=1023) return;
    /* With the exclusive-domain precondition nobody can enable another
     * source between HPPIR and IAR. Treat a contrary observed ID as a
     * contract breach and never mask, deactivate or dispatch a foreign line. */
    if (id!=27) plq_stop(PLQ_UNEXPECTED_ACKNOWLEDGE,id);
    if (!plq110_irq_receipt.timer_calls) plq_phase(4);
    gic_active_iar[0]=iar|GIC_IAR_TAKEN;
    getCpuDatap()->cpu_decrementer=-1;
    rtclock_intr(TRUE);
    PLQ_W(ICC_EOIR1_EL1,iar); __asm__ volatile("isb" ::: "memory");
    gic_active_iar[0]=0;
    if (++plq110_irq_receipt.timer_calls==1) plq_phase(5);
}
