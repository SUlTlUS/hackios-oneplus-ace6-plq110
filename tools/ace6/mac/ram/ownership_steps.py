"""Expand the fixed CPU0 ownership check with read-only translations and native panel reports."""
from pathlib import Path

import cpu_start_steps as cpu
import entry_kernel as k
import userspace_evidence as e

LABELS = ['OWN MAP CHECK', 'OWN MAP FAILED', 'RD CTLR', 'RD TYPER', 'LOCAL GROUP',
          'LOCAL MODIFIER', 'LOCAL ENABLE', 'LOCAL ACTIVE', 'SPI BANKS', 'ESPI BANKS', 'OWNERS OK']
PINS = ('3f755412715bd47ccb25ae06b490a5ed7e9ff96c431e82741634e09918adf745',
        'bdac3921b06d989963c073bc1c6577688fcf2f6257def16e3c24b78f06eb469a',
        'f942f4c4dbefaf3e9d1bd2ed96f93d7810ac418fe58d691505d324b851f87e91')
CONTROL = e.BUILD / 'cpu-steps-heo29nyn' / 'mach.plq110.bsd-panel.bin'
CONTROL_SHA = '3508af9e52d14cc44bd372c80f56655483402c69709463ef01f1c88ecaa4ceb0'
EVENT0 = 16 + len(cpu.LABELS) + 1

HELPERS = r'''
/* These four 4 KiB subranges contain ALL original reads below. Stage 1
 * translations issue no register-bank read. The fixed kernel uses 16 KiB
 * leaves and MAIR index 3 (0x00, Device-nGnRnE) for this early ml_io_map.
 * Every fault result and attribute mismatch restores the original PAR first. */
static __attribute__((noinline)) bool
plq_owner_page(vm_offset_t va, uint64_t expected)
{
    uint64_t saved, trans, restored;
    __asm__ volatile("mrs %0,PAR_EL1\n at s1e1r,%3\n isb\n mrs %1,PAR_EL1\n"
                     "msr PAR_EL1,%0\n isb\n mrs %2,PAR_EL1"
                     : "=&r"(saved), "=&r"(trans), "=&r"(restored) : "r"(va) : "memory");
    return saved==restored && !(trans & 0xff00000000000001ULL) &&
           (trans & 0x0000fffffffff000ULL)==expected;
}

static __attribute__((noinline)) void
plq_owner_maps(vm_offset_t rd, vm_offset_t d)
{
    plq110_panel_event(PLQ_STEP_OWN_MAP_CHECK,0);
    if (rd && d && !((rd|d)&0x3fffULL) && rd<=~0ULL-0x10fffULL && d<=~0ULL-0x1fffULL &&
        PLQ_X(CurrentEL)==4 && (PLQ_X(MPIDR_EL1)==0x80000000ULL) &&
        (PLQ_X(DAIF)&0xc0)==0xc0 && (PLQ_X(SCTLR_EL1)&1) &&
        plq_owner_page(d,0x16000000ULL) && plq_owner_page(rd,0x16080000ULL) &&
        plq_owner_page(rd+0x10000,0x16090000ULL) && plq_owner_page(d+0x1000,0x16001000ULL))
        return;
    /* This fatal screen remains sticky while the original reset path runs. */
    plq110_panel_event(PLQ_STEP_OWN_MAP_FAILED,0);
    plq_stop(PLQ_DT,0);
}

static __attribute__((noinline)) uint32_t
plq_owner_read32(vm_offset_t address, unsigned event)
{
    plq110_panel_event(event,0);
    return gic_read32(address);
}

static __attribute__((noinline)) uint64_t
plq_owner_read64(vm_offset_t address)
{
    plq110_panel_event(PLQ_STEP_RD_TYPER,0);
    return *(volatile uint64_t *)address;
}

static __attribute__((noreturn,noinline)) void
plq_owner_reject(uint32_t reason, uint64_t detail)
{
    /* Only existing reasons 5..8 reach this helper, including the bank index.
     * Publish the same sticky Rxx directly even if later diagnostic code fails. */
    plq110_panel_event(PLQ_GIC_STOP,reason);
    plq_stop(reason,detail);
}
'''

def sources(out):
    """Apply only to newly generated copies from cpu_start_steps.sources(out)."""
    from bsd_panel import HEADER, INC
    out=Path(out)
    h, panel, irq=(out/'headers'/HEADER, out/'headers'/INC, out/'src'/cpu.GIC.parent/'irq-handoff.c')
    data=[e.read(f,64<<10) for f in (h,panel,irq)]
    e.require(tuple(map(e.sha,data))==PINS,'unreviewed CPU panel or ownership input')
    hs,ps,c=(b.decode() for b in data)
    old=cpu.en(cpu.LABELS[-1]); last=cpu.en(LABELS[-1])
    hs=k.once(hs,old+'\n};',old+',\n    '+', '.join(map(cpu.en,LABELS))+'\n};')
    ps=k.once(ps,'"'+cpu.LABELS[-1]+'"};', '"'+cpu.LABELS[-1]+'",\n    '+','.join('"'+x+'"' for x in LABELS)+'};')
    e.require(ps.count('event>'+old)==2 and EVENT0+len(LABELS)<=64,'invalid panel ranges')
    ps=ps.replace('event>'+old,'event>'+last)
    ps=k.once(ps,'if (event==PLQ_GIC_STOP) {plq110_panel.fatal=1;}',
              'if (event==PLQ_GIC_STOP || event==PLQ_STEP_OWN_MAP_FAILED) {plq110_panel.fatal=1;}')
    ps=k.once(ps,'if (event==PLQ_GIC_STOP && detail>=1', 'if (event==PLQ_STEP_OWN_MAP_FAILED) {color=0xff765e;}\n        else if (event==PLQ_GIC_STOP && detail>=1')
    a=c.index('static void\nplq_ownership('); b=c.index('static void\nplq_cpu_init(',a)
    body=c[a:b]
    original_reads=[('rd','RD CTLR'),('rd+GICR_IGROUPR0','LOCAL GROUP'),('rd+GICR_IGRPMODR0','LOCAL MODIFIER'),
                    ('rd+GICR_ISENABLER0','LOCAL ENABLE'),('rd+GICR_SGI_BASE+0x300','LOCAL ACTIVE')]
    for addr,label in original_reads:
        body=k.once(body,'gic_read32('+addr+')','plq_owner_read32('+addr+','+cpu.en(label)+')')
    body=k.once(body,'    uint32_t rctl=', '    plq_owner_maps(rd,gicd_base);\n    uint32_t rctl=')
    body=k.once(body,'(*(volatile uint64_t *)(rd+GICR_TYPER))','plq_owner_read64(rd+GICR_TYPER)')
    e.require(body.count('plq_stop(')==4,'wrong original refusal count')
    body=body.replace('plq_stop(','plq_owner_reject(')
    for line,label in [('for (uint32_t i=1;i<32;i++)','SPI BANKS'),('for (uint32_t i=0;i<32;i++)','ESPI BANKS')]:
        body=k.once(body,'    '+line,'    plq110_panel_event('+cpu.en(label)+',0);\n    '+line)
    e.require(body.endswith('    }\n}\n\n'),'wrong ownership completion')
    body=body[:-3]+'    plq110_panel_event(PLQ_STEP_OWNERS_OK,0);\n}\n\n'
    h.write_text(hs);panel.write_text(ps);irq.write_text(c[:a]+HELPERS+'\n'+body+c[b:])
    return [cpu.GIC]
