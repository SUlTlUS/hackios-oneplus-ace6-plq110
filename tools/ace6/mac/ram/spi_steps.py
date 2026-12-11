"""Instrument only the inherited CPU0 SPI/ESPI registers and the verified native panel."""
from pathlib import Path

import cpu_start_steps as cpu
import entry_kernel as k
import ownership_steps as own
import ownership_static as oscan
import userspace_evidence as e

LABELS = ['SPI EN BANK','SPI ACT BANK','ESPI EN BANK','ESPI ACT BANK',
          'R07 SPI EN ID','R07 SPI ACT ID','R08 ESPI EN ID','R08 ESPI ACT ID']
EVENT0 = own.EVENT0 + len(own.LABELS)
CONTROL = e.BUILD/'owner-steps-fyrmdn4u'/'mach.plq110.bsd-panel.bin'
CONTROL_SHA = 'b441a626306ad70811e6360d6ef1d1c923647f61faa69bb070eb01e026558d0f'
HELPER = '''
/* The normal path reads each register once. The first visible, valid bit
 * rejects immediately. A nonzero enable never requires an active read.
 * No register, priority, group, pending state, or affinity is modified. */
_Static_assert(PLQ_STEP_R07_SPI_EN_ID==PLQ_STEP_SPI_EN_BANK+4 &&
               PLQ_STEP_R07_SPI_ACT_ID==PLQ_STEP_SPI_ACT_BANK+4 &&
               PLQ_STEP_R08_ESPI_EN_ID==PLQ_STEP_ESPI_EN_BANK+4 &&
               PLQ_STEP_R08_ESPI_ACT_ID==PLQ_STEP_ESPI_ACT_BANK+4, "SPI panel enumeration");
static __attribute__((noinline)) void
plq_spi_read(vm_offset_t address, unsigned event, uint32_t bank, uint32_t valid)
{
    plq110_panel_event(event,bank);
    uint32_t set=gic_read32(address)&valid;
    if (set) {
        uint32_t bit=(uint32_t)__builtin_ctz(set);
        bool ext=event>=PLQ_STEP_ESPI_EN_BANK;
        uint32_t intid=(ext?4096u:0u)|(bank<<5)|bit;
        plq110_panel_event(event+4,intid);
        plq_owner_reject(ext?PLQ_ESPI_OWNERS:PLQ_SPI_OWNERS,bank);
    }
}
'''
FILTER = '''
    if (((event==PLQ_STEP_SPI_EN_BANK || event==PLQ_STEP_SPI_ACT_BANK) && (!value || value>31)) ||
        ((event==PLQ_STEP_ESPI_EN_BANK || event==PLQ_STEP_ESPI_ACT_BANK) && value>31) ||
        ((event==PLQ_STEP_R07_SPI_EN_ID || event==PLQ_STEP_R07_SPI_ACT_ID) && (value<32 || value>1019)) ||
        ((event==PLQ_STEP_R08_ESPI_EN_ID || event==PLQ_STEP_R08_ESPI_ACT_ID) && (value<4096 || value>5119))) {return;}
'''
FORMAT = '''
        if (event>=PLQ_STEP_SPI_EN_BANK && event<=PLQ_STEP_R08_ESPI_ACT_ID) {
            const unsigned width=event<PLQ_STEP_R07_SPI_EN_ID?2:4;
            if (len+1+width<=24) {
                line[1][len++]=' ';
                unsigned v=detail;
                for (unsigned j=width; j>0; --j) {line[1][len+j-1]='0'+v%10;v/=10;}
            }
            if (event>=PLQ_STEP_R07_SPI_EN_ID) {color=0xff765e;}
        } else '''
DELTA = '''
    /* An incomplete or remapped predecessor cannot authorize a partial
     * repaint. Query labels are always amber. Terminal/failure rows always
     * use the full original frame. Every row actually written goes through
     * the unmodified pair of native translation/permission checks. */
    bool bank=!plq110_panel.terminal && !plq110_panel.fatal &&
        event>=PLQ_STEP_SPI_EN_BANK && event<=PLQ_STEP_ESPI_ACT_BANK;
    bool delta=bank && plq110_panel.spi_base==base && plq110_panel.completed_generation &&
        plq110_panel.completed_generation==generation-1;
    uint32_t changed=0;
    if (delta) {for (unsigned j=0;j<24;j++) {
        if (plq110_panel.spi_text[j]!=line[1][j]) {changed|=1u<<j;}
    }}
'''

def sources(out):
    """Decorate one newly generated ownership_steps output. Leave all previous artifacts intact."""
    from bsd_panel import HEADER, INC
    out=Path(out);h=out/'headers'/HEADER;p=out/'headers'/INC;g=out/'src'/cpu.GIC.parent/'irq-handoff.c'
    items=[(f,e.read(f,64<<10)) for f in (h,p,g)]
    for f,b in items:
        e.require(e.sha(b)==oscan.SRC[f.relative_to(out).as_posix()],'unverified prior SPI/ownership source')
    hs,ps,c=(b.decode() for _,b in items)
    old=cpu.en(own.LABELS[-1]);last=cpu.en(LABELS[-1])
    e.require(EVENT0+len(LABELS)<=64,'panel event set too large')
    hs=k.once(hs,old+'\n};',old+',\n    '+', '.join(map(cpu.en,LABELS))+'\n};')
    ps=k.once(ps,'"'+own.LABELS[-1]+'"};', '"'+own.LABELS[-1]+'",\n    '+','.join('"'+n+'"' for n in LABELS)+'};')
    e.require(ps.count('event>'+old)==2,'unexpected event bounds')
    ps=ps.replace('event>'+old,'event>'+last)
    ps=k.once(ps,'    uint8_t run[8];','    uint8_t run[8];\n    uint64_t spi_base;\n    uint8_t spi_text[24];')
    ps=k.once(ps,'uint64_t before;\n    if (event<PLQ_IRQ_IN', 'uint64_t before;\n'+FILTER+'    if (event<PLQ_IRQ_IN')
    ps=k.once(ps,'if (event==PLQ_GIC_STOP || event==PLQ_STEP_OWN_MAP_FAILED) {plq110_panel.fatal=1;}',
              'if (event==PLQ_GIC_STOP || event==PLQ_STEP_OWN_MAP_FAILED || event>=PLQ_STEP_R07_SPI_EN_ID) {plq110_panel.fatal=1;}')
    ps=k.once(ps,'        if (event==PLQ_STEP_OWN_MAP_FAILED) {color=0xff765e;}',FORMAT+'if (event==PLQ_STEP_OWN_MAP_FAILED) {color=0xff765e;}')
    ps=k.once(ps,'    plq110_panel_leave(before);\n    /* First pass',DELTA+'    plq110_panel_leave(before);\n    /* First pass')
    ps=k.once(ps,'for (unsigned y=0; y<PANEL_H; y++) {\n        if (!plq110_panel_enter',
              'for (unsigned y=delta?32:0; y<PANEL_H; y++) {\n        if (!plq110_panel_enter')
    ps=k.once(ps,'                unsigned ch=line[y/32][x/10],','                if (delta && !(changed & (1u<<(x/10)))) {continue;}\n                unsigned ch=line[y/32][x/10],')
    ps=k.once(ps,'if (y==PANEL_H-1) {plq110_panel.completed_generation=generation;plq110_panel.paints++;}',
              'if (y==PANEL_H-1) {\n                plq110_panel.spi_base=bank?base:0;\n                if (bank) {__builtin_memcpy(plq110_panel.spi_text,line[1],24);}\n                plq110_panel.completed_generation=generation;plq110_panel.paints++;\n            }')
    ps=k.once(ps,'__builtin_memcpy(plq110_panel.run,token,8);plq110_panel.ever_mapped=1;',
              'plq110_panel.spi_base=0;__builtin_memcpy(plq110_panel.run,token,8);plq110_panel.ever_mapped=1;')
    anchor='static void\nplq_ownership(vm_offset_t rd)'
    c=k.once(c,anchor,HELPER+'\n'+anchor)
    c=k.once(c,'if ((gic_read32(gicd_base+0x100+i*4) | gic_read32(gicd_base+0x300+i*4))&valid)\n            plq_owner_reject(PLQ_SPI_OWNERS,i);',
             'plq_spi_read(gicd_base+0x100+i*4,PLQ_STEP_SPI_EN_BANK,i,valid);\n        plq_spi_read(gicd_base+0x300+i*4,PLQ_STEP_SPI_ACT_BANK,i,valid);')
    c=k.once(c,'if (gic_read32(gicd_base+0x1200+i*4) | gic_read32(gicd_base+0x1a00+i*4))\n            plq_owner_reject(PLQ_ESPI_OWNERS,i);',
             'plq_spi_read(gicd_base+0x1200+i*4,PLQ_STEP_ESPI_EN_BANK,i,0xffffffffu);\n        plq_spi_read(gicd_base+0x1a00+i*4,PLQ_STEP_ESPI_ACT_BANK,i,0xffffffffu);')
    h.write_text(hs);p.write_text(ps);g.write_text(c)
    return [cpu.GIC]
