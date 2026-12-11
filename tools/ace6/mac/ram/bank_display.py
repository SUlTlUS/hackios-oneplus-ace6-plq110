"""Compile a larger reading of the same CPU0 IRQ events in the qualified XNU rectangle."""
from pathlib import Path

import cpu_start_steps as cpu
import entry_kernel as k
import spi_static as control
import userspace_evidence as e

CONTROL=e.BUILD/'spi-steps-902n_ja2'/'mach.plq110.bsd-panel.bin'
CONTROL_SHA='08ea279b72e52a5fad25eb07eff505c423302cb55cc2f9e8eaa57d4a7b05168a'
INC='headers/plq110-bsd-screen.inc'
RESET='src/osfmk/arm64/irq-handoff-reset.c'
PREVIOUS={**control.SOURCE,RESET:cpu.FILES['irq-handoff-reset.c']}
# Each new glyph is one expanded column of a 3-by-5 character. After
# composition the original rasterizer still reads the same 24 cells.
TILE0=112

def tile(bits):
    return sum((7 if bits&(1<<(4-y)) else 0)<<(12-3*y) for y in range(5))

TEXT=r'''
/* Always delegated by the original renderer while it holds the same local
 * guard. This function receives a 24-byte stack row. It has no framebuffer
 * address, external calls, controller access or effect on event publication.
 * A 4-cell-wide character uses 3 tiles and a blank separator. */
static __attribute__((noinline)) void
plq110_bank_text(uint8_t row[24],unsigned event,unsigned detail)
{
    uint8_t s[6];unsigned n=0;
    if (event==PLQ_GIC_STOP && detail>=1 && detail<=20) {
        s[n++]='R';s[n++]='0'+detail/10;s[n++]='0'+detail%10;
    } else if (event>=PLQ_STEP_SPI_EN_BANK && event<=PLQ_STEP_R08_ESPI_ACT_ID) {
        unsigned q=event-PLQ_STEP_SPI_EN_BANK;
        if (q>=2 && q<4) {s[n++]='X';}
        s[n++]=(q&1)?'A':'E';s[n++]=' ';
        if (q>=4) {s[n++]='0'+detail/1000%10;s[n++]='0'+detail/100%10;}
        s[n++]='0'+detail/10%10;s[n++]='0'+detail%10;
    } else {return;}
    __builtin_memset(row,0,24);
    for (unsigned i=0;i<n;i++) {
        if (s[i]==' ') {continue;}
        unsigned g=plq110_letters[s[i]-32];
        for (unsigned j=0;j<3;j++) {
            unsigned col=(((g>>(14-j))&1)<<4)|(((g>>(11-j))&1)<<3)|
                (((g>>(8-j))&1)<<2)|(((g>>(5-j))&1)<<1)|((g>>(2-j))&1);
            row[4*i+j]=112+col;
        }
    }
}
'''
WAIT=r'''    /* The original failure producer masks I/F, writes ordinary kernel RAM,
     * and then calls this one existing terminal route. The signed PID1 halt
     * keeps 75 s. Only a real GIC failure gets a second qualified paint
     * and 120 s. The counter starts after the bounded paint. */
    uint64_t limit=PLQ_RESET_TICKS;
    if (plq110_irq_receipt.phase==0xff) {
        uint64_t reason=plq110_irq_receipt.reason;
        if (reason>=1 && reason<=20) {
            plq110_panel_repaint();
            limit=120ULL*PLQ_RESET_HZ;
        }
    }
'''

def transform(p,r):
    a="['f'-32]=PG(3,2,7,2,2)\n};"
    tiles=',\n '.join(f'[{TILE0+i}-32]=0x{tile(i):04x}' for i in range(32))
    p=k.once(p,a,a[:-3]+',\n '+tiles+'\n};')
    a='static __attribute__((noinline)) void plq110_panel_draw(void)'
    p=k.once(p,a,TEXT+'\n'+a)
    a='    /* An incomplete or remapped predecessor'
    p=k.once(p,a,'    if (!plq110_panel.terminal) {plq110_bank_text(line[1],event,detail);}\n'+a)
    r=k.once(r,'    plq110_reset_receipt.stage=2;',WAIT+'    plq110_reset_receipt.stage=2;')
    r=k.once(r,'while (elapsed<PLQ_RESET_TICKS)','while (elapsed<limit)')
    return {INC:p.encode(),RESET:r.encode()}

def expected(out):
    """Derive these two generated files from the previous exact source bytes."""
    out=Path(out)
    mats={f:e.read(out/f,64<<10) for f in PREVIOUS}
    for f,h in PREVIOUS.items():e.require(e.sha(mats[f])==h,'unexpected bank control source '+f)
    return transform(mats[INC].decode(),mats[RESET].decode())

def sources(out):
    """Apply only to a fresh spi_steps output. No new translation or driver object."""
    out=Path(out);entries=expected(out)
    for f,b in entries.items():(out/f).write_bytes(b)
    return [cpu.GIC]
