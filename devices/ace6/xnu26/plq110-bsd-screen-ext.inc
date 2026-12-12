/* A WCOMB framebuffer aperture belongs to the first, verified XNU native
 * mapping. No EFI/console/physical alias is used. All writers run on CPU0.
 * Revoke before normal unmap and accept a replacement only at XNU's actual
 * creation of a new mapping of this framebuffer. The empty bootstrap TTBR0
 * is not expected when an actual userspace thread makes its first syscall. */
#include <machine/machine_routines.h>
#include "plq110-bsd-screen.h"

static struct {
    uint64_t base, bits, generation, completed_generation;
    uint32_t latest, detail, terminal, fatal, busy, ever_mapped, paints;
    uint8_t run[8];
    uint64_t spi_base;
    uint8_t spi_text[24];
} plq110_panel __attribute__((used));

/* Three columns by five rows, 9x25 visible pixels per 10x32 cell. */
#define PG(a,b,c,d,e) (((a)<<12)|((b)<<9)|((c)<<6)|((d)<<3)|(e))
static const uint16_t plq110_letters[] = {
 ['0'-32]=PG(7,5,5,5,7), ['1'-32]=PG(2,6,2,2,7), ['2'-32]=PG(7,1,7,4,7), ['3'-32]=PG(7,1,7,1,7),
 ['4'-32]=PG(5,5,7,1,1), ['5'-32]=PG(7,4,7,1,7), ['6'-32]=PG(7,4,7,5,7), ['7'-32]=PG(7,1,2,2,2),
 ['8'-32]=PG(7,5,7,5,7), ['9'-32]=PG(7,5,7,1,7), ['A'-32]=PG(2,5,7,5,5), ['B'-32]=PG(6,5,6,5,6),
 ['C'-32]=PG(7,4,4,4,7), ['D'-32]=PG(6,5,5,5,6), ['E'-32]=PG(7,4,6,4,7), ['F'-32]=PG(7,4,6,4,4),
 ['G'-32]=PG(7,4,5,5,7), ['H'-32]=PG(5,5,7,5,5), ['I'-32]=PG(7,2,2,2,7), ['J'-32]=PG(3,1,1,5,2),
 ['K'-32]=PG(5,5,6,5,5), ['L'-32]=PG(4,4,4,4,7), ['M'-32]=PG(5,7,7,5,5), ['N'-32]=PG(5,7,7,7,5),
 ['O'-32]=PG(2,5,5,5,2), ['P'-32]=PG(7,5,7,4,4), ['Q'-32]=PG(2,5,5,7,3), ['R'-32]=PG(6,5,6,5,5),
 ['S'-32]=PG(3,4,2,1,6), ['T'-32]=PG(7,2,2,2,2), ['U'-32]=PG(5,5,5,5,7), ['V'-32]=PG(5,5,5,5,2),
 ['W'-32]=PG(5,5,7,7,5), ['X'-32]=PG(5,5,2,5,5), ['Y'-32]=PG(5,5,2,2,2), ['Z'-32]=PG(7,1,2,4,7),
 ['a'-32]=PG(0,3,1,7,7), ['b'-32]=PG(4,4,6,5,6), ['c'-32]=PG(0,0,7,4,7), ['d'-32]=PG(1,1,3,5,3),
 ['e'-32]=PG(0,2,5,6,3), ['f'-32]=PG(3,2,7,2,2),
 [112-32]=0x0000,
 [113-32]=0x0007,
 [114-32]=0x0038,
 [115-32]=0x003f,
 [116-32]=0x01c0,
 [117-32]=0x01c7,
 [118-32]=0x01f8,
 [119-32]=0x01ff,
 [120-32]=0x0e00,
 [121-32]=0x0e07,
 [122-32]=0x0e38,
 [123-32]=0x0e3f,
 [124-32]=0x0fc0,
 [125-32]=0x0fc7,
 [126-32]=0x0ff8,
 [127-32]=0x0fff,
 [128-32]=0x7000,
 [129-32]=0x7007,
 [130-32]=0x7038,
 [131-32]=0x703f,
 [132-32]=0x71c0,
 [133-32]=0x71c7,
 [134-32]=0x71f8,
 [135-32]=0x71ff,
 [136-32]=0x7e00,
 [137-32]=0x7e07,
 [138-32]=0x7e38,
 [139-32]=0x7e3f,
 [140-32]=0x7fc0,
 [141-32]=0x7fc7,
 [142-32]=0x7ff8,
 [143-32]=0x7fff
};
#undef PG
enum { PANEL_X=152, PANEL_Y=844, PANEL_W=240, PANEL_H=64 };
_Static_assert(PANEL_X>=144 && PANEL_X+PANEL_W<=400 && PANEL_Y>=832 && PANEL_Y+PANEL_H<=912,"outside full fresh GOP grant");
_Static_assert(PANEL_X<=PLX_X && PANEL_X+PANEL_W>=PLX_X+PLX_W && PANEL_Y<=PLX_Y && PANEL_Y+PANEL_H>=PLX_Y+PLX_H,"must clear previous strip");
_Static_assert(PANEL_Y>3*16 && PANEL_W==24*10 && PANEL_H==2*32 && 4*PANEL_W<4096,"pixel footprint");
_Static_assert(sizeof("APFS MD0 PID1 EL0 OPEN")-1<=24 && sizeof("PLQ110 ")-1+16<=24,"truncated identity");

/* The boot, GIC and syscall paths need not agree on I/F. Only these two
 * local mask bits are touched. No GIC state, A/D mask, scheduler call, wait,
 * CPU timer, or callback is involved. Every successful or refused attempt
 * restores exactly the incoming pair. CPU0 is the only authorized CPU. */
static __attribute__((noinline)) void plq110_panel_restore(uint64_t before)
{
    switch (before) {
    case 0: __asm__ volatile("msr daifclr,#3\n isb":::"memory"); return;
    case 0x40: __asm__ volatile("msr daifclr,#2\n isb":::"memory"); return;
    case 0x80: __asm__ volatile("msr daifclr,#1\n isb":::"memory"); return;
    default: return; /* 0xc0: both were already masked. */
    }
}
static __attribute__((noinline)) bool plq110_panel_enter(uint64_t *before)
{
    if (PLX_R(CurrentEL)!=4 || PLX_R(MPIDR_EL1)!=0x80000000ULL || !(PLX_R(SCTLR_EL1)&1) ||
        plq110_entry_record[0]!=31) {return false;}
    *before=PLX_R(DAIF)&0xc0;
    __asm__ volatile("msr daifset,#3\n isb":::"memory");
    if ((PLX_R(DAIF)&0xc0)!=0xc0 || __atomic_exchange_n(&plq110_panel.busy,1,__ATOMIC_ACQUIRE)) {
        plq110_panel_restore(*before); return false;
    }
    return true;
}
static void plq110_panel_leave(uint64_t before)
{
    __atomic_store_n(&plq110_panel.busy,0,__ATOMIC_RELEASE);plq110_panel_restore(before);
}

static __attribute__((noinline)) bool plq110_panel_geometry(uint64_t base)
{
    return base && !(base&16383) && PAGE_SIZE==16384 && base<=(uint64_t)-1-0xd98000 &&
        base==lastVideoVirt && base==vinfo.v_baseaddr && lastVideoMapSize==0xd98000 &&
        vinfo.v_physaddr==PLX_FB && !vinfo.v_rotate && vinfo.v_width==1272 && vinfo.v_height==2800 &&
        vinfo.v_depth==32 && vinfo.v_rowbytes==PLX_STRIDE && (PLX_R(TTBR1_EL1)&PLX_MASK)==plq110_entry_record[4];
}
static __attribute__((noinline)) bool plq110_panel_row(uint64_t base,unsigned y)
{
    if (y>=PANEL_H) {return false;}
    uint64_t a=(PANEL_Y+y)*PLX_STRIDE+PANEL_X*4, b=a+PANEL_W*4-1;
    return plq110_entry_page(base+a,PLX_FB+a,0x44) && plq110_entry_page(base+b,PLX_FB+b,0x44);
}
static __attribute__((noinline)) bool plq110_panel_pages(uint64_t base)
{
    if (!plq110_panel_geometry(base)) {return false;}
    for (unsigned y=0; y<PANEL_H; y++) {if (!plq110_panel_row(base,y)) {return false;}}
    return true;
}
static const char *const plq110_event_text[]={"","IRQ INIT","IRQ RETURN","GIC READY","BOOT THREAD","BSD INIT",
    "FIND ROOT","FIND KR ","MD0 SELECTED","MOUNT ROOT","MOUNT ERR ","VFS RETURNED OK",
    "VNODE ERR ","APFS MD0 READ ONLY","LAUNCH SBIN LAUNCHD","EXEC ERR ","GIC STOP R",
    "CPU DEBUG","CPU TOPOLOGY","CPU MAP","CPU TIMEBASE","CPU KPERF","CPU IRQ SETUP","GIC TREE","GIC DIST MAP","GIC REDIST MAP","GIC READBACK","GIC OWNERS","GIC TIMER","GIC WAKE","GIC HANDLER","CPU FIQ","MACH START","VM BOOTSTRAP","VM READY","MACH INIT",
    "OWN MAP CHECK","OWN MAP FAILED","RD CTLR","RD TYPER","LOCAL GROUP","LOCAL MODIFIER","LOCAL ENABLE","LOCAL ACTIVE","SPI BANKS","ESPI BANKS","OWNERS OK",
    "SPI EN BANK","SPI ACT BANK","ESPI EN BANK","ESPI ACT BANK","R07 SPI EN ID","R07 SPI ACT ID","R08 ESPI EN ID","R08 ESPI ACT ID"};
static const char plq110_digits[]="0123456789abcdef";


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


/* Codes 0..3 are red, green, blue and yellow, in that order. The first
 * four cells supply the live camera reference. The exact eight bytes
 * already accepted by the two panel identity checks are encoded left to
 * right. No host-endian integer conversion and no external device read. */
static const uint32_t plq110_proof_ink[4]={0xb01820,0x109030,0x204ab8,0xa88410};
static __attribute__((noinline)) void
plq110_proof_symbols(uint8_t band[40],const uint8_t id[8])
{
    uint8_t crc=0;
    band[0]=0;band[1]=1;band[2]=2;band[3]=3;
#pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
    for (unsigned i=0;i<8;i++) {
        unsigned b=id[i];
        band[4+i*4]=b>>6;band[5+i*4]=(b>>4)&3;
        band[6+i*4]=(b>>2)&3;band[7+i*4]=b&3;
        crc^=b;
#pragma clang loop unroll(disable) vectorize(disable) interleave(disable)
        for (unsigned j=0;j<8;j++) {crc=(uint8_t)((crc<<1)^((crc&0x80)?7:0));}
    }
    band[36]=crc>>6;band[37]=(crc>>4)&3;band[38]=(crc>>2)&3;band[39]=crc&3;
}
_Static_assert(40*6==PANEL_W && PANEL_H==64,"terminal bands exceed their native frame");

static __attribute__((noinline)) void plq110_panel_draw(void)
{
    uint64_t before;if (!plq110_panel_enter(&before)) {return;}
    const uint64_t base=plq110_panel.base, generation=plq110_panel.generation;
    if ((!plq110_panel.latest && !plq110_panel.terminal) || !plq110_panel_geometry(base)) {plq110_panel_leave(before);return;}
    const bool terminal=plq110_panel.terminal!=0;
    uint8_t band[40];
    if (terminal) {plq110_proof_symbols(band,plq110_panel.run);}
    uint8_t line[2][24]={{0}}; __builtin_memcpy(line[0],"PLQ110 ",7);
    for (unsigned i=0;i<8;i++) {
        unsigned c=plq110_panel.run[i]; line[0][7+i*2]=plq110_digits[c>>4]; line[0][8+i*2]=plq110_digits[c&15];
    }
    uint32_t event=plq110_panel.latest, detail=plq110_panel.detail;
    uint32_t color=0xffd060;const char *msg;
    if (plq110_panel.terminal) {msg="APFS MD0 PID1 EL0 OPEN";color=0x68ff9e;}
    else if (event==PLQ_EXEC_RETURN && detail==0) {msg="EXEC ACCEPTED";}
    else {if (event<PLQ_IRQ_IN || event>PLQ_STEP_R08_ESPI_ACT_ID) {plq110_panel_leave(before);return;} msg=plq110_event_text[event];}
    unsigned len=0;while (len<24 && msg[len]) {line[1][len]=msg[len];len++;}
    if (!plq110_panel.terminal) {

        if (event>=PLQ_STEP_SPI_EN_BANK && event<=PLQ_STEP_R08_ESPI_ACT_ID) {
            const unsigned width=event<PLQ_STEP_R07_SPI_EN_ID?2:4;
            if (len+1+width<=24) {
                line[1][len++]=' ';
                unsigned v=detail;
                for (unsigned j=width; j>0; --j) {line[1][len+j-1]='0'+v%10;v/=10;}
            }
            if (event>=PLQ_STEP_R07_SPI_EN_ID) {color=0xff765e;}
        } else if (event==PLQ_STEP_OWN_MAP_FAILED) {color=0xff765e;}
        else if (event==PLQ_GIC_STOP && detail>=1 && detail<=20 && len+2<=24) {
            line[1][len++]='0'+detail/10;line[1][len]='0'+detail%10;color=0xff765e;
        } else if ((event==PLQ_FIND_RETURN || event==PLQ_MOUNT_ERR || event==PLQ_ROOT_ERR || (event==PLQ_EXEC_RETURN && detail)) && len+8<=24) {
            for (unsigned i=0;i<8;i++) {line[1][len+i]=plq110_digits[(detail>>(28-4*i))&15];}
            if (detail) {color=0xff765e;}
        }
    }

    if (!plq110_panel.terminal) {plq110_bank_text(line[1],event,detail);}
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
    plq110_panel_leave(before);
    /* First pass authorizes the complete frame. A later stage may supersede us
     * between rows. Before every write, recheck epoch, VA, roots, geometry,
     * both row endpoints and live R/W permissions under the local I/F guard.
     * A genuine IRQ STOP can supersede a normal-thread paint between rows. */
    for (unsigned pass=0; pass<2; pass++) { for (unsigned y=delta?32:0; y<PANEL_H; y++) {
        if (!plq110_panel_enter(&before)) {return;}
        if (plq110_panel.generation!=generation || plq110_panel.base!=base ||
            !plq110_panel_geometry(base) || !plq110_panel_row(base,y)) {plq110_panel_leave(before);return;}
        if (pass) {
            volatile uint32_t *p=(volatile uint32_t *)(base+(PANEL_Y+y)*PLX_STRIDE+4*PANEL_X);
            unsigned scan=y%32;
            bool stripe=terminal && (scan<3 || scan>=28);
            for (unsigned x=0;x<PANEL_W;x++) {
                if (delta && !(changed & (1u<<(x/10)))) {continue;}
                unsigned ch=line[y/32][x/10], col=x%10; uint32_t pixel=0;
                if (stripe) {
                    if (x%6<5) {pixel=plq110_proof_ink[band[x/6]&3];}
                } else if (scan>=3 && scan<28 && col<9 && ch>=32 && ch<32+sizeof(plq110_letters)/sizeof(plq110_letters[0]) &&
                    (plq110_letters[ch-32] & ((4U>>(col/3))<<(12-3*((scan-3)/5))))) {pixel=y<32?(terminal?0x008890:0xffffff):color;}
                p[x]=pixel;
            }
            __asm__ volatile("dsb sy":::"memory");
            if (y==PANEL_H-1) {
                plq110_panel.spi_base=bank?base:0;
                if (bank) {__builtin_memcpy(plq110_panel.spi_text,line[1],24);}
                plq110_panel.completed_generation=generation;plq110_panel.paints++;
            }
        }
        plq110_panel_leave(before);
    }}
}

/* Called only at the normal VC map/remove sites. Nothing reserves a VA or
 * reinstates an old alias. With an unproven mapping later events remain in RAM. */
static __attribute__((noinline)) void plq110_panel_revoke(void)
{
    __atomic_store_n(&plq110_panel.base,0,__ATOMIC_RELEASE);
}
static __attribute__((noinline)) void plq110_panel_attach(void)
{
    uint8_t token[8];uint64_t match=0;uint64_t before;
    if (plq110_entry_record[0]!=31 || !plq110_progress_id(token)) {return;}
    __builtin_memcpy(&match,token,8);
    if (match!=PLX_ENTRY_GRANT || !plq110_panel_enter(&before)) {return;}
    bool draw=false;
    if ((plq110_panel.ever_mapped || lastVideoVirt==plq110_entry_record[5]) && plq110_panel_pages(lastVideoVirt)) {
        plq110_panel.spi_base=0;__builtin_memcpy(plq110_panel.run,token,8);plq110_panel.ever_mapped=1;plq110_panel.base=lastVideoVirt;
        plq110_panel.generation++;draw=plq110_panel.terminal || plq110_panel.latest;
    }
    plq110_panel_leave(before);if (draw) {plq110_panel_draw();}
}
__attribute__((noinline)) void plq110_panel_event(unsigned event,unsigned value)
{
    uint64_t before;

    if (((event==PLQ_STEP_SPI_EN_BANK || event==PLQ_STEP_SPI_ACT_BANK) && (!value || value>31)) ||
        ((event==PLQ_STEP_ESPI_EN_BANK || event==PLQ_STEP_ESPI_ACT_BANK) && value>31) ||
        ((event==PLQ_STEP_R07_SPI_EN_ID || event==PLQ_STEP_R07_SPI_ACT_ID) && (value<32 || value>1019)) ||
        ((event==PLQ_STEP_R08_ESPI_EN_ID || event==PLQ_STEP_R08_ESPI_ACT_ID) && (value<4096 || value>5119))) {return;}
    if (event<PLQ_IRQ_IN || event>PLQ_STEP_R08_ESPI_ACT_ID || (event==PLQ_GIC_STOP && (value<1 || value>20)) ||
        ((event==PLQ_MOUNT_ERR || event==PLQ_ROOT_ERR) && !value) || !plq110_panel_enter(&before)) {return;}
    plq110_panel.bits|=1ULL<<event;
    bool draw=!plq110_panel.terminal && !plq110_panel.fatal;
    if (draw) {
        plq110_panel.latest=event;plq110_panel.detail=value;if (event==PLQ_GIC_STOP || event==PLQ_STEP_OWN_MAP_FAILED || event>=PLQ_STEP_R07_SPI_EN_ID) {plq110_panel.fatal=1;}
        plq110_panel.generation++;
    }
    plq110_panel_leave(before);if (draw) {plq110_panel_draw();}
}
/* The sole producer is the exact, already published real first-SVC witness. */
__attribute__((noinline)) void plq110_panel_pid1(const unsigned char id[8])
{
    uint64_t live=0;uint64_t before;if (!id) {return;}__builtin_memcpy(&live,id,8);
    if (live!=PLX_ENTRY_GRANT || !plq110_panel_enter(&before)) {return;}
    bool draw=plq110_panel.ever_mapped && !plq110_panel.fatal && __builtin_memcmp(plq110_panel.run,id,8)==0;
    if (draw) {plq110_panel.terminal=1;plq110_panel.generation++;}
    plq110_panel_leave(before);if (draw) {plq110_panel_draw();}
}
__attribute__((noinline)) void plq110_panel_repaint(void)
{
    uint64_t before;if (!plq110_panel_enter(&before)) {return;}
    bool draw=plq110_panel.terminal || plq110_panel.fatal;plq110_panel_leave(before);
    if (draw) {plq110_panel_draw();}
}
