/* SPDX-License-Identifier: MIT
 * Detached PLQ110 post-GOP diagnostic. Callers retain all original control
 * flow. Entry authorisation is from this boot's GOP snapshot or the early
 * Core's SEC/GCD qualification. No firmware pointers, services or HOB lookup.
 */
typedef unsigned long long PLX64;
typedef unsigned int PLX32;
#define PLX_FB 0xfc800000ULL
#define PLX_STRIDE 5088U
#define PLX_X 944U
#define PLX_Y 48U
#define PLX_W 128U
#define PLX_H 40U
#define PLX_R(r) ({PLX64 v; __asm__ volatile("mrs %0," #r:"=r"(v)::"memory");v;})
static __attribute__((noinline,section(".text$plx"))) int
PlxWritable(PLX64 a)
{
    PLX64 par;
    __asm__ volatile("at s1e1w,%1\n isb\n mrs %0,par_el1":"=&r"(par):"r"(a):"memory");
    return !(par&1U) && (par>>56)==0xbbU && (par&0x000ffffffffff000ULL)==(a&~4095ULL);
}
static __attribute__((noinline,section(".text$plx"))) int
PlxMark(unsigned authorised,unsigned stage,PLX64 status)
{
    static const unsigned char glyph[16][5]={
        {7,5,5,5,7},{2,6,2,2,7},{7,1,7,4,7},{7,1,7,1,7},
        {5,5,7,1,1},{7,4,7,1,7},{7,4,7,5,7},{7,1,2,2,2},
        {7,5,7,5,7},{7,5,7,1,7},{2,5,7,5,5},{6,5,6,5,6},
        {7,4,4,4,7},{6,5,5,5,6},{7,4,7,4,7},{7,4,7,4,4}};
    if (!authorised || stage>255 || PLX_R(CurrentEL)!=4 || PLX_R(MIDR_EL1)!=0x514f0014 ||
        PLX_R(MPIDR_EL1)!=0x80000000 || !(PLX_R(SCTLR_EL1)&1)) return 0;
    PLX64 saved=PLX_R(PAR_EL1),restored;
    int ok=1;
    for(unsigned y=0;ok && y<PLX_H;y++) {
        PLX64 a=PLX_FB+(PLX_Y+y)*PLX_STRIDE+4*PLX_X,b=a+PLX_W*4-1;
        ok=a>=PLX_FB && b<PLX_FB+5088ULL*2800 && PlxWritable(a) &&
           ((a>>12)==(b>>12)||PlxWritable(b));
    }
    __asm__ volatile("msr par_el1,%1\n isb\n mrs %0,par_el1":"=&r"(restored):"r"(saved):"memory");
    if(!ok||restored!=saved)return 0;
    unsigned last=status==0?0:
        (((status>>63)==1 && (status&0x7fffffffffffff00ULL)==0)?(unsigned)(status&255):255);
    for(unsigned y=0;y<PLX_H;y++) {
        volatile PLX32 *p=(volatile PLX32 *)(PLX_FB+(PLX_Y+y)*PLX_STRIDE+4*PLX_X);
        for(unsigned x=0;x<PLX_W;x++) {
            unsigned n=x>>5, nibble=n==0?(stage>>4):n==1?(stage&15):n==2?(last>>4):(last&15);
            unsigned col=x&31;
            unsigned ink=col>=4 && col<28 && ((glyph[nibble][y>>3]>>(2-(col-4)/8))&1);
            p[x]=ink?0x00ffffff:0x00101010;
        }
    }
    __asm__ volatile("dsb sy":::"memory");
    return 1;
}
/* Terminal child fail paths alone retain the last status for a bounded time.
 * The normal success path, retries, map service and Core notifications never wait.
 * Both a counter delta and an instruction bound are required; no WFE, IRQ or service. */
static __attribute__((noinline,unused)) void
PlxHold(int drawn)
{
    if(!drawn || PLX_R(CNTFRQ_EL0)!=19200000ULL)return;
    PLX64 start=PLX_R(CNTVCT_EL0);
    for(PLX64 n=0;n<1500000000ULL;n++) {
        if(PLX_R(CNTVCT_EL0)-start>=19200000ULL*12)break;
    }
}
