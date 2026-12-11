/* SPDX-License-Identifier: MIT
 * Child-only PLQ110 framebuffer check. Include after the child EFI types.
 * The parent owns messages and the final memory map. No callable GOP or EFI
 * pointer is saved. No framebuffer bytes are addressed until each row is
 * covered by current readable and writable identity translations to normal RAM.
 */
#ifndef PLQ110_CHILD_LIVE_PROBE_H
#define PLQ110_CHILD_LIVE_PROBE_H
typedef unsigned long long PLX64;
typedef unsigned int PLX32;
typedef unsigned char PLX8;
#define PLX_R(r) ({PLX64 z; __asm__ volatile("mrs %0," #r:"=r"(z)::"memory");z;})
#define PLXL_FN __attribute__((noinline,section(".text$plxlive")))
#define PLXL_BASE 0xfc800000ULL
#define PLXL_EXTENT 0x02b00000ULL
#define PLXL_STRIDE 5088U
#define PLXL_W 256U
#define PLXL_H 80U
#define PLXL_X 144U
#define PLXL_Y 832U
#define PLXL_DETAIL(reason,value) ((unsigned)(reason)|(((unsigned)(value)&255U)<<8))
/* B,G,R,Reserved in the little-endian four-byte GOP/CPU pixel. */
typedef efi_status (EFIAPI *PLXL_BLT)(efi_gop *,void *,unsigned,
    PLX64,PLX64,PLX64,PLX64,PLX64,PLX64,PLX64);
static unsigned PlxlArmed,PlxlAttr,PlxlLine;
static const PLX8 PlxlFont[16][5]={
    {7,5,5,5,7},{2,6,2,2,7},{7,1,7,4,7},{7,1,7,1,7},
    {5,5,7,1,1},{7,4,7,1,7},{7,4,7,5,7},{7,1,2,2,2},
    {7,5,7,5,7},{7,5,7,1,7},{2,5,7,5,5},{6,5,6,5,6},
    {7,4,4,4,7},{6,5,5,5,6},{7,4,7,4,7},{7,4,7,4,4}};
static PLX64 PlxlRow(unsigned y) {return PLXL_BASE+(PLXL_Y+y)*PLXL_STRIDE+4*PLXL_X;}
static PLX32 PlxlPixel(unsigned x,unsigned y,unsigned stage,unsigned detail)
{
    unsigned n=x>>6,c=x&63U;
    unsigned v=n==0?stage>>4:n==1?stage&15:n==2?detail>>4:detail&15;
    return c>=8 && c<56 && (PlxlFont[v][y>>4] & (4U>>((c-8)>>4))) ? 0x00ffcf38U:0x00162945U;
}
static PLXL_FN unsigned PlxlPage(PLX64 a,PLX64 mair,unsigned *attr)
{
    PLX64 r,w;
    __asm__ volatile("at s1e1r,%2\n isb\n mrs %0,par_el1\n at s1e1w,%2\n isb\n mrs %1,par_el1"
        :"=&r"(r),"=&r"(w):"r"(a):"memory");
    if((r|w)&1)return PLXL_DETAIL(7,((r&1?r:w)>>1)&63);
    if((r&0x000ffffffffff000ULL)!=(a&~4095ULL) || (w&0x000ffffffffff000ULL)!=(a&~4095ULL))return 8;
    unsigned t=(unsigned)(w>>56);
    if((r>>56)!=t || (*attr && t!=*attr))return PLXL_DETAIL(9,t);
    /* The three normal-memory encodings installed by this board's ArmMmuLib.
     * Reject Device, mixed row attributes, and attributes absent from live MAIR. */
    if(t!=0x44 && t!=0xbb && t!=0xff)return PLXL_DETAIL(10,t);
    unsigned found=0;
    for(unsigned i=0;i<8;i++)found|=((mair>>(8*i))&255)==t;
    if(!found)return PLXL_DETAIL(10,t);
    *attr=t;return 0;
}
static PLXL_FN unsigned PlxlPages(unsigned *attr,unsigned *line)
{
    if(PLX_R(CurrentEL)!=4 || PLX_R(MIDR_EL1)!=0x514f0014 || PLX_R(MPIDR_EL1)!=0x80000000 ||
       !(PLX_R(SCTLR_EL1)&1) || (PLX_R(DAIF)&0xc0)!=0xc0)return 5;
    unsigned bytes=4U<<(unsigned)((PLX_R(CTR_EL0)>>16)&15);
    if(bytes!=32 && bytes!=64 && bytes!=128)return PLXL_DETAIL(6,bytes);
    PLX64 mair=PLX_R(MAIR_EL1),saved=PLX_R(PAR_EL1),restored;unsigned why=0,t=0;
    for(unsigned y=0;!why && y<PLXL_H;y++) {
        PLX64 a=PlxlRow(y),last=a+4*PLXL_W-1;
        PLX64 first_line=a&~((PLX64)bytes-1),end_line=(last|((PLX64)bytes-1));
        if(a<PLXL_BASE || last>=PLXL_BASE+PLXL_STRIDE*2800ULL || first_line<PLXL_BASE ||
           end_line>=PLXL_BASE+PLXL_STRIDE*2800ULL || end_line>=PLXL_BASE+PLXL_EXTENT){why=8;break;}
        why=PlxlPage(first_line,mair,&t);
        if(!why && (first_line>>12)!=(end_line>>12))why=PlxlPage(end_line,mair,&t);
    }
    __asm__ volatile("msr par_el1,%1\n isb\n mrs %0,par_el1":"=&r"(restored):"r"(saved):"memory");
    if(restored!=saved)return 11;
    if(!why){*attr=t;*line=bytes;}return why;
}
static PLXL_FN void PlxlPaint(unsigned stage,unsigned data,unsigned attr,unsigned bytes)
{
    for(unsigned y=0;y<PLXL_H;y++) {
        volatile PLX32 *row=(volatile PLX32 *)(PLX64)PlxlRow(y);
        for(unsigned x=0;x<PLXL_W;x++)row[x]=PlxlPixel(x,y,stage,data);
    }
    __asm__ volatile("dsb ishst":::"memory");
    if(attr!=0x44) {
        for(unsigned y=0;y<PLXL_H;y++) {
            PLX64 a=PlxlRow(y),b=a+4*PLXL_W;
            for(PLX64 l=a&~((PLX64)bytes-1);l<b;l+=bytes)__asm__ volatile("dc cvac,%0"::"r"(l):"memory");
        }
    }
    __asm__ volatile("dsb sy":::"memory");
}
/* Public child-facing calibration. A nonzero result only suppresses our
 * direct graphics, leaving normal boot and all original ownership checks intact.
 * This is the one function which may invoke the live, already located GOP. */
static PLXL_FN unsigned PlxLiveProbe(efi_gop *gop,unsigned already_qualified)
{
    PlxlArmed=0;PlxlAttr=0;PlxlLine=0;
    if(!gop || !gop->mode || !gop->mode->info || !gop->blt)return 2;
    efi_gop_mode *m=gop->mode;efi_gop_mode_info *i=m->info;
    if(m->fb_base!=PLXL_BASE || m->fb_size!=PLXL_STRIDE*2800ULL || i->width!=1272 ||
       i->height!=2800 || i->pixels_per_scanline!=1272)return 3;
    if(i->pixel_format!=1)return PLXL_DETAIL(4,i->pixel_format);
    if(!already_qualified)return 1;
    unsigned attr=0,bytes=0,why=PlxlPages(&attr,&bytes);
    if(why)return why;
    PLXL_BLT blt=(PLXL_BLT)gop->blt;PLX32 stamp=0x00b42d76U,row[PLXL_W];efi_status status;
    status=blt(gop,&stamp,0,0,0,PLXL_X,PLXL_Y,PLXL_W,PLXL_H,0);
    if(status)return PLXL_DETAIL(12,status);
    __asm__ volatile("dsb sy":::"memory");
    for(unsigned y=0;y<PLXL_H;y++) {
        const volatile PLX32 *p=(const volatile PLX32 *)(PLX64)PlxlRow(y);
        for(unsigned x=0;x<PLXL_W;x++)if((p[x]&0x00ffffffU)!=stamp)return 13;
    }
    PlxlPaint(0xc0,0,attr,bytes);
    for(unsigned y=0;y<PLXL_H;y++) {
        /* Disjoint target buffer, initialized to a color absent from the tile. */
        for(unsigned x=0;x<PLXL_W;x++)row[x]=0x00123456U;
        status=blt(gop,row,1,PLXL_X,PLXL_Y+y,0,0,PLXL_W,1,sizeof(row));
        if(status)return PLXL_DETAIL(14,status);
        for(unsigned x=0;x<PLXL_W;x++)if((row[x]&0x00ffffffU)!=PlxlPixel(x,y,0xc0,0))return 15;
    }
    PlxlAttr=attr;PlxlLine=bytes;PlxlArmed=1;return 0;
}
/* Existing child ABI. No GOP pointer, HOB, EFI table or protocol is referenced. */
static PLXL_FN int PlxMark(unsigned authorised,unsigned stage,PLX64 status)
{
    if(!authorised || !PlxlArmed || stage>255)return 0;
    unsigned attr=0,line=0;
    if(PlxlPages(&attr,&line) || attr!=PlxlAttr || line!=PlxlLine){PlxlArmed=0;return 0;}
    unsigned data=status==0?0:((status>>63)==1 && !(status&0x7fffffffffffff00ULL))?(unsigned)(status&255):255;
    PlxlPaint(stage,data,attr,line);return 1;
}
static __attribute__((noinline,unused)) void PlxHold(int drawn)
{
    if(!drawn || PLX_R(CNTFRQ_EL0)!=19200000ULL)return;
    PLX64 start=PLX_R(CNTVCT_EL0);
    for(PLX64 n=0;n<1500000000ULL;n++)if(PLX_R(CNTVCT_EL0)-start>=12*19200000ULL)break;
}
#endif
