/* A single read-only BSD block device over a verified file snapshot on md1.
 * Included only in the dedicated PLQ110 two-disk build. No character device,
 * I/O transport, executable loading, media writes or alternate data source. */
#include <kern/kalloc.h>
#include <libkern/crypto/sha2.h>
#include <os/atomic_private.h>
#include "plq110-source-instance.h"

#define PLQ_SRC_BLOCK 4096U
#define PLQ_SRC_SECTOR 512U
#define PLQ_SRC_MAX_READ (128U * 1024U)
#define PLQ_SRC_LOGICAL 9758048256ULL
#define PLQ_SRC_MD1 (4U * 1024U * 1024U)
#define PLQ_SRC_NODE "osroot0"

_Static_assert(PLQ_SRC_PACK_LEN <= PLQ_SRC_MD1 && PLQ_SRC_OFFSET <= PLQ_SRC_MD1 - PLQ_SRC_PACK_LEN, "extent");
_Static_assert(PLQ_SRC_COUNT > 0 && PLQ_SRC_COUNT < PLQ_SRC_MD1 / PLQ_SRC_BLOCK, "count");
_Static_assert(PLQ_SRC_DATA == ((64U + 4U * PLQ_SRC_COUNT + 4095U) & ~4095U), "data offset");
_Static_assert(PLQ_SRC_PACK_LEN == PLQ_SRC_DATA + PLQ_SRC_COUNT * PLQ_SRC_BLOCK, "pack length");
_Static_assert(PLQ_SRC_LOGICAL % PLQ_SRC_BLOCK == 0, "media geometry");

static const uint8_t plq_original_sha[32] = {
    0x6f,0xd8,0xb6,0xcf,0xea,0x6c,0xdc,0xa8,0xb3,0xef,0x6e,0x6e,0x58,0x47,0xcd,0x12,
    0xf7,0xa3,0x01,0x20,0x7c,0xd8,0xc3,0x1b,0x18,0x77,0x60,0x0d,0x3d,0xfc,0xb2,0xe7
};
static const uint8_t *plq_src_pack;
extern bool plq110_board_profile(void);

/* arm64 is little endian. memcpy also handles the packed header's alignment. */
static uint32_t plq_src_u32(const uint8_t *p) { uint32_t x; memcpy(&x,p,sizeof(x)); return x; }
static uint64_t plq_src_u64(const uint8_t *p) { uint64_t x; memcpy(&x,p,sizeof(x)); return x; }
static uint32_t plq_src_lba(const uint8_t *p, uint32_t i) { return plq_src_u32(p + 64 + 4U*i); }

static __attribute__((noinline)) bool
plq_src_table(const uint8_t *p)
{
    if (memcmp(p,"PLQOSRC1",8) || plq_src_u32(p+8)!=1 || plq_src_u32(p+12)!=PLQ_SRC_BLOCK ||
        plq_src_u64(p+16)!=PLQ_SRC_LOGICAL || plq_src_u32(p+24)!=PLQ_SRC_COUNT ||
        plq_src_u32(p+28)!=PLQ_SRC_DATA || memcmp(p+32,plq_original_sha,32)) { return false; }
    uint32_t prev=0;
    for (uint32_t i=0; i<PLQ_SRC_COUNT; i++) {
        uint32_t lba=plq_src_lba(p,i);
        if (lba>=PLQ_SRC_LOGICAL/PLQ_SRC_BLOCK || (i && prev>=lba)) { return false; }
        prev=lba;
    }
    for (uint32_t i=64+4U*PLQ_SRC_COUNT; i<PLQ_SRC_DATA; i++) { if (p[i]) { return false; } }
    return true;
}

static __attribute__((noinline)) uint32_t
plq_src_find(const uint8_t *p, uint32_t lba)
{
    uint32_t lo=0,hi=PLQ_SRC_COUNT;
    while (lo<hi) {
        uint32_t mid=lo+(hi-lo)/2U;
        if (plq_src_lba(p,mid)<lba) { lo=mid+1U; } else { hi=mid; }
    }
    return lo<PLQ_SRC_COUNT && plq_src_lba(p,lo)==lba ? lo : PLQ_SRC_COUNT;
}

/* Validate the full range before exposing any source byte to the buffer. */
static __attribute__((noinline)) int
plq_src_copy(const uint8_t *p, uint64_t first_sector, uint32_t n, uint8_t *dst)
{
    uint32_t slots[PLQ_SRC_MAX_READ/PLQ_SRC_BLOCK + 1U];
    if (n>PLQ_SRC_MAX_READ || n%PLQ_SRC_SECTOR || first_sector>PLQ_SRC_LOGICAL/PLQ_SRC_SECTOR) { return EIO; }
    uint64_t off=first_sector*PLQ_SRC_SECTOR;
    if (n>PLQ_SRC_LOGICAL-off) { return EIO; }
    if (n==0) { return 0; }
    if (!dst) { return EIO; }
    uint32_t lba=(uint32_t)(off/PLQ_SRC_BLOCK), skew=(uint32_t)(off%PLQ_SRC_BLOCK);
    uint32_t blocks=(skew+n+PLQ_SRC_BLOCK-1U)/PLQ_SRC_BLOCK;
    for (uint32_t i=0; i<blocks; i++) {
        uint32_t slot=plq_src_find(p,lba+i);
        if (slot==PLQ_SRC_COUNT) { return EIO; }
        slots[i]=slot;
    }
    for (uint32_t i=0; i<blocks; i++) {
        uint32_t take=PLQ_SRC_BLOCK-skew;
        if (take>n) { take=n; }
        memcpy(dst,p+PLQ_SRC_DATA+slots[i]*PLQ_SRC_BLOCK+skew,take);
        dst+=take; n-=take; skew=0;
    }
    return 0;
}

static int plq_src_open(dev_t dev,int flags,int fmt __unused,proc_t p __unused)
{
    if (!os_atomic_load(&plq_src_pack,acquire) || minor(dev)!=0) { return ENXIO; }
    if (flags & FWRITE) { return EROFS; }
    return flags & FREAD ? 0 : EACCES;
}
static int plq_src_close(dev_t dev __unused,int flags __unused,int fmt __unused,proc_t p __unused) { return 0; }
static int plq_src_size(dev_t dev) { return minor(dev)==0 && os_atomic_load(&plq_src_pack,acquire) ? PLQ_SRC_SECTOR : -1; }
static int plq_src_ioctl(dev_t dev,u_long cmd,caddr_t arg,int flags __unused,proc_t p __unused)
{
    if (minor(dev)!=0 || !os_atomic_load(&plq_src_pack,acquire)) { return ENXIO; }
    uint32_t value=0;
    const uint64_t sectors=PLQ_SRC_LOGICAL/PLQ_SRC_SECTOR;
    switch (cmd) {
    case DKIOCGETBLOCKSIZE: value=PLQ_SRC_SECTOR; memcpy(arg,&value,sizeof(value)); return 0;
    case DKIOCSETBLOCKSIZE: memcpy(&value,arg,sizeof(value)); return value==PLQ_SRC_SECTOR ? 0 : EINVAL;
    case DKIOCGETBLOCKCOUNT: memcpy(arg,&sectors,sizeof(sectors)); return 0;
    case DKIOCISWRITABLE: memcpy(arg,&value,sizeof(value)); return 0;
    default: return ENOTTY;
    }
}
static void plq_src_strategy(buf_t bp)
{
    const uint8_t *p=os_atomic_load(&plq_src_pack,acquire);
    uint32_t n=buf_count(bp);
    int err;
    if (!p || minor(buf_device(bp))!=0) { err=ENXIO; }
    else if (!(buf_flags(bp)&B_READ)) { err=EROFS; }
    else if (buf_blkno(bp)<0) { err=EIO; }
    else { err=plq_src_copy(p,(uint64_t)buf_blkno(bp),n,(uint8_t *)buf_dataptr(bp)); }
    buf_setresid(bp,err?n:0);
    if (err) { buf_seterror(bp,err); }
    buf_biodone(bp);
}
static const struct bdevsw plq_src_bdevsw = {
    .d_open=plq_src_open, .d_close=plq_src_close, .d_strategy=plq_src_strategy,
    .d_ioctl=plq_src_ioctl, .d_dump=eno_dump, .d_psize=plq_src_size, .d_type=D_DISK
};

void annibale_sparse_report(void) { }

/* This is the ordinary post-devfs BSD setup site. It is invoked once before
 * starting userland. The verified private snapshot remains for the OS boot. */
void annibale_sparse_init(void)
{
    vm_offset_t base=0; uint64_t size=0;
    if (!plq110_board_profile()) { return; }
    dev_t md=mdevlookup(1);
    if (os_atomic_load(&plq_src_pack,acquire) || md==NODEV || mdevgetkernelrange(md,&base,&size) ||
        !base || size!=PLQ_SRC_MD1 || base>UINTPTR_MAX-PLQ_SRC_MD1) { return; }
    uint8_t *copy=kalloc_data(PLQ_SRC_PACK_LEN,Z_WAITOK);
    if (!copy) { return; }
    memcpy(copy,(const void *)(base+PLQ_SRC_OFFSET),PLQ_SRC_PACK_LEN);
    SHA256_CTX ctx; uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_Init(&ctx); SHA256_Update(&ctx,copy,PLQ_SRC_PACK_LEN); SHA256_Final(digest,&ctx);
    if (memcmp(digest,plq_src_digest,sizeof(digest)) || !plq_src_table(copy)) { goto fail; }
    int bmaj=bdevsw_add(-1,&plq_src_bdevsw);
    if (bmaj<0) { goto fail; }
    if (!devfs_make_node(makedev(bmaj,0),DEVFS_BLOCK,UID_ROOT,GID_WHEEL,0400,PLQ_SRC_NODE)) {
        (void)bdevsw_remove(bmaj,&plq_src_bdevsw);
        goto fail;
    }
    os_atomic_store(&plq_src_pack,(const uint8_t *)copy,release);
    return;
fail:
    kfree_data(copy,PLQ_SRC_PACK_LEN);
}
