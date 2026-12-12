/* SPDX-License-Identifier: MIT
 * PLQ110 stage0 carrier, inspected as bytes before a OS-only XNU entry.
 * The fixed XNUP digest includes the member headers, kernel, APFS, command
 * line, CP1 fallback, all padding and the terminal record. No disk I/O.
 * Installed as ram-root-profile.h only in an isolated board working copy.
 */
#ifndef PLQ110_RAM_ROOT_CHECKPOINT_H
#define PLQ110_RAM_ROOT_CHECKPOINT_H

#define ACE6_APFS_ROOT_BYTES 4194304ULL
#define ACE6_APFS_ROOT_FNV1A64 0x9ccd90aeae8d77fcULL
#define PLQ110_ROOT_XNUP_BYTES 24909456ULL
#define PLQ110_OS_REQUEST 0x31534f36ULL

struct plq110_root_stamp {
    uint64_t magic, checkpoint, low, low_bytes, high, high_bytes;
    uint64_t root_bytes, root_fnv, xnup_bytes;
    uint8_t xnup_sha[32], kernel_sha[32], root_sha[32];
};
_Static_assert(sizeof(struct plq110_root_stamp) == 168, "PLQ110 root profile layout");

static const volatile struct plq110_root_stamp plq110_root_profile = {
    0x3130534f31514c50ULL, PLQ110_OS_REQUEST, 0xc0000000ULL, 0x04000000ULL,
    0x900000000ULL, 0x180000000ULL, ACE6_APFS_ROOT_BYTES,
    ACE6_APFS_ROOT_FNV1A64, PLQ110_ROOT_XNUP_BYTES,
    {0x86,0xe9,0xb1,0xb1,0x49,0xca,0xf0,0x84,0x5e,0x94,0x15,0xbc,0xb3,0x62,0xd1,0xa2,0x93,0x10,0xe0,0x1e,0x0f,0xb9,0xda,0x88,
0x8b,0x26,0x0b,0x85,0x58,0xc6,0x0e,0x9c},
    {0x03,0x86,0x36,0x2a,0xa5,0x42,0x60,0x44,0x51,0x41,0x6c,0xc3,0x54,0xd3,0x5d,0x27,0xa0,0xc2,0x2f,0xeb,0xda,0x52,0x41,0x56,
0x75,0x7e,0xdd,0x1f,0x6a,0xa0,0xee,0x2a},
    {0x83,0xdb,0x95,0x2c,0x34,0x93,0x5f,0x2b,0xd4,0xc5,0xe5,0xed,0xc6,0x53,0x1b,0x11,0x0b,0x24,0x0d,0x2c,0x8d,0x40,0x2e,0x75,
0xbf,0xda,0xa1,0xb2,0x38,0x83,0xcc,0xeb}
};

static inline uint32_t plq110_ror32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

/* SHA-256, FIPS 180-4, sections 5.1.1, 5.2.1, 5.3.3 and 6.2.2. */
static inline void plq110_sha256_block(uint32_t h[8], const uint8_t *p)
{
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    uint32_t w[64], a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], v=h[7];
    for (unsigned i=0; i<16; ++i) {
        const uint8_t *s = p + 4*i;
        w[i] = ((uint32_t)s[0]<<24) | ((uint32_t)s[1]<<16) | ((uint32_t)s[2]<<8) | s[3];
    }
    for (unsigned i=16; i<64; ++i) {
        uint32_t x=w[i-15], y=w[i-2];
        w[i] = w[i-16] + (plq110_ror32(x,7)^plq110_ror32(x,18)^(x>>3)) + w[i-7]
            + (plq110_ror32(y,17)^plq110_ror32(y,19)^(y>>10));
    }
    for (unsigned i=0; i<64; ++i) {
        uint32_t s1 = plq110_ror32(e,6)^plq110_ror32(e,11)^plq110_ror32(e,25);
        uint32_t t1 = v+s1+((e&f)^(~e&g))+k[i]+w[i];
        uint32_t s0 = plq110_ror32(a,2)^plq110_ror32(a,13)^plq110_ror32(a,22);
        uint32_t t2 = s0+((a&b)^(a&c)^(b&c));
        v=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=v;
}

static inline int plq110_sha256_matches(const uint8_t *p, uint64_t bytes,
                                        const volatile uint8_t want[32])
{
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t tail[64];
    if (!p || bytes > PLQ110_ROOT_XNUP_BYTES) return 0;
    uint64_t bits = bytes * 8;
    while (bytes >= 64) { plq110_sha256_block(h,p); p+=64; bytes-=64; }
    unsigned n = (unsigned)bytes;
    for (unsigned i=0; i<n; ++i) tail[i]=p[i];
    tail[n++]=0x80;
    if (n>56) {
        while (n<64) tail[n++]=0;
        plq110_sha256_block(h,tail); n=0;
    }
    while (n<56) tail[n++]=0;
    for (unsigned i=0; i<8; ++i) tail[63-i]=(uint8_t)(bits>>(8*i));
    plq110_sha256_block(h,tail);
    for (unsigned i=0; i<32; ++i)
        if ((uint8_t)(h[i/4]>>(24-8*(i%4))) != want[i]) return 0;
    return 1;
}

/* Read back both physical buffers after memcpy. Keep this observable even
 * when the firmware is compiled with link-time optimization. */
static inline int plq110_root_copy_equal(const volatile uint8_t *copy,
                                         const volatile uint8_t *original, uint64_t size)
{
    if (!copy || !original || size != ACE6_APFS_ROOT_BYTES) return 0;
    for (uint64_t i=0; i<size; ++i) if (copy[i]!=original[i]) return 0;
    return 1;
}

static inline uint32_t plq110_dt_u32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}

static inline int plq110_dt_string(const uint8_t *p, uint32_t bytes, const char *text)
{
    unsigned i=0;
    while (i<bytes && text[i]) {
        if (p[i]!=(uint8_t)text[i]) return 0;
        ++i;
    }
    if (i>=bytes || text[i]) return 0;
    while (i<bytes) if (p[i++]) return 0;
    return 1;
}

/* Verify the bytes actually handed to XNU, independently of dt_writer. The
 * first property of every node generated by this fixed writer is "name".
 * Visit at most 64 KiB and 16 levels. Reject ambiguous path components,
 * duplicate root properties, unexpected RAMDisk1, truncation or trailing data.
 */
static inline int plq110_dt_root_valid(const uint8_t *tree, uint64_t total,
                                       uint64_t address, uint64_t size)
{
    uint32_t remaining[16];
    uint8_t parent[16];
    unsigned depth=0, chosen=0, map=0, disks=0;
    uint64_t at=0;
    if (!tree || !total || total>0x10000 || size!=ACE6_APFS_ROOT_BYTES ||
        address < 0x900000000ULL || address > 0xa80000000ULL-size || (address & 0x3fff)) return 0;
    remaining[0]=1;
    while (1) {
        while (!remaining[depth]) {
            if (!depth) return at==total && chosen==1 && map==1 && disks==1;
            --depth;
        }
        --remaining[depth];
        if (total-at<8) return 0;
        uint32_t props=plq110_dt_u32(tree+at), kids=plq110_dt_u32(tree+at+4);
        at+=8;
        if (!props || props>(total-at)/36) return 0;
        unsigned kind=0;
        for (uint32_t i=0; i<props; ++i) {
            if (total-at<36) return 0;
            const uint8_t *key=tree+at, *value=key+36;
            uint32_t len=plq110_dt_u32(key+32);
            uint64_t padded=((uint64_t)len+3) & ~3ULL;
            at+=36;
            if (padded>total-at) return 0;
            at+=padded;
            if (i==0) {
                if (!plq110_dt_string(key,32,"name") || !len || value[len-1]) return 0;
                if (!depth) {
                    if (!plq110_dt_string(value,len,"device-tree")) return 0;
                    kind=1;
                } else if (parent[depth-1]==1 && plq110_dt_string(value,len,"chosen")) {
                    if (++chosen!=1) return 0;
                    kind=2;
                } else if (parent[depth-1]==2 && plq110_dt_string(value,len,"memory-map")) {
                    if (++map!=1) return 0;
                    kind=3;
                }
            } else if (plq110_dt_string(key,32,"name")) {
                return 0;
            } else if (kind==3 && plq110_dt_string(key,32,"RAMDisk")) {
                if (++disks!=1 || len!=16) return 0;
                uint64_t base=(uint64_t)plq110_dt_u32(value+4)<<32 | plq110_dt_u32(value);
                uint64_t length=(uint64_t)plq110_dt_u32(value+12)<<32 | plq110_dt_u32(value+8);
                if (base!=address || length!=size) return 0;
            } else if (kind==3 && plq110_dt_string(key,32,"RAMDisk1")) {
                return 0;
            }
        }
        if (kids) {
            if (depth+1>=16 || kids>(total-at)/8) return 0;
            parent[depth]=(uint8_t)kind;
            remaining[++depth]=kids;
        }
    }
}
/* SPDX-License-Identifier: MIT
 * OS-specific appendix to the isolated PLQ110 root profile. XNU symbol
 * coordinates below apply only to the SHA-256 pinned by the parent profile.
 */
struct plq110_clock_stamp {
    uint64_t magic, cp, md0, dt_pa, ba_pa, dt_va, root, end, size, initialized;
};
_Static_assert(sizeof(struct plq110_clock_stamp)==80,"OS symbol binding layout");
static const volatile struct plq110_clock_stamp plq110_clock_profile = {
    0x315444534f364341ULL, PLQ110_OS_REQUEST, 0x905940000ULL, 0x905d40000ULL, 0x905d50000ULL,
    0xfffffff009d40000ULL, 0x90328e648ULL, 0x90328e658ULL, 0x90328e650ULL, 0x90328e660ULL
};

static inline int plq110_clock_stamp_valid(void)
{
    return plq110_clock_profile.magic==0x315444534f364341ULL && plq110_clock_profile.cp==PLQ110_OS_REQUEST &&
        plq110_clock_profile.md0==0x905940000ULL && plq110_clock_profile.dt_pa==0x905d40000ULL &&
        plq110_clock_profile.ba_pa==0x905d50000ULL && plq110_clock_profile.dt_va==0xfffffff009d40000ULL &&
        plq110_clock_profile.root==0x90328e648ULL && plq110_clock_profile.end==0x90328e658ULL &&
        plq110_clock_profile.size==0x90328e650ULL && plq110_clock_profile.initialized==0x90328e660ULL;
}

static inline int plq110_clock_readback_valid(uint64_t va, uint64_t n, uint64_t root, uint64_t end,
                                             uint64_t size, uint32_t initialized)
{
    return va==0xfffffff009d40000ULL && (n==0x4028 || n==0x4054) && root==va && end==va+n && size==n && initialized==1;
}

#ifdef HAKIOS_ACE6_EARLY
/* Resident EFI data, never provided to XNU as boot_args. */
static volatile uint64_t plq110_clock_dt_va, plq110_clock_dt_len;
#endif

#endif
