/* FIPS 180-4 SHA-256, for two bounded read-only files in the PLQ110 project init. */
#include <stdint.h>
#include <stddef.h>

struct apple_sha256 { uint32_t h[8]; uint64_t bytes; unsigned used; unsigned char block[64]; };

static uint32_t apple_rotr(uint32_t x, unsigned b) { return (x>>b)|(x<<(32-b)); }

static void apple_transform(struct apple_sha256 *s)
{
    static const uint32_t k[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64];
    for (unsigned i=0;i<16;i++) {
        const unsigned char *p=s->block+4*i;
        w[i]=((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
    }
    for (unsigned i=16;i<64;i++) {
        uint32_t x=w[i-15],y=w[i-2];
        w[i]=w[i-16]+(apple_rotr(x,7)^apple_rotr(x,18)^(x>>3))+w[i-7]+(apple_rotr(y,17)^apple_rotr(y,19)^(y>>10));
    }
    uint32_t a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
    for (unsigned i=0;i<64;i++) {
        uint32_t t=h+(apple_rotr(e,6)^apple_rotr(e,11)^apple_rotr(e,25))+((e&f)^(~e&g))+k[i]+w[i];
        uint32_t t2=(apple_rotr(a,2)^apple_rotr(a,13)^apple_rotr(a,22))+((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t; d=c; c=b; b=a; a=t+t2;
    }
    s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
}

static void apple_sha_init(struct apple_sha256 *s)
{
    static const uint32_t init[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,
        0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for (unsigned i=0;i<8;i++) s->h[i]=init[i];
    s->bytes=0;s->used=0;
}
static void apple_sha_add(struct apple_sha256 *s, const unsigned char *p, size_t n)
{
    s->bytes+=n;
    while (n) {
        unsigned k=64-s->used;if (n<k) k=(unsigned)n;
        for (unsigned i=0;i<k;i++) s->block[s->used+i]=*p++;
        s->used+=k;n-=k;
        if (s->used==64) {apple_transform(s);s->used=0;}
    }
}
static void apple_sha_end(struct apple_sha256 *s,unsigned char out[32])
{
    uint64_t bits=s->bytes*8;
    const unsigned char first=0x80, zero=0;
    apple_sha_add(s,&first,1);
    while (s->used!=56) apple_sha_add(s,&zero,1);
    unsigned char tail[8];
    for (unsigned i=0;i<8;i++) tail[7-i]=(unsigned char)(bits>>(8*i));
    apple_sha_add(s,tail,8);
    for (unsigned i=0;i<32;i++) out[i]=(unsigned char)(s->h[i/4]>>(24-8*(i%4)));
}
