/* Run a data-parser regression natively on macOS. No target instructions or device access. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define HAKIOS_ACE6_HIGH_RAM 1
#define HAKIOS_ACE6_EXPANDED_RAM 1
#define HAKIOS_ACE6_RAM_ROOT 1
#include "early-loader-contract.h"
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"rejected contract test at line %d\n",__LINE__); return 1; } } while (0)
static unsigned char *readall(const char *name,size_t n) {
    FILE *f=fopen(name,"rb");unsigned char *p=malloc(n);
    if (!f || !p || fread(p,1,n,f)!=n || fgetc(f)!=EOF || fclose(f)) return NULL;
    return p;
}
int main(int argc,char **argv) {
    CHECK(argc==4);
    size_t c=PLQ110_ROOT_XNUP_BYTES,n=strtoul(argv[3],NULL,10);
    CHECK(c<(32U<<20) && n>0 && n<=0x10000);
    unsigned char *b=readall(argv[1],c),*t=readall(argv[2],n);
    CHECK(b && t && c>plq110_aux.bytes && plq110_aux.offset<=c-plq110_aux.bytes);
    const size_t off=plq110_aux.offset;
    CHECK(ace6_payload_allows_checkpoint(b,c,PLQ110_OS_REQUEST));
    CHECK(!ace6_payload_allows_checkpoint(b,c,1));
    CHECK(!ace6_payload_valid(b,c-16));
    b[off+0x1000]^=1; CHECK(!ace6_payload_valid(b,c)); b[off+0x1000]^=1;
    CHECK(off>=24 && !memcmp(b+off-24,"ramdisk1",9));
    b[off-24+7]='2';CHECK(!ace6_payload_valid(b,c));b[off-24+7]='1';
    CHECK(plq110_dt_root_valid(t,n,0x905940000ULL,4194304));
    size_t at=0,count=0;
    for(size_t i=0;i+52<=n;i++) if(!memcmp(t+i,"RAMDisk1",9)) {at=i;count++;}
    CHECK(count==1);t[at+36]^=1;
    CHECK(!plq110_dt_root_valid(t,n,0x905940000ULL,4194304));t[at+36]^=1;
    t[at+44]^=1;CHECK(!plq110_dt_root_valid(t,n,0x905940000ULL,4194304));t[at+44]^=1;
    t[at+7]=0;CHECK(!plq110_dt_root_valid(t,n,0x905940000ULL,4194304));t[at+7]='1';
    CHECK(!plq110_dt_root_valid(t,n-1,0x905940000ULL,4194304));
    CHECK(ace6_payload_valid(b,c) && plq110_dt_root_valid(t,n,0x905940000ULL,4194304));
    free(t);free(b);return 0;
}
