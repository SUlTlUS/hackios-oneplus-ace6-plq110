// SPDX-License-Identifier: MIT
#include "efi.h"
#include "os-handoff.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

enum profile { GOOD, STALE_THEN_GOOD, ALWAYS_STALE, OTHER_ERROR, BAD_MAP,
               STALE_THEN_BAD_MAP, WRONG_BANK, EXTRA_DESCRIPTOR, RUNTIME_OVERLAP,
               OVERFLOWING_PAGES, MISSING_PAYLOAD, WRONG_VERSION };
static enum profile profile;
static unsigned maps,exits;
static _Alignas(8) uint8_t buffer[65536];
static efi_boot_services mock;

static efi_status map(uint64_t *n,void *p,uint64_t *key,uint64_t *stride,uint32_t *ver)
{
    assert(p==buffer && *n==sizeof(buffer) && maps==exits);
    ++maps;
    if ((profile==BAD_MAP && maps==1) || (profile==STALE_THEN_BAD_MAP && maps==2))
        return EFI_BUFFER_TOO_SMALL;
    efi_memory_descriptor d[4]={
        {.type=2,.phys_start=0x900000000,.pages=0x180000},
        {.type=2,.phys_start=0xbffff000,.pages=0x4002},
        {.type=7,.phys_start=0x10000,.pages=64},
        {.type=4,.phys_start=0xcd000000,.pages=1},
    };
    *n=sizeof(d);*stride=sizeof(d[0]);*ver=profile==WRONG_VERSION ? 2 : 1;*key=100+maps;
    if(profile==WRONG_BANK) --d[0].pages;
    if(profile==EXTRA_DESCRIPTOR) d[3]=d[0];
    if(profile==RUNTIME_OVERLAP) d[0].attribute=1ULL<<63;
    if(profile==OVERFLOWING_PAGES) d[2].pages=~0ULL;
    if(profile==MISSING_PAYLOAD) d[1].pages=1;
    memcpy(p,d,sizeof(d));return 0;
}
static efi_status release(efi_handle h,uint64_t key)
{
    assert(h==&mock && maps==exits+1 && key==maps+100);
    ++exits;
    if (profile==ALWAYS_STALE || ((profile==STALE_THEN_GOOD || profile==STALE_THEN_BAD_MAP) && exits==1))
        return PLQ110_EBS_INVALID_PARAMETER;
    if (profile==OTHER_ERROR) return 0x8000000000000007ULL;
    return 0;
}
static void test(enum profile f,enum plq110_exit_result want,unsigned mm,unsigned ee)
{
    maps=exits=0;profile=f;
    assert(plq110_release_services(&mock,&mock,buffer,sizeof(buffer))==want);
    assert(maps==mm && exits==ee);
}
int main(void)
{
    mock.get_memory_map=map;mock.exit_boot_services=release;
    test(GOOD,PLQ110_EXITED,1,1);
    test(STALE_THEN_GOOD,PLQ110_EXITED,2,2);
    test(ALWAYS_STALE,PLQ110_PARTIAL_SHUTDOWN,3,3);
    test(OTHER_ERROR,PLQ110_PARTIAL_SHUTDOWN,1,1);
    test(STALE_THEN_BAD_MAP,PLQ110_PARTIAL_SHUTDOWN,2,1);
    const enum profile bad[]={BAD_MAP,WRONG_BANK,EXTRA_DESCRIPTOR,RUNTIME_OVERLAP,
                              OVERFLOWING_PAGES,MISSING_PAYLOAD,WRONG_VERSION};
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++)
        test(bad[i],PLQ110_STILL_BOOT_SERVICES,1,0);
    assert(plq110_release_services(0,&mock,buffer,sizeof(buffer))==PLQ110_STILL_BOOT_SERVICES);
    assert(plq110_release_services(&mock,0,buffer,sizeof(buffer))==PLQ110_STILL_BOOT_SERVICES);
    assert(plq110_release_services(&mock,&mock,buffer,0)==PLQ110_STILL_BOOT_SERVICES);
    assert(PLQ110_EBS_TAG==0x3153424536514c50ULL);
    return 0;
}
