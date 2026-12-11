// SPDX-License-Identifier: MIT
// A normal non-returning OS handoff. Only for the registered six-GiB board.
// efi.h must be included first. Nothing in this header uses Runtime Services.
#ifndef PLQ110_OS_HANDOFF_H
#define PLQ110_OS_HANDOFF_H

#define PLQ110_EBS_TAG 0x3153424536514c50ULL /* PLQ6EBS1 */
#define PLQ110_EBS_INVALID_PARAMETER (0x8000000000000000ULL | 2)
enum plq110_exit_result { PLQ110_STILL_BOOT_SERVICES, PLQ110_EXITED, PLQ110_PARTIAL_SHUTDOWN };

_Static_assert(__builtin_offsetof(efi_boot_services, get_memory_map) == 56, "GetMemoryMap ABI");
_Static_assert(__builtin_offsetof(efi_boot_services, exit_boot_services) == 232, "ExitBootServices ABI");
_Static_assert(sizeof(efi_memory_descriptor) == 40, "unexpected descriptor prefix");

static int plq110_os_claims(const void *map,uint64_t n,uint64_t stride,uint32_t version)
{
    const uint64_t low=0xc0000000ULL,lowend=0xc4000000ULL;
    const uint64_t high=0x900000000ULL,highend=0xa80000000ULL;
    unsigned low_claims=0,high_claims=0;
    if (!map || !n || n>65536 || stride<40 || stride>256 || (stride&7) || n%stride || version!=1)
        return 0;
    for (uint64_t i=0;i<n;i+=stride) {
        const efi_memory_descriptor *d=(const void *)((const uint8_t *)map+i);
        if (d->phys_start&4095ULL || d->pages>(~0ULL-d->phys_start)/4096ULL) return 0;
        uint64_t end=d->phys_start+4096ULL*d->pages;
        if (d->phys_start<highend && end>high) {
            if (d->type!=EfiLoaderData || d->attribute>>63 || d->phys_start!=high || end!=highend) return 0;
            ++high_claims;
        }
        if (d->phys_start<lowend && end>low) {
            if (d->type!=EfiLoaderData || d->attribute>>63 || d->phys_start>low || end<lowend) return 0;
            ++low_claims;
        }
    }
    return low_claims==1 && high_claims==1;
}

// Before the first exit call a refusal may be reported to the launcher.
// After an attempted exit, use only a map refresh and a bounded retry. In
// particular a partially shut-down DXE core must never resume StartImage.
static enum plq110_exit_result plq110_release_services(efi_boot_services *bs,efi_handle image,
                                                      void *map,uint64_t capacity)
{
    if (!bs || !bs->get_memory_map || !bs->exit_boot_services || !image || !map || capacity!=65536)
        return PLQ110_STILL_BOOT_SERVICES;
    for (unsigned attempt=0;attempt<3;attempt++) {
        uint64_t n=capacity,key=0,stride=0;
        uint32_t version=0;
        efi_status s=bs->get_memory_map(&n,map,&key,&stride,&version);
        if (s || n>capacity || !plq110_os_claims(map,n,stride,version))
            return attempt ? PLQ110_PARTIAL_SHUTDOWN : PLQ110_STILL_BOOT_SERVICES;
        s=bs->exit_boot_services(image,key);
        if (s==0) return PLQ110_EXITED;
        if (s!=PLQ110_EBS_INVALID_PARAMETER) return PLQ110_PARTIAL_SHUTDOWN;
    }
    return PLQ110_PARTIAL_SHUTDOWN;
}

#if defined(__aarch64__)
// This path has no EFI return stack. The loader cleaned the XNU image,
// root and boot_args before obtaining its final memory map. This routine
// only publishes the handoff to the validated XNU-owned slot.
static __attribute__((naked,noreturn)) void
plq110_os_enter(uint64_t entry_pa,uint64_t args_pa,volatile uint64_t *slot)
{
    __asm__ volatile(
        "msr daifset,#0xf\n"
        "mov x16,x0\n mov x0,x1\n"
        "movz x3,#0x4c50\n movk x3,#0x3651,lsl #16\n"
        "movk x3,#0x4245,lsl #32\n movk x3,#0x3153,lsl #48\n"
        "add x2,x2,#16\n stlr x3,[x2]\n dc cvac,x2\n dsb sy\n"
        "mrs x3,sctlr_el1\n bic x3,x3,#1\n bic x3,x3,#4\n bic x3,x3,#0x1000\n"
        "msr sctlr_el1,x3\n isb\n ic iallu\n dsb sy\n isb\n br x16\n");
}
#endif
#endif
