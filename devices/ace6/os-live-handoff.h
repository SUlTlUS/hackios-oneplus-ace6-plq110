/* SPDX-License-Identifier: MIT
 * Included after os-handoff.h. CPU 0 keeps its private identity map after
 * ExitBootServices. Only the secondary enters the kernel with its MMU off.
 */
#include "LiveLogAbi.h"

static const efi_guid plq110_live_guid = PLQ110_LIVE_LOG_GUID;
static struct plq110_live_usb *plq110_live_usb;

struct plq110_secondary_args {
    uint64_t entry, args, slot, grant, cpacr;
};

static _Alignas(64) struct plq110_secondary_args plq110_secondary;
extern const unsigned char plq110_secondary_end[];

static __attribute__((naked, noinline, used)) void plq110_secondary_entry(void)
{
    __asm__ volatile(
        "msr daifset,#0xf\n"
        "adr x9,plq110_secondary_vectors\n"
        "msr vbar_el1,x9\n"
        "ldr x9,[x0,#32]\n"
        "msr cpacr_el1,x9\n"
        "isb\n"
        "ldp x2,x3,[x0,#16]\n"
        "ldp x0,x1,[x0]\n"
        "b plq110_os_enter\n"
        "1: mov w0,#2\n movk w0,#0x8400,lsl #16\n smc #0\n"
        "2: wfi\n b 2b\n"
        ".balign 2048\n"
        "plq110_secondary_vectors:\n"
        ".rept 16\n b 1b\n .balign 128\n .endr\n"
        ".globl plq110_secondary_end\n"
        "plq110_secondary_end:\n");
}

static int plq110_live_prepare(efi_boot_services *bs)
{
    static const struct plq110_live_source source = {
        (const void *)PLQ_LIVE_LOG_PA, (const void *)PLQ_LIVE_LENGTH_PA,
        (const void *)PLQ_LIVE_CURSOR_PA, (const void *)PLQ_LIVE_WRAPPED_PA,
    };
    const uintptr_t entry = (uintptr_t)&plq110_secondary_entry;
    const uintptr_t limit = (uintptr_t)plq110_secondary_end;
    if (limit <= entry || limit - entry > 4096 ||
        !rooted_translation(entry, 0) || !rooted_translation(limit - 1, 0) ||
        !rooted_translation((uintptr_t)&plq110_secondary, 0) ||
        !rooted_translation((uintptr_t)source.log, 0) ||
        !rooted_translation((uintptr_t)source.log + PLQ110_LIVE_CAPACITY - 1, 0) ||
        !rooted_translation((uintptr_t)source.length, 0) ||
        !rooted_translation((uintptr_t)source.ring_at, 0) ||
        !rooted_translation((uintptr_t)source.wrapped, 0) ||
        rooted_psci_features(PSCI_CPU_ON) != 0 ||
        rooted_psci_features(PSCI_AFFINITY_INFO) != 0) {
        return 0;
    }
    for (unsigned int i = 1; i < 8; ++i) {
        if (psci_call(PSCI_AFFINITY_INFO, ace6_cpu_affinity[i], 0, 0) != 1) {
            return 0;
        }
    }
    if (!bs->locate_protocol || bs->locate_protocol(&plq110_live_guid, 0, (void **)&plq110_live_usb) ||
        !plq110_live_usb || plq110_live_usb->version != PLQ110_LIVE_LOG_ABI ||
        !plq110_live_usb->prepare || !plq110_live_usb->serve || plq110_live_usb->prepare(&source)) {
        return 0;
    }
    clean_dcache(entry, limit);
    return 1;
}

static __attribute__((noreturn, noinline)) void plq110_live_run(uint64_t entry, uint64_t args,
                                                               uintptr_t slot, uint64_t grant)
{
    __asm__ volatile("msr daifset,#0xf" ::: "memory");
    plq110_secondary = (struct plq110_secondary_args){entry, args, slot, grant, READ_SYSREG(CPACR_EL1)};
    clean_dcache((uintptr_t)&plq110_secondary, (uintptr_t)(&plq110_secondary + 1));
    __asm__ volatile("dsb sy" ::: "memory");
    if (psci_call(PSCI_CPU_ON, ace6_cpu_affinity[7], (uintptr_t)&plq110_secondary_entry,
                  (uintptr_t)&plq110_secondary) == 0) {
        plq110_live_usb->serve();
    }
    plq110_os_reset();
}
