// SPDX-License-Identifier: MIT
// Local state of the registered PLQ110 EFI at the real saved kernel return.
#ifndef PLQ110_ROOTED_FW_STATE_H
#define PLQ110_ROOTED_FW_STATE_H

#define ROOTED_PSCI_QUERY(name,id) \
static __attribute__((noinline)) uint32_t name(uint32_t arg) { \
    register uint64_t x0 __asm__("x0")=(id), x1 __asm__("x1")=arg; \
    register uint64_t x2 __asm__("x2")=0,x3 __asm__("x3")=0; \
    __asm__ volatile("smc #0": "+r"(x0),"+r"(x1),"+r"(x2),"+r"(x3) :: \
        "x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","cc","memory"); \
    return (uint32_t)x0; \
}
ROOTED_PSCI_QUERY(rooted_psci_version,0x84000000U)
ROOTED_PSCI_QUERY(rooted_psci_features,0x8400000aU)
ROOTED_PSCI_QUERY(rooted_psci_affinity,0x84000004U)
#undef ROOTED_PSCI_QUERY

static __attribute__((noinline)) int rooted_cpu_state(const char *phase)
{
    static const uint32_t id[]={0,0x100,0x200,0x300,0x400,0x500,0x10000,0x10100};
    uint32_t on=0,off=0;
    if (READ_SYSREG(CurrentEL)!=4 || READ_SYSREG(MIDR_EL1)!=0x514f0014 ||
        READ_SYSREG(MPIDR_EL1)!=0x80000000 || (READ_SYSREG(DAIF)&0xc0)!=0xc0 ||
        rooted_psci_version(0)!=0x10001 || rooted_psci_features(0x84000004)!=0) return 0;
    for (unsigned i=0;i<8;i++) {
        uint32_t s=rooted_psci_affinity(id[i]);
        if (!s) on|=1u<<i;
        else if (s==1) off|=1u<<i;
    }
    print("ROOT CPUs %s on=%x off=%x\n",phase,(uint64_t)on,(uint64_t)off);
    return on==1 && off==0xfe;
}

static int rooted_owner(const void *map,uint64_t bytes,uint64_t stride,uint64_t addr,uint64_t width)
{
    unsigned matches=0;
    if (!width || addr>~0ULL-width) return 0;
    for (uint64_t k=0;k<bytes;k+=stride) {
        const efi_memory_descriptor *d=(const void *)((const uint8_t *)map+k);
        if (d->pages>(~0ULL-d->phys_start)/4096ULL) return 0;
        if (addr>=d->phys_start && addr+width<=d->phys_start+d->pages*4096ULL) {
            if (d->type<1 || d->type>4) return 0;
            matches++;
        }
    }
    return matches==1;
}

// Only invoked for this EFI's actual return stub, saved LR, context, or SP.
// The AT instructions do not load their target or write to it.
static __attribute__((noinline)) int rooted_translation(uint64_t va,int writable)
{
    uint64_t old,r,w,after;
    __asm__ volatile("mrs %0, par_el1":"=r"(old));
    __asm__ volatile("at s1e1r,%1\n isb\n mrs %0,par_el1":"=&r"(r):"r"(va):"memory");
    __asm__ volatile("at s1e1w,%1\n isb\n mrs %0,par_el1":"=&r"(w):"r"(va):"memory");
    __asm__ volatile("msr par_el1,%1\n isb\n mrs %0,par_el1":"=&r"(after):"r"(old):"memory");
    uint64_t pa=va&~4095ULL,mask=0x0000fffffffff000ULL;
    return old==after && !(r&1) && (r&mask)==pa && (w&1 ? !writable : (w&mask)==pa);
}

static __attribute__((noinline)) int rooted_frame(const void *map,uint64_t bytes,uint64_t stride,uint32_t rev)
{
    if (!map || !bytes || bytes>65536 || stride<sizeof(efi_memory_descriptor) ||
        stride>256 || (stride&7) || bytes%stride || rev!=1) return 0;
    uint64_t stub=(uintptr_t)&loader_return_stub,lr=loader_ctx[CTX_X19+11],
             ctx=(uintptr_t)loader_ctx, sp=loader_ctx[CTX_SP];
    if (!sp || (sp&15) || (lr&3) || (ctx&63) || (stub&63) ||
        (stub&0x1fffff)>0x1fffc0 || loader_ctx[CTX_PAR]!=READ_SYSREG(PAR_EL1) ||
        loader_ctx[CTX_PAR_VALID] || !(loader_ctx[CTX_SCTLR]&1)) return 0;
    const uint64_t va[]={stub,lr,ctx,ctx+sizeof(loader_ctx)-1,sp-16,sp};
    const unsigned width[]={64,4,sizeof(loader_ctx),1,16,8};
    for (unsigned i=0;i<6;i++) {
        if (!rooted_owner(map,bytes,stride,va[i],width[i]) ||
            !rooted_translation(va[i],i>=2)) return 0;
    }
    return 1;
}
// These are data symbols of the pinned, owned XNU image. The boot seed is
// different on every run, so validate the allowable layout and its extent.
static __attribute__((noinline)) int rooted_vm_globals(void)
{
    const uint64_t initial=0xfffffff009d50000ULL;
    uint64_t base=*(const volatile uint64_t *)(uintptr_t)0x9031cd028ULL;
    uint64_t end=*(const volatile uint64_t *)(uintptr_t)0x9031cd030ULL;
    uint64_t limit=*(const volatile uint64_t *)(uintptr_t)0x9031cd2e0ULL;
    uint64_t avail=*(const volatile uint64_t *)(uintptr_t)0x9031cd138ULL;
    return base>=initial && base-initial<=0x3fffc000ULL && !(base&0x3fffULL) &&
        end-base==0x181000000ULL && end==limit && avail>=0x905d50000ULL &&
        avail<0xa80000000ULL && !(avail&0x3fffULL) &&
        *(const volatile uint32_t *)(uintptr_t)0x9031cd120ULL==14 &&
        *(const volatile uint64_t *)(uintptr_t)0x90513fab0ULL==0;
}
#endif
