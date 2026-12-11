/* SPDX-License-Identifier: MIT
 * CP14-specific appendix to the isolated PLQ110 root profile. XNU symbol
 * coordinates below apply only to the SHA-256 pinned by the parent profile.
 */
struct plq110_clock_stamp {
    uint64_t magic, cp, md0, dt_pa, ba_pa, dt_va, root, end, size, initialized;
};
_Static_assert(sizeof(struct plq110_clock_stamp)==80,"CP14 symbol binding layout");
static const volatile struct plq110_clock_stamp plq110_clock_profile = {
    0x3431544452364341ULL, 14, 0x90593c000ULL, 0x905d3c000ULL, 0x905d4c000ULL,
    0xfffffff009d3c000ULL, 0x90328e648ULL, 0x90328e658ULL, 0x90328e650ULL, 0x90328e660ULL
};

static inline int plq110_clock_stamp_valid(void)
{
    return plq110_clock_profile.magic==0x3431544452364341ULL && plq110_clock_profile.cp==14 &&
        plq110_clock_profile.md0==0x90593c000ULL && plq110_clock_profile.dt_pa==0x905d3c000ULL &&
        plq110_clock_profile.ba_pa==0x905d4c000ULL && plq110_clock_profile.dt_va==0xfffffff009d3c000ULL &&
        plq110_clock_profile.root==0x90328e648ULL && plq110_clock_profile.end==0x90328e658ULL &&
        plq110_clock_profile.size==0x90328e650ULL && plq110_clock_profile.initialized==0x90328e660ULL;
}

static inline int plq110_clock_readback_valid(uint64_t va, uint64_t n, uint64_t root, uint64_t end,
                                             uint64_t size, uint32_t initialized)
{
    return va==0xfffffff009d3c000ULL && n && n<=0x10000 && root==va && end==va+n && size==n && initialized==1;
}

#ifdef HAKIOS_ACE6_EARLY
/* Resident EFI data, never provided to XNU as boot_args. */
static volatile uint64_t plq110_clock_dt_va, plq110_clock_dt_len;
#endif
