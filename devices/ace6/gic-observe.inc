/* SPDX-License-Identifier: MIT
 * FDT and the native EFI map must validate these access ranges at build time.
 * Never read ICC_IAR, GICC_IAR or any register that acknowledges an interrupt.
 * The register reads do not claim interrupt ownership.
 */
#define PLQ110_SYS_READ(Name, Dest) __asm__ volatile ("mrs %0, " #Name : "=r"(Dest) : : "memory")

STATIC BOOLEAN GicIdentityMapped (UINT64 Pa)
{
  UINT64 Saved, Result;
  __asm__ volatile ("mrs %0, par_el1" : "=r"(Saved));
  __asm__ volatile ("at s1e1r, %1\n isb\n mrs %0, par_el1"
                    : "=r"(Result) : "r"(Pa) : "memory");
  __asm__ volatile ("msr par_el1, %0\n isb" : : "r"(Saved) : "memory");
  return !(Result & 1) && (Result & 0x0000fffffffff000ULL) == (Pa & ~4095ULL);
}

STATIC BOOLEAN GicObserve (CONST CHAR8 *Phase)
{
  CONST UINT64 Dist = 0x16000000, Rd = 0x16080000, Sgi = Rd + 0x10000;
  CONST UINT32 Timer = 1U << 27;
  UINT64 Cpu, Sre, Ctl, Pmr, Bpr, En, Apr, Vctl, Daif;
  PLQ110_SYS_READ (MPIDR_EL1, Cpu);
  PLQ110_SYS_READ (ICC_SRE_EL1, Sre);
  if ((Cpu & 0xff00ffffffULL) || !(Sre & 1) || !GicIdentityMapped (Dist) ||
      !GicIdentityMapped (Rd) || !GicIdentityMapped (Sgi)) {
    Line ("PLQ110 GIC %a unavailable CPU/interface/mapping\r\n",Phase);
    return FALSE;
  }
  CONST UINT64 Typer = *(CONST volatile UINT64 *)(UINTN)(Rd+8);
  if (Typer >> 32) {
    Line ("PLQ110 GIC %a unavailable boot CPU affinity\r\n",Phase);
    return FALSE;
  }
  #define RD32(A) (*(CONST volatile UINT32 *)(UINTN)(A))
  CONST UINT32 Dctl = RD32(Dist), Dtype = RD32(Dist+4), Waker = RD32(Rd+0x14);
  CONST UINT32 Group = RD32(Sgi+0x80), Mod = RD32(Sgi+0xd00);
  CONST UINT32 Enabled = RD32(Sgi+0x100), Pending = RD32(Sgi+0x200), Active = RD32(Sgi+0x300);
  CONST UINT32 Prio = *(CONST volatile UINT8 *)(UINTN)(Sgi+0x400+27);
  #undef RD32
  PLQ110_SYS_READ (ICC_CTLR_EL1,Ctl);
  PLQ110_SYS_READ (ICC_PMR_EL1,Pmr);
  PLQ110_SYS_READ (ICC_BPR1_EL1,Bpr);
  PLQ110_SYS_READ (ICC_IGRPEN1_EL1,En);
  PLQ110_SYS_READ (ICC_AP1R0_EL1,Apr);
  PLQ110_SYS_READ (CNTV_CTL_EL0,Vctl);
  PLQ110_SYS_READ (DAIF,Daif);
  Line ("PLQ110 GIC %a D ctl=%x typer=%x rd=%Lx waker=%x\r\n",Phase,Dctl,Dtype,Typer,Waker);
  Line ("PLQ110 GIC %a PPI27 group=%u mod=%u enable=%u pending=%u active=%u prio=%x\r\n",
        Phase,!!(Group&Timer),!!(Mod&Timer),!!(Enabled&Timer),!!(Pending&Timer),!!(Active&Timer),Prio);
  Line ("PLQ110 GIC %a CPU sre=%Lx ctl=%Lx pmr=%Lx bpr=%Lx en=%Lx ap1r0=%Lx vctl=%Lx daif=%Lx\r\n",
        Phase,Sre,Ctl,Pmr,Bpr,En,Apr,Vctl,Daif);
  return TRUE;
}
#undef PLQ110_SYS_READ
