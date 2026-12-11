/* SPDX-License-Identifier: MIT
 * Read the actual CPU inputs needed for early XNU cache identification.
 * Select only implemented cache levels. CSSELR changes the register view;
 * this code does no cache, TLB, memory-system or interrupt maintenance.
 */
#define INV_RD(R) ({ UINT64 V_; __asm__ volatile ("mrs %0, " #R : "=r"(V_) : : "memory"); V_; })
#define INV_SEL(S) __asm__ volatile("msr CSSELR_EL1,%0\n isb" : : "r"((UINT64)(S)) : "memory")
STATIC __attribute__((noinline)) BOOLEAN CpuCacheObserve (VOID)
{
  UINT64 D=INV_RD(DAIF), Mpidr=INV_RD(MPIDR_EL1);
  if ((D&0xc0)!=0xc0 || (Mpidr&0xff00ffffffULL)) return FALSE;
  UINT64 Clidr=INV_RD(CLIDR_EL1), Old=INV_RD(CSSELR_EL1);
  UINT64 Ccs[14]; UINT32 Have=0;
  UINT64 Midr=INV_RD(MIDR_EL1), Dfr=INV_RD(ID_AA64DFR0_EL1), Mfr=INV_RD(ID_AA64MMFR2_EL1);
  UINT64 Isa=INV_RD(ID_AA64ISAR0_EL1), Kctl=INV_RD(CNTKCTL_EL1);
  Line ("PLQ110 CPU inventory midr=%Lx mpidr=%Lx dfr0=%Lx mmfr2=%Lx isar0=%Lx cntkctl=%Lx clidr=%Lx csselr=%Lx\r\n",
        Midr,Mpidr,Dfr,Mfr,Isa,Kctl,Clidr,Old);
  BOOLEAN End=FALSE;
  for (UINT32 L=0; L<7; ++L) {
    UINT32 Type=(UINT32)(Clidr>>(3*L))&7;
    if (!Type) End=TRUE;
    else if (End || Type>4) return FALSE;
  }
  for (UINT32 L=0; L<7; ++L) {
    UINT32 Type=(UINT32)(Clidr>>(3*L))&7;
    if (!Type) break;
    if (Type>=2) { UINT32 S=L*2; INV_SEL(S); Ccs[S]=INV_RD(CCSIDR_EL1); Have|=1U<<S; }
    if (Type==1 || Type==3) { UINT32 S=L*2+1; INV_SEL(S); Ccs[S]=INV_RD(CCSIDR_EL1); Have|=1U<<S; }
  }
  INV_SEL(Old);
  BOOLEAN Ok=INV_RD(CSSELR_EL1)==Old && INV_RD(DAIF)==D && Have!=0;
  for (UINT32 S=0; S<14; ++S) if (Have & (1U<<S))
    Line ("PLQ110 CPU cache sel=%u ccsidr=%Lx\r\n",S,Ccs[S]);
  Line ("PLQ110 CPU cache selector restored %a\r\n",Ok?"PASS":"STOP");
  return Ok;
}
#undef INV_RD
#undef INV_SEL
