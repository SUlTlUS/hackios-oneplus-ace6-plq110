/* SPDX-License-Identifier: MIT
 * Use only after the boot CPU/EL, SRE, affinity and three identity mappings
 * passed GicObserve. No interrupt is enabled, acknowledged or cleared here.
 * Do not call firmware or print until the prior timer control/deadline is back.
 */
#ifndef PLQ110_TIMER_HOST_TEST
#define VREAD(R) ({ UINT64 V_; __asm__ volatile ("mrs %0, " #R : "=r"(V_) : : "memory"); V_; })
#define VWRITE(R, V) do { UINT64 W_ = (V); __asm__ volatile ("msr " #R ", %0\n isb" : : "r"(W_) : "memory"); } while (0)
#define VRD32(A) (*(CONST volatile UINT32 *)(UINTN)(A))
#endif

typedef struct {
  UINT64 Counter, Control, Compare;
  UINT32 Enabled, Pending, Active;
} PLQ110_VT_SAMPLE;

STATIC VOID VtimerSample (PLQ110_VT_SAMPLE *S)
{
  CONST UINT64 Sgi = 0x16090000;
  S->Counter = VREAD(CNTVCT_EL0);
  S->Control = VREAD(CNTV_CTL_EL0);
  S->Compare = VREAD(CNTV_CVAL_EL0);
  S->Enabled = (VRD32(Sgi+0x100) >> 27) & 1;
  S->Pending = (VRD32(Sgi+0x200) >> 27) & 1;
  S->Active  = (VRD32(Sgi+0x300) >> 27) & 1;
}

/* Use the architectural deadline. Reject a stopped or backwards counter.
 * The absolute software cap still permits a bounded return if the host
 * emulates forward motion too slowly to complete the requested interval.
 */
STATIC BOOLEAN VtimerWait (UINT64 When)
{
  UINT64 Last = VREAD(CNTVCT_EL0);
  if (Last >= When) return TRUE;
  if (When-Last > 19200000/50) return FALSE;
  UINTN Stalled = 0;
  for (UINTN Chunk = 0; Chunk < 131072; ++Chunk) {
    UINT64 Now = Last;
    for (UINTN I = 0; I < 256; ++I) {
      UINT64 Prev = Now;
      Now = VREAD(CNTVCT_EL0);
      if (Now < Prev) return FALSE;
      if (Now >= When) return TRUE;
    }
    Stalled = Now == Last ? Stalled+1 : 0;
    if (Stalled >= 64) return FALSE;
    Last = Now;
  }
  return FALSE;
}

STATIC __attribute__((noinline)) BOOLEAN VtimerProbe (VOID)
{
  PLQ110_VT_SAMPLE S[5];
  CONST CHAR8 *Phase[] = {"BEFORE","MASKED","FUTURE","EXPIRED","RESTORED"};
  CONST UINT64 Sgi = 0x16090000;
  UINT64 Hz = VREAD(CNTFRQ_EL0), Mask = VREAD(DAIF), En = VREAD(ICC_IGRPEN1_EL1);
  UINT64 Rpr = VREAD(ICC_RPR_EL1), Apr = VREAD(ICC_AP1R0_EL1);
  UINT32 Cfg = (VRD32(Sgi+0xc04) >> (2*(27-16)+1)) & 1;
  UINT32 Group = (VRD32(Sgi+0x80) >> 27) & 1;
  UINT32 Wake = VRD32(0x16080014) & 6;
  VtimerSample (&S[0]);
  Line ("PLQ110 VT guard hz=%Lu daif=%Lx group1=%Lx rpr=%Lx apr=%Lx edge=%u group=%u wake=%u\r\n",
        Hz, Mask, En, Rpr, Apr, Cfg, Group, Wake);
  if (Hz != 19200000 || (Mask & 0xc0)!=0xc0 || En || Rpr!=0xff || Apr || Cfg || !Group || Wake!=6 ||
      S[0].Enabled || S[0].Active || !S[0].Pending || S[0].Control!=5 || S[0].Compare>S[0].Counter ||
      S[0].Counter>MAX_UINT64-2*Hz) {
    Line ("PLQ110 VT skipped: original expired and isolated timer required\r\n");
    return FALSE;
  }
  BOOLEAN Ok = TRUE;
  VWRITE(CNTV_CTL_EL0,3);                        /* mask local timer output */
  Ok = VtimerWait(VREAD(CNTVCT_EL0)+Hz/10000);
  VtimerSample (&S[1]);
  UINT64 Deadline = VREAD(CNTVCT_EL0)+Hz/100;    /* 10 ms */
  VWRITE(CNTV_CVAL_EL0,Deadline);
  VWRITE(CNTV_CTL_EL0,1);                        /* PPI27 & Group 1 stay disabled */
  Ok = VtimerWait(VREAD(CNTVCT_EL0)+Hz/10000) && Ok;
  VtimerSample (&S[2]);
  UINT64 WaitTarget = Deadline+Hz/10000;
  BOOLEAN Crossed = VtimerWait(WaitTarget);
  Ok = Crossed && Ok;
  VtimerSample (&S[3]);
  /* No exit between the first timer write and this unconditional restore. */
  VWRITE(CNTV_CTL_EL0,3);
  VWRITE(CNTV_CVAL_EL0,S[0].Compare);
  VWRITE(CNTV_CTL_EL0,S[0].Control & 3);
  Ok = VtimerWait(VREAD(CNTVCT_EL0)+Hz/10000) && Ok;
  VtimerSample (&S[4]);
  Ok = Ok && VREAD(DAIF)==Mask && VREAD(ICC_IGRPEN1_EL1)==En &&
       VREAD(ICC_RPR_EL1)==Rpr && VREAD(ICC_AP1R0_EL1)==Apr &&
       (VRD32(0x16080014)&6)==Wake;
  for (UINTN I=0; I<5; ++I) {
    if (S[I].Enabled || S[I].Active || (I && S[I].Counter<=S[I-1].Counter)) Ok=FALSE;
    Line ("PLQ110 VT %a count=%Lx ctl=%Lx cval=%Lx enabled=%u pending=%u active=%u\r\n",
          Phase[I],S[I].Counter,S[I].Control,S[I].Compare,S[I].Enabled,S[I].Pending,S[I].Active);
  }
  Line ("PLQ110 VT wait target=%Lx actual=%Lx crossed=%u\r\n",WaitTarget,S[3].Counter,(UINT32)Crossed);
  Ok = Ok && S[3].Counter>=WaitTarget && S[1].Control==7 && S[1].Compare==S[0].Compare &&
       S[2].Control==1 && S[2].Compare==Deadline && S[2].Counter<Deadline &&
       S[3].Control==5 && S[3].Compare==Deadline && S[3].Counter>=Deadline &&
       S[4].Control==S[0].Control && S[4].Compare==S[0].Compare && S[4].Pending==S[0].Pending;
  Line ("PLQ110 VT deadline cycle and restore %a\r\n",Ok ? "PASS" : "STOP");
  return Ok;
}
