/* SPDX-License-Identifier: MIT
 * PLQ110 OS DXE only. Do not include in checkpoint firmware.
 * The OS takes ownership of the boot CPU's non-secure virtual timer only.
 * No GIC interrupt acknowledgement, pending clear or deadline write is needed.
 */
#ifndef PLQ110_OS_TIMER_HOST
#define OS_REG(R) ({ UINT64 V_; __asm__ volatile ("mrs %0, " #R : "=r"(V_) : : "memory"); V_; })
#define OS_RD32(A) (*(CONST volatile UINT32 *)(UINTN)(A))
#define OS_RD64(A) (*(CONST volatile UINT64 *)(UINTN)(A))
#define OS_CTL(V) do { UINT64 V_ = (V); __asm__ volatile ("msr cntv_ctl_el0, %0\n isb" : : "r"(V_) : "memory"); } while (0)
#define OS_MASK_IRQ_FIQ() __asm__ volatile ("msr daifset, #3\n isb" : : : "memory")

STATIC BOOLEAN
OsMappedIo (UINTN Address)
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR D;
  UINT64 Saved, Result, Restored;
  if (EFI_ERROR (CoreGetMemorySpaceDescriptor (Address, &D)) ||
      D.GcdMemoryType != EfiGcdMemoryTypeMemoryMappedIo || D.BaseAddress > Address ||
      D.Length < 4096 || Address - D.BaseAddress > D.Length - 4096) {
    return FALSE;
  }
  Saved = OS_REG (PAR_EL1);
  __asm__ volatile ("at s1e1r, %1\n isb\n mrs %0, par_el1"
                    : "=&r"(Result) : "r"(Address) : "memory");
  __asm__ volatile ("msr par_el1, %1\n isb\n mrs %0, par_el1"
                    : "=&r"(Restored) : "r"(Saved) : "memory");
  return Restored == Saved && !(Result & 1U) &&
         (Result & 0x0000fffffffff000ULL) == Address;
}
#endif

typedef struct {
  UINT64 Control;
  UINT64 Compare;
  BOOLEAN Changed;
} PLQ110_OS_TIMER;

STATIC BOOLEAN
OsTimerIsolated (VOID)
{
  CONST UINTN Rd = 0x16080000, Sgi = Rd + 0x10000;
  CONST UINT32 Bit = 1U << 27;
  if (OS_REG (CurrentEL) != 4 || (OS_REG (MPIDR_EL1) & 0xff00ffffffULL) ||
      (OS_REG (DAIF) & 0xc0) != 0xc0 || !(OS_REG (ICC_SRE_EL1) & 1) ||
      OS_REG (CNTFRQ_EL0) != 19200000 || OS_REG (ICC_IGRPEN1_EL1) != 0 ||
      OS_REG (ICC_RPR_EL1) != 0xff || OS_REG (ICC_AP1R0_EL1) != 0 ||
      !OsMappedIo (Rd) || !OsMappedIo (Sgi)) {
    return FALSE;
  }
  /* The redistributor frame must match the boot CPU and leave this level PPI
     Group 1 non-secure, disabled and inactive. A level pending bit may change
     when its timer output is deasserted. It must never be cleared by software. */
  return (OS_RD64 (Rd+8) >> 32) == 0 && (OS_RD32 (Rd+0x14) & 6) == 6 &&
         (OS_RD32 (Sgi+0x80) & Bit) != 0 && (OS_RD32 (Sgi+0xd00) & Bit) == 0 &&
         (OS_RD32 (Sgi+0xc04) & (2U << ((27-16)*2))) == 0 &&
         (OS_RD32 (Sgi+0x100) & Bit) == 0 && (OS_RD32 (Sgi+0x300) & Bit) == 0;
}

STATIC BOOLEAN
OsTimerRestore (PLQ110_OS_TIMER *T)
{
  if (!T->Changed) {
    return TRUE;
  }
  /* Never re-enable delivery if there was an unexpected competing change. */
  if (!OsTimerIsolated () || OS_REG (CNTV_CVAL_EL0) != T->Compare) {
    return FALSE;
  }
  UINT64 Live = OS_REG (CNTV_CTL_EL0) & 3;
  if (Live != 2 && Live != (T->Control & 3)) {
    return FALSE;
  }
  OS_CTL (T->Control & 3);
  if ((OS_REG (CNTV_CTL_EL0) & 3) != (T->Control & 3) ||
      OS_REG (CNTV_CVAL_EL0) != T->Compare || !OsTimerIsolated ()) {
    return FALSE;
  }
  T->Changed = FALSE;
  return TRUE;
}

STATIC EFI_STATUS
OsTimerQuiesce (PLQ110_OS_TIMER *T)
{
  T->Changed = FALSE;
  if (!OsTimerIsolated ()) {
    return EFI_UNSUPPORTED;
  }
  T->Control = OS_REG (CNTV_CTL_EL0);
  T->Compare = OS_REG (CNTV_CVAL_EL0);
  if ((T->Control & ~7ULL) || ((T->Control & 1) &&
      (T->Control != 5 || T->Compare > OS_REG (CNTVCT_EL0) ||
       !(OS_RD32 (0x16090200) & (1U << 27))))) {
    return EFI_UNSUPPORTED;
  }
  if ((T->Control & 3) != 2) {
    T->Changed = TRUE;
    OS_CTL (2); /* IMASK=1, ENABLE=0. ISTATUS is read-only and undefined here. */
  }
  if ((OS_REG (CNTV_CTL_EL0) & 3) != 2 ||
      OS_REG (CNTV_CVAL_EL0) != T->Compare || !OsTimerIsolated ()) {
    if (!OsTimerRestore (T)) {
      return EFI_ABORTED;
    }
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

/* Full implementation of the UEFI boot service for this restricted firmware.
   Keep the normal DXE table update procedure usable from initial dispatch. */
STATIC EFI_STATUS EFIAPI
OsBootCalculateCrc32 (VOID *Data, UINTN Length, UINT32 *Result)
{
  if (Data == NULL || Length == 0 || Result == NULL ||
      (Length - 1) > MAX_UINTN - (UINTN)Data) {
    return EFI_INVALID_PARAMETER;
  }
  *Result = CalculateCrc32 (Data, Length);
  return EFI_SUCCESS;
}

STATIC BOOLEAN
OsInterruptMaskFinal (VOID)
{
  OS_MASK_IRQ_FIQ ();
  return (OS_REG (DAIF) & 0xc0) == 0xc0;
}
