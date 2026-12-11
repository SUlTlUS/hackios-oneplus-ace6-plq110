/* SPDX-License-Identifier: MIT
 * DXE allocation test. ABL handed off a temporary Android boot image.
 * The runtime DT must specify the SMC conduit before staging this entry.
 */
#include <Library/TimerLib.h>
#define PLQ110_STR_(N) #N
#define PLQ110_STR(N) PLQ110_STR_(N)
#define PLQ110_CP_PREFIX "PLQ110 CP" PLQ110_STR(ACE6_LAUNCH_CHECKPOINT)

EFI_STATUS EFIAPI Ace6DiagnosticEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
  UINT64 Midr, Mpidr, El;
  (VOID)Image;
  (VOID)SystemTable;
  __asm__ volatile ("mrs %0, MIDR_EL1" : "=r" (Midr));
  __asm__ volatile ("mrs %0, MPIDR_EL1" : "=r" (Mpidr));
  __asm__ volatile ("mrs %0, CurrentEL" : "=r" (El));
  EFI_STATUS Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  BOOLEAN Match = !EFI_ERROR (Status) && Gop && Gop->Mode && Gop->Mode->Info &&
    Gop->Mode->FrameBufferBase == 0xfc800000ULL && Gop->Mode->FrameBufferSize >= 5088ULL * 2800 &&
    Gop->Mode->Info->HorizontalResolution == 1272 && Gop->Mode->Info->VerticalResolution == 2800 &&
    Gop->Mode->Info->PixelsPerScanLine == 1272 &&
    (Midr & 0xff00fff0ULL) == 0x51000010ULL && !(Mpidr & 0xff00ffffffULL) && (El >> 2) == 1;
  Line ("\r\nPLQ110 XNU 26 RAM diagnostic\r\n");
#ifdef PLQ110_USB_LOG
  Line (PLQ110_CP_PREFIX " board match=%u EL=%Lu MIDR=%Lx MPIDR=%Lx GOP=%r\r\n", (UINT32)Match, El>>2, Midr, Mpidr, Status);
  if (!EFI_ERROR(Status) && Gop && Gop->Mode && Gop->Mode->Info)
    Line ("GOP base=%Lx bytes=%Lu width=%u height=%u pitch_pixels=%u\r\n",
          Gop->Mode->FrameBufferBase, (UINT64)Gop->Mode->FrameBufferSize, Gop->Mode->Info->HorizontalResolution,
          Gop->Mode->Info->VerticalResolution, Gop->Mode->Info->PixelsPerScanLine);
#endif
#if ACE6_LAUNCH_ENABLED
  if (Match) {
    LaunchEarlyLoader (Image);
  } else {
    Line ("PLQ110 platform mismatch; XNU skipped.\r\n");
  }
#else
  if (Match && HighRamMapProbe ()) {
    HighRamAllocationProbe ();  /* prints ownership and release results */
    Line ("PLQ110 RAM diagnostic complete; no XNU executed.\r\n");
  } else {
    Line ("PLQ110 platform or high RAM map mismatch; allocation skipped.\r\n");
  }
#endif
  Line ("PLQ110 display hold uses the Arm counter.\r\n");
#ifdef PLQ110_RESULT_SCREEN
  Line (PLQ110_CP_PREFIX " display hold requested for 30 seconds.\r\n");
  ShowResult (Gop, CheckpointPassed);
#ifdef PLQ110_USB_LOG
  Line (PLQ110_CP_PREFIX " RESULT %a\r\n", CheckpointPassed ? "PASS" : "STOP");
  UINT64 Begin = GetPerformanceCounter(), Hz = GetPerformanceCounterProperties(NULL,NULL);
  if ((Midr & 0xff00fff0ULL) == 0x51000010ULL && !(Mpidr & 0xff00ffffffULL) && (El >> 2) == 1)
    LogUsbServe (Image, SystemTable, CheckpointPassed);
  if (Hz && Hz <= 1000000000ULL)
    while (GetPerformanceCounter()-Begin < 30*Hz) MicroSecondDelay (1000);
#else
  MicroSecondDelay (30000000);
#endif
#else
  Line ("Requesting normal firmware reboot in 8 seconds.\r\n");
  MicroSecondDelay (8000000);
#endif
  register UINT64 X0 __asm__ ("x0") = 0x84000009; /* PSCI SYSTEM_RESET */
  __asm__ volatile ("smc #0" : "+r" (X0) : : "x1", "x2", "x3", "memory");
  Line ("PSCI reset returned; use the power key.\r\n");
  return EFI_DEVICE_ERROR;
}
