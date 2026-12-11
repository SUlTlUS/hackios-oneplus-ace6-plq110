/* SPDX-License-Identifier: MIT */
#include <Library/TimerLib.h>
#if ACE6_LAUNCH_ENABLED || !ACE6_RAM_MAP_PROBE || !ACE6_RAM_ALLOC_PROBE || ACE6_RAM_PATTERN_PROBE || ACE6_RAM_PROBE_BYTES != 0x180000000ULL
#error Expected the standalone 6 GiB allocation diagnostic
#endif

STATIC CONST volatile UINT64 AllocationProfile[] = {
  0x31434f4c4c413641ULL, ACE6_RAM_PROBE_BASE, ACE6_RAM_PROBE_BYTES,
  TEST_PAYLOAD_BASE, TEST_PAYLOAD_BYTES
};

/* The loader needs one low payload area. All kernel memory lives in the high window. */
STATIC BOOLEAN CheckAllocation (VOID)
{
  EFI_PHYSICAL_ADDRESS Low = TEST_PAYLOAD_BASE, High = ACE6_RAM_PROBE_BASE;
  UINTN Pages = EFI_SIZE_TO_PAGES (ACE6_RAM_PROBE_BYTES);
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR Space;
  EFI_STATUS Status = gDS->GetMemorySpaceDescriptor (High, &Space);
  BOOLEAN Owned = FALSE, Released = TRUE, HighClaimed = FALSE;
  Line ("HIGH GCD before=%r type=%u\r\n", Status, EFI_ERROR(Status) ? 0xffffffffU : Space.GcdMemoryType);
  if (EFI_ERROR (Status) || Space.GcdMemoryType != EfiGcdMemoryTypeNonExistent ||
      Space.BaseAddress > High || Space.Length < ACE6_RAM_PROBE_BYTES ||
      High - Space.BaseAddress > Space.Length - ACE6_RAM_PROBE_BYTES) return FALSE;
  Status = gBS->AllocatePages (AllocateAddress, EfiLoaderData, EFI_SIZE_TO_PAGES (TEST_PAYLOAD_BYTES), &Low);
  Line ("LOW payload=%Lx status=%r\r\n", Low, Status);
  if (EFI_ERROR (Status)) return FALSE;
  if (Low != TEST_PAYLOAD_BASE) goto Release;
  Line ("ADD HIGH base=%Lx bytes=%Lx; allocator may initialize pages.\r\n", High, (UINT64)ACE6_RAM_PROBE_BYTES);
  Status = gDS->AddMemorySpace (EfiGcdMemoryTypeSystemMemory, High, ACE6_RAM_PROBE_BYTES,
                                EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB);
  Line ("ADD HIGH=%r\r\n", Status);
  if (EFI_ERROR (Status)) goto Release;
  Status = gBS->AllocatePages (AllocateAddress, EfiLoaderData, Pages, &High);
  Line ("CLAIM HIGH base=%Lx bytes=%Lx status=%r\r\n", High, (UINT64)ACE6_RAM_PROBE_BYTES, Status);
  if (EFI_ERROR (Status)) goto Release;
  HighClaimed = TRUE;
  if (High != ACE6_RAM_PROBE_BASE) goto Release;
  UINTN Size = sizeof (MapBuffer), Key, Stride;
  UINT32 Version;
  Status = gBS->GetMemoryMap (&Size, (VOID *)MapBuffer, &Key, &Stride, &Version);
  if (EFI_ERROR (Status) || Size > sizeof (MapBuffer) ||
      Stride < sizeof (EFI_MEMORY_DESCRIPTOR) || Size % Stride != 0) goto Release;
  for (UINTN At = 0; At < Size; At += Stride) {
    EFI_MEMORY_DESCRIPTOR *D = (VOID *)((UINT8 *)MapBuffer + At);
    if (D->Type == EfiLoaderData && D->PhysicalStart == High && D->NumberOfPages == Pages) Owned = TRUE;
  }
  Line ("OWNERSHIP descriptor=%a\r\n", Owned ? "PASS" : "FAILED");
Release:
  if (HighClaimed) {
    Status = gBS->FreePages (High, Pages);
    Line ("RELEASE HIGH=%r\r\n", Status);
    if (EFI_ERROR (Status)) Released = FALSE;
  }
  Status = gBS->FreePages (Low, EFI_SIZE_TO_PAGES (TEST_PAYLOAD_BYTES));
  Line ("RELEASE LOW payload=%r\r\n", Status);
  if (EFI_ERROR (Status)) Released = FALSE;
  if (Owned && Released) Line ("ACE6 HIGH-RAM ALLOCATION PASS; low/high coexistence verified.\r\n");
  return Owned && Released;
}

EFI_STATUS EFIAPI Ace6DiagnosticEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
  UINT64 Midr, Mpidr, El;
  __asm__ volatile ("mrs %0, MIDR_EL1" : "=r" (Midr));
  __asm__ volatile ("mrs %0, MPIDR_EL1" : "=r" (Mpidr));
  __asm__ volatile ("mrs %0, CurrentEL" : "=r" (El));
  EFI_STATUS Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  BOOLEAN Match = !EFI_ERROR (Status) && Gop && Gop->Mode && Gop->Mode->Info &&
    Gop->Mode->FrameBufferBase == 0xfc800000ULL && Gop->Mode->FrameBufferSize >= 5088ULL * 2800 &&
    Gop->Mode->Info->HorizontalResolution == 1272 && Gop->Mode->Info->VerticalResolution == 2800 &&
    Gop->Mode->Info->PixelsPerScanLine == 1272 &&
    (Midr & 0xff00fff0ULL) == 0x51000010ULL && !(Mpidr & 0xff00ffffffULL) && (El >> 2) == 1;
  Line ("PLQ110 6 GiB EFI allocation diagnostic\r\n");
  BOOLEAN Passed = Match && AllocationProfile[0] == 0x31434f4c4c413641ULL &&
    AllocationProfile[1] == 0x900000000ULL && AllocationProfile[2] == 0x180000000ULL &&
    HighRamMapProbe () && CheckAllocation ();
  Line ("PLQ110 ALLOC6 RESULT %a\r\n", Passed ? "PASS" : "STOP");
  if (Match) {
    LogUsbServe (Image, SystemTable, Passed);
  }
  register UINT64 Reset __asm__ ("x0") = 0x84000009; /* PSCI SYSTEM_RESET */
  __asm__ volatile ("smc #0" : "+r" (Reset) : : "x1", "x2", "x3", "memory");
  return EFI_DEVICE_ERROR;
}
