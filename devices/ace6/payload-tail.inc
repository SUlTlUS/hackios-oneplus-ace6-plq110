/* SPDX-License-Identifier: MIT
 * The sole writer of this FD page is boot-tail.S. Ensure DXE has kept the
 * original Image tail reserved before looking at its bytes.
 */
STATIC EFI_STATUS GetImagePayload (VOID **Payload, UINTN *Bytes)
{
  CONST volatile UINT64 *Box = (CONST volatile UINT64 *)(UINTN)0xa73ff000;
  UINT64 Base = Box[1], Length = Box[2];
#ifdef PLQ110_USB_LOG
  Line ("Carrier mailbox tag=%Lx tail=%Lx bytes=%Lu\r\n", Box[0], Base, Length);
#endif
  if (Box[0] != 0x314c494154364341ULL || Base < 0xa8000000ULL ||
      Base >= 0xb8000000ULL || (Base & 15) || Length != PLQ110_XNUP_BYTES ||
      Length > 0xb8000000ULL - Base || Length > ACE6_PAYLOAD_RESERVATION - 0x100000)
    return EFI_INVALID_PARAMETER;
  UINTN Size = sizeof (MapBuffer), Key = 0, Stride = 0;
  UINT32 Version = 0;
  EFI_STATUS S = gBS->GetMemoryMap (&Size, (VOID *)MapBuffer, &Key, &Stride, &Version);
  if (EFI_ERROR (S) || Size > sizeof (MapBuffer) || Stride < sizeof (EFI_MEMORY_DESCRIPTOR) ||
      Size % Stride) return EFI_DEVICE_ERROR;
  for (UINTN At = 0; At < Size; At += Stride) {
    CONST EFI_MEMORY_DESCRIPTOR *D = (CONST VOID *)((CONST UINT8 *)MapBuffer + At);
#ifdef PLQ110_USB_LOG
    if (D->PhysicalStart <= Base && (Base-D->PhysicalStart)/4096 < D->NumberOfPages)
      Line ("Carrier map type=%u base=%Lx pages=%Lu\r\n", D->Type, D->PhysicalStart, D->NumberOfPages);
#endif
    if (D->Type != EfiReservedMemoryType || D->PhysicalStart > Base ||
        D->NumberOfPages > (MAX_UINT64 - D->PhysicalStart) / 4096) continue;
    if (Base + Length <= D->PhysicalStart + D->NumberOfPages * 4096) {
      *Payload = (VOID *)(UINTN)Base;
      *Bytes = (UINTN)Length;
      return EFI_SUCCESS;
    }
  }
  return EFI_NOT_FOUND;
}
