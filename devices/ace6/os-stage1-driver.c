/* SPDX-License-Identifier: MIT
 * PLQ110 OS launcher. A successful OS handoff never returns to this driver.
 * A child return, including EFI_SUCCESS, results only in a normal PSCI reset.
 */
#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DxeServicesLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/LoadedImage.h>
#define HAKIOS_ACE6_HIGH_RAM 1
#define HAKIOS_ACE6_EXPANDED_RAM 1
#define HAKIOS_ACE6_RAM_ROOT 1
#define ACE6_UEFI_TYPES 1
#include "early-loader-contract.h"
#include "OsTarget.h"

STATIC CONST volatile UINT64 OsSelector[3] = {0x314c534f36514c50ULL, ACE6_LAUNCH_MAGIC, PLQ110_OS_REQUEST};
STATIC UINT64 MapBuffer[8192];
STATIC volatile CHAR8 EarlyNotes[2048];
STATIC volatile UINTN NoteAt;
STATIC volatile UINT64 LastStage, LastStatus;

STATIC VOID EFIAPI OsNote (CHAR8 Ch)
{
  if (NoteAt < sizeof (EarlyNotes)) EarlyNotes[NoteAt++] = Ch;
}
STATIC __attribute__((noreturn,noinline)) VOID OsNormalReset (UINT64 Stage, EFI_STATUS Status)
{
  LastStage = Stage; LastStatus = Status;
  register UINT64 Fid __asm__ ("x0") = 0x84000009;
  __asm__ volatile ("dsb sy\n smc #0" : "+r"(Fid) : : "x1","x2","x3","memory");
  for (;;) __asm__ volatile ("wfe");
}
STATIC BOOLEAN OsMatch (VOID)
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL *G=NULL;
  UINT64 Midr,Mpidr,El;
  __asm__ volatile ("mrs %0, midr_el1" : "=r"(Midr));
  __asm__ volatile ("mrs %0, mpidr_el1" : "=r"(Mpidr));
  __asm__ volatile ("mrs %0, CurrentEL" : "=r"(El));
  if ((Midr & 0xff00fff0ULL)!=0x51000010 || (Mpidr&0xff00ffffffULL) || El!=4 ||
      EFI_ERROR(gBS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid,NULL,(VOID **)&G))) return FALSE;
  return G && G->Mode && G->Mode->Info && G->Mode->FrameBufferBase==0xfc800000ULL &&
         G->Mode->FrameBufferSize>=5088ULL*2800 && G->Mode->Info->HorizontalResolution==1272 &&
         G->Mode->Info->VerticalResolution==2800 && G->Mode->Info->PixelsPerScanLine==1272;
}
STATIC EFI_STATUS OsGetCarrier (VOID **Out)
{
  CONST volatile UINT64 *Box=(CONST volatile UINT64 *)(UINTN)0xa73ff000;
  UINT64 Base=Box[1],Len=Box[2];
  if (Box[0]!=0x314c494154364341ULL || Base<0xa8000000 || Base>=0xb8000000 ||
      (Base&15) || Len!=PLQ110_ROOT_XNUP_BYTES || Len>0xb8000000-Base ||
      Len>ACE6_PAYLOAD_RESERVATION-0x100000) return EFI_INVALID_PARAMETER;
  UINTN N=sizeof(MapBuffer),K=0,S=0;UINT32 V=0;
  EFI_STATUS St=gBS->GetMemoryMap (&N,(VOID *)MapBuffer,&K,&S,&V);
  if (EFI_ERROR(St)||N>sizeof(MapBuffer)||S<sizeof(EFI_MEMORY_DESCRIPTOR)||N%S||V!=EFI_MEMORY_DESCRIPTOR_VERSION)
    return EFI_DEVICE_ERROR;
  for (UINTN At=0;At<N;At+=S) {
    CONST EFI_MEMORY_DESCRIPTOR *D=(CONST VOID *)((CONST UINT8 *)MapBuffer+At);
    if (D->Type==EfiReservedMemoryType && D->PhysicalStart<=Base &&
        D->NumberOfPages<=(MAX_UINT64-D->PhysicalStart)/4096 &&
        Base+Len<=D->PhysicalStart+D->NumberOfPages*4096) {
      *Out=(VOID *)(UINTN)Base;return EFI_SUCCESS;
    }
  }
  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS OsHighWindow (VOID)
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR D;
  EFI_PHYSICAL_ADDRESS A=ACE6_KERNEL_BASE;
  UINT64 N=ACE6_KERNEL_END-ACE6_KERNEL_BASE;
  EFI_STATUS St=gDS->GetMemorySpaceDescriptor(A,&D);
  if (EFI_ERROR(St)||D.GcdMemoryType!=EfiGcdMemoryTypeNonExistent||D.BaseAddress>A||
      D.Length<N||A-D.BaseAddress>D.Length-N) return EFI_UNSUPPORTED;
  St=gDS->AddMemorySpace(EfiGcdMemoryTypeSystemMemory,A,N,EFI_MEMORY_UC|EFI_MEMORY_WC|EFI_MEMORY_WT|EFI_MEMORY_WB);
  if (EFI_ERROR(St)) return St;
  St=gBS->AllocatePages(AllocateAddress,EfiLoaderData,EFI_SIZE_TO_PAGES(N),&A);
  if (EFI_ERROR(St)) return St;
  return A==ACE6_KERNEL_BASE ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}
EFI_STATUS EFIAPI OsLauncherEntry (EFI_HANDLE Parent,EFI_SYSTEM_TABLE *ST)
{
  STATIC EFI_GUID Guid={0x6761479b,0x9b11,0x4a3c,{0xbc,0x80,0xaf,0xc5,0x5f,0xc2,0xe6,0x32}};
  STATIC struct ace6_launch_options Options;
  EFI_LOADED_IMAGE_PROTOCOL *L=NULL;EFI_HANDLE Child=NULL;VOID *Pe=NULL,*Carrier=NULL;
  UINTN PeBytes=0;EFI_PHYSICAL_ADDRESS A=ACE6_PAYLOAD_BASE;EFI_STATUS St;
  if (!Parent||!ST||ST->BootServices!=gBS||!gBS||!gDS||!OsMatch()) return EFI_UNSUPPORTED;
  if (OsSelector[1]!=ACE6_LAUNCH_MAGIC||OsSelector[2]!=PLQ110_OS_REQUEST) OsNormalReset(1,EFI_UNSUPPORTED);
  St=GetSectionFromAnyFv(&Guid,EFI_SECTION_RAW,0,&Pe,&PeBytes);
  if (EFI_ERROR(St)||!Pe||PeBytes!=PLQ110_OS_CHILD_BYTES||!plq110_sha256_matches(Pe,PeBytes,OsChildSha))
    OsNormalReset(2,EFI_COMPROMISED_DATA);
  St=OsGetCarrier(&Carrier);
  if (EFI_ERROR(St)||!Carrier||!ace6_payload_allows_checkpoint(Carrier,PLQ110_ROOT_XNUP_BYTES,OsSelector[2])||
      !plq110_sha256_matches(Carrier,PLQ110_ROOT_XNUP_BYTES,OsCarrierSha)) OsNormalReset(3,EFI_COMPROMISED_DATA);
  St=gBS->AllocatePages(AllocateAddress,EfiLoaderData,EFI_SIZE_TO_PAGES(ACE6_PAYLOAD_RESERVATION),&A);
  if (EFI_ERROR(St)||A!=ACE6_PAYLOAD_BASE) OsNormalReset(4,St);
  CopyMem((VOID *)(UINTN)A,Carrier,PLQ110_ROOT_XNUP_BYTES);
  if (!plq110_sha256_matches((VOID *)(UINTN)A,PLQ110_ROOT_XNUP_BYTES,OsCarrierSha)) OsNormalReset(5,EFI_CRC_ERROR);
  St=gBS->LoadImage(FALSE,Parent,NULL,Pe,PeBytes,&Child);
  if (EFI_ERROR(St)||!Child) OsNormalReset(6,St);
  St=gBS->HandleProtocol(Child,&gEfiLoadedImageProtocolGuid,(VOID **)&L);
  if (EFI_ERROR(St)||!L) OsNormalReset(7,St);
  Options.magic=ACE6_LAUNCH_MAGIC;Options.version=ACE6_LAUNCH_VERSION;Options.bytes=sizeof(Options);
  Options.payload_base=A;Options.payload_bytes=PLQ110_ROOT_XNUP_BYTES;Options.reservation_bytes=ACE6_PAYLOAD_RESERVATION;
  Options.checkpoint=OsSelector[2];Options.console_putc=(UINT64)(UINTN)&OsNote;Options.reserved=0;
  if (!ace6_launch_options_valid(&Options)) OsNormalReset(8,EFI_INVALID_PARAMETER);
  L->LoadOptions=&Options;L->LoadOptionsSize=sizeof(Options);
  St=gBS->FreePool(Pe);
  if (EFI_ERROR(St)) OsNormalReset(9,St);
  St=OsHighWindow();if (EFI_ERROR(St)) OsNormalReset(10,St);
  /* Nothing below StartImage may use Boot Services or claim an OS milestone. */
  St=gBS->StartImage(Child,NULL,NULL);
  OsNormalReset(11,St);
}
