// SPDX-License-Identifier: MIT
// PLQ110 diagnostic. Load one fixed EFI for inspection and never start it.
#include <Uefi.h>
#include <Library/PrintLib.h>
#include <Library/BaseLib.h>
#include <Library/DxeServicesLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/SerialPortLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/MemoryAttribute.h>
#include "LogUsb.h"
#include "SurveySubject.h"

STATIC UINT64 Map[8192];
STATIC CONST UINT32 Affinity[8] = {0,0x100,0x200,0x300,0x400,0x500,0x10000,0x10100};
typedef struct {UINT32 On, Off, Pending, Unknown;} SNAPSHOT;

STATIC VOID Line (CONST CHAR8 *Fmt, ...) {
  CHAR8 Out[224];
  VA_LIST Args;
  VA_START(Args,Fmt);
  UINTN N = AsciiVSPrint(Out,sizeof(Out),Fmt,Args);
  VA_END(Args);
  LogUsbRemember((UINT8 *)Out,N);
  SerialPortWrite((UINT8 *)Out,N);
}

// Fixed Standard Service calls. No caller can supply a function identifier.
#define PSCI_QUERY(NAME,ID) \
STATIC __attribute__((noinline)) UINT32 NAME (UINT32 Argument) { \
  register UINT64 R0 __asm__("x0") = (ID); \
  register UINT64 R1 __asm__("x1") = Argument; \
  register UINT64 R2 __asm__("x2") = 0; \
  register UINT64 R3 __asm__("x3") = 0; \
  __asm__ volatile("smc #0" : "+r"(R0),"+r"(R1),"+r"(R2),"+r"(R3) : : \
                   "x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","cc","memory"); \
  return (UINT32)R0; \
}
PSCI_QUERY(SurveyVersion,0x84000000U)
PSCI_QUERY(SurveyFeatures,0x8400000aU)
PSCI_QUERY(SurveyAffinity,0x84000004U)

STATIC SNAPSHOT Sample (BOOLEAN Available) {
  SNAPSHOT S = {0,0,0,0};
  for (UINTN I=0; I<8; I++) {
    UINT32 V = Available ? SurveyAffinity(Affinity[I]) : MAX_UINT32;
    UINT32 B = (UINT32)(1U<<I);
    if (V==0) S.On |= B;
    else if (V==1) S.Off |= B;
    else if (V==2) S.Pending |= B;
    else S.Unknown |= B;
  }
  return S;
}

STATIC __attribute__((noinline)) VOID ActiveFrame (UINTN *Sp, UINTN *Lr) {
  UINTN S,L;
  __asm__ volatile("mov %0, sp\n mov %1, x30" : "=r"(S),"=r"(L));
  *Sp=S; *Lr=L;
}

STATIC EFI_GUID AttrGuid = EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID;
STATIC EFI_GUID ChildGuid = {0x6761479b,0x9b11,0x4a3c,{0xbc,0x80,0xaf,0xc5,0x5f,0xc2,0xe6,0x32}};
STATIC EFI_GUID MetadataGuid = {0xd7e389f2,0x245d,0x4e69,{0x99,0x1f,0xc5,0xa1,0xf7,0xc2,0x05,0xd6}};

typedef struct {UINTN MetadataBytes,FileBytes; UINT32 Crc,Stage;} SOURCE_OBSERVATION;

// CalculateCrc32 from BaseLib is local code. This firmware contains no
// RuntimeDxe provider for the similarly named boot service.
STATIC __attribute__((noinline)) BOOLEAN CheckSubjectBuffer (VOID *Pe, UINTN N, UINT32 *Seen) {
  *Seen=0;
  if (Pe==NULL || N!=SUBJECT_FILE_BYTES) return FALSE;
  *Seen=CalculateCrc32(Pe,N);
  return *Seen==SUBJECT_CRC;
}

STATIC EFI_STATUS LoadSubject (EFI_HANDLE Parent, EFI_HANDLE *Child, SOURCE_OBSERVATION *Obs) {
  VOID *Pe=NULL,*Metadata=NULL;
  UINTN N=0,M=0;
  EFI_STATUS S=GetSectionFromAnyFv(&MetadataGuid,EFI_SECTION_RAW,0,&Metadata,&M);
  if (EFI_ERROR(S)) return S;
  Obs->MetadataBytes=M;
  if (Metadata==NULL) return EFI_COMPROMISED_DATA;
  BOOLEAN Matches=M==sizeof(SubjectMetadata) && CompareMem(Metadata,SubjectMetadata,M)==0;
  gBS->FreePool(Metadata);
  if (!Matches) return EFI_COMPROMISED_DATA;
  Obs->Stage=1;
  S=GetSectionFromAnyFv(&ChildGuid,EFI_SECTION_RAW,0,&Pe,&N);
  if (EFI_ERROR(S)) return S;
  Obs->FileBytes=N;
  Obs->Stage=2;
  BOOLEAN Valid=CheckSubjectBuffer(Pe,N,&Obs->Crc);
  if (!Valid) {
    if (Pe!=NULL) gBS->FreePool(Pe);
    return EFI_COMPROMISED_DATA;
  }
  Obs->Stage=3;
  S=gBS->LoadImage(FALSE,Parent,NULL,Pe,N,Child);
  gBS->FreePool(Pe);
  return S;
}

STATIC UINT32 Owner (UINTN Va, UINTN Width, UINTN Size, UINTN Stride) {
  UINT32 Id=MAX_UINT32;
  if (!Width || Va>MAX_UINTN-Width) return Id;
  for (UINTN P=0; P<Size; P+=Stride) {
    EFI_MEMORY_DESCRIPTOR *D=(VOID *)((UINT8 *)Map+P);
    if (D->NumberOfPages > (MAX_UINT64-D->PhysicalStart)/4096ULL) return MAX_UINT32;
    UINT64 End=D->PhysicalStart+D->NumberOfPages*4096ULL;
    if (D->PhysicalStart<=Va && Va+Width<=End) {
      if (Id!=MAX_UINT32) return MAX_UINT32;
      Id=D->Type;
    }
  }
  return Id;
}

// Only the five fixed, board-local subjects in Inspect() reach this function.
// AT does not load code, stack or context contents. Keep raw PAs off USB.
STATIC BOOLEAN Observe (UINTN Id, UINTN Va, UINTN Size, UINTN Stride,
                        EFI_MEMORY_ATTRIBUTE_PROTOCOL *Attr) {
  UINT64 Saved,R,W,After;
  __asm__ volatile("mrs %0, par_el1" : "=r"(Saved));
  __asm__ volatile("at s1e1r, %1\n isb\n mrs %0, par_el1" : "=&r"(R) : "r"(Va) : "memory");
  __asm__ volatile("at s1e1w, %1\n isb\n mrs %0, par_el1" : "=&r"(W) : "r"(Va) : "memory");
  __asm__ volatile("msr par_el1, %1\n isb\n mrs %0, par_el1" : "=&r"(After) : "r"(Saved) : "memory");
  UINT64 Page=Va&~4095ULL;
  BOOLEAN Read=!(R&1) && (R&0x0000fffffffff000ULL)==Page;
  BOOLEAN Write=!(W&1) && (W&0x0000fffffffff000ULL)==Page;
  UINT64 Flags=0;
  BOOLEAN Known=Read && Attr!=NULL && !EFI_ERROR(Attr->GetMemoryAttributes(Attr,Page,4096,&Flags));
  UINT32 Type=Owner(Va,1,Size,Stride);
  Line("VM PAGE id=%u r=%u w=%u type=%u attr=%u ro=%u xp=%u par=%u\r\n",
       (UINT32)Id,(UINT32)Read,(UINT32)Write,Type,(UINT32)Known,
       (UINT32)(Known && (Flags&EFI_MEMORY_RO)!=0),(UINT32)(Known && (Flags&EFI_MEMORY_XP)!=0),(UINT32)(After==Saved));
  return Read && After==Saved && Type>=EfiLoaderCode && Type<=EfiBootServicesData
      && ((Id!=2 && Id!=4) || Write) && (W&1 || Write);
}

STATIC BOOLEAN Inspect (EFI_HANDLE Parent) {
  EFI_HANDLE Child=NULL;
  EFI_LOADED_IMAGE_PROTOCOL *Li=NULL,*Self=NULL;
  EFI_MEMORY_ATTRIBUTE_PROTOCOL *Attr=NULL;
  UINT32 Ver=SurveyVersion(0);
  UINT32 Feature=(Ver>=0x10000 && Ver<0x80000000) ? SurveyFeatures(0x84000004) : MAX_UINT32;
  BOOLEAN Available=Feature==0;
  SNAPSHOT A=Sample(Available);
  Line("VM PSCI version=%x feature=%x\r\n",Ver,Feature);
  Line("VM CORES before on=%x off=%x pending=%x unknown=%x\r\n",A.On,A.Off,A.Pending,A.Unknown);
  SOURCE_OBSERVATION Source={0};
  EFI_STATUS Load=LoadSubject(Parent,&Child,&Source);
  Line("VM SOURCE stage=%u meta=%Lu file=%Lu crc=%08x\r\n",Source.Stage,
       (UINT64)Source.MetadataBytes,(UINT64)Source.FileBytes,Source.Crc);
  BOOLEAN Loaded=!EFI_ERROR(Load) && Child!=NULL;
  BOOLEAN Ok=FALSE,MapOk=FALSE,ImageOk=FALSE;
  UINTN Count=0,Stride=0,Size=sizeof(Map),Key=0;
  UINT32 Revision=0,Geometry=0;
  UINT64 Bytes=0;
  EFI_STATUS Protocol=EFI_NOT_STARTED,SelfProtocol=EFI_NOT_STARTED,Ms=EFI_NOT_STARTED;
  if (Loaded) Protocol=gBS->HandleProtocol(Child,&gEfiLoadedImageProtocolGuid,(VOID **)&Li);
  if (!EFI_ERROR(Protocol) && Li) {
    Bytes=Li->ImageSize;
    SelfProtocol=gBS->HandleProtocol(Parent,&gEfiLoadedImageProtocolGuid,(VOID **)&Self);
  }
  if (!EFI_ERROR(SelfProtocol) && Self) {
    UINTN B=(UINTN)Li->ImageBase, Own=(UINTN)Self->ImageBase, Sp=0, Lr=0;
    ActiveFrame(&Sp,&Lr);
    if (Li->ImageSize==SUBJECT_SIZE) Geometry|=1;
    if (B && !(B&4095) && B<=MAX_UINTN-SUBJECT_SIZE) Geometry|=2;
    if (Own && Self->ImageSize && Own<=MAX_UINTN-Self->ImageSize && Own<=Lr && Lr<Own+Self->ImageSize) Geometry|=4;
    if (Sp && !(Sp&15) && (Geometry&6)==6 && (Sp<B || Sp>=B+SUBJECT_SIZE)
        && (Sp<Own || Sp>=Own+Self->ImageSize)) Geometry|=8;
    ImageOk=Geometry==15;
    if (ImageOk) {
      if (EFI_ERROR(gBS->LocateProtocol(&AttrGuid,NULL,(VOID **)&Attr))) Attr=NULL;
      Ms=gBS->GetMemoryMap(&Size,(VOID *)Map,&Key,&Stride,&Revision);
      MapOk=!EFI_ERROR(Ms) && Size && Size<=sizeof(Map) && Stride>=sizeof(EFI_MEMORY_DESCRIPTOR)
            && Stride<=256 && !(Stride&7) && Size%Stride==0 && Revision==EFI_MEMORY_DESCRIPTOR_VERSION;
      if (MapOk) {
        UINTN Targets[5]={B+SUBJECT_STUB,B+SUBJECT_CALLER,B+SUBJECT_CTX,Lr,Sp};
        Ok=Owner(B+SUBJECT_CTX,SUBJECT_CTX_BYTES,Size,Stride)!=MAX_UINT32;
        for (UINTN I=0; I<5; I++) {
          BOOLEAN Good=Observe(I,Targets[I],Size,Stride,Attr);
          Ok=Ok && Good;
          Count++;
        }
      }
    }
  }
  EFI_STATUS Release=Child!=NULL ? gBS->UnloadImage(Child) : EFI_NOT_FOUND;
  SNAPSHOT Z=Sample(Available);
  Line("VM CORES after on=%x off=%x pending=%x unknown=%x\r\n",Z.On,Z.Off,Z.Pending,Z.Unknown);
  Line("VM LOAD status=%Lx protocol=%Lx self=%Lx bytes=%Lu geometry=%x map_status=%Lx\r\n",
       (UINT64)Load,(UINT64)Protocol,(UINT64)SelfProtocol,Bytes,Geometry,(UINT64)Ms);
  Line("VM INPUT loaded=%u layout=%u map=%u pages=%u unloaded=%u\r\n",
       (UINT32)Loaded,(UINT32)ImageOk,(UINT32)MapOk,(UINT32)Count,(UINT32)!EFI_ERROR(Release));
  Line("VM SCOPE xnu=0 started_child=0 storage=0\r\n");
  return Ok && Count==5 && !EFI_ERROR(Release) && Available && !A.Unknown && !Z.Unknown && (A.On&Z.On&1);
}

EFI_STATUS EFIAPI Ace6DiagnosticEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *SystemTable) {
  EFI_GRAPHICS_OUTPUT_PROTOCOL *G=NULL;
  UINT64 El,Midr,Mpidr,Daif,Sctlr;
  __asm__ volatile("mrs %0, CurrentEL" : "=r"(El));
  __asm__ volatile("mrs %0, MIDR_EL1" : "=r"(Midr));
  __asm__ volatile("mrs %0, MPIDR_EL1" : "=r"(Mpidr));
  __asm__ volatile("mrs %0, DAIF" : "=r"(Daif));
  __asm__ volatile("mrs %0, SCTLR_EL1" : "=r"(Sctlr));
  BOOLEAN Match=El==4 && Midr==0x514f0014 && Mpidr==0x80000000 && (Daif&0xc0)==0xc0 && (Sctlr&1)
     && !EFI_ERROR(gBS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid,NULL,(VOID **)&G))
     && G && G->Mode && G->Mode->Info && G->Mode->FrameBufferBase==0xfc800000
     && G->Mode->FrameBufferSize==14246400 && G->Mode->Info->HorizontalResolution==1272
     && G->Mode->Info->VerticalResolution==2800 && G->Mode->Info->PixelsPerScanLine==1272;
  Line("PLQ110 firmware survey v2\r\n");
  Line("VM BOARD match=%u\r\n",(UINT32)Match);
  BOOLEAN Passed=Match && Inspect(Image);
  Line("PLQ110 VMSURVEY RESULT %a\r\n",Passed?"PASS":"STOP");
  if (Match) LogUsbServe(Image,SystemTable,Passed);
  // Same final ordinary platform reset as the previously returned standalone diagnostic.
  register UINT64 Reset __asm__("x0")=0x84000009;
  __asm__ volatile("smc #0" : "+r"(Reset) : : "x1","x2","x3","memory");
  return EFI_DEVICE_ERROR;
}
