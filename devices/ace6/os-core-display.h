/* SPDX-License-Identifier: MIT
 * Two small, optional phase labels for the fixed PLQ110 diagnostic DXE Core.
 * No firmware allocation, debug channel, controller setup or remapping.
 * Each failed qualification leaves the framebuffer completely untouched.
 */
#define OD_HEAP    0xbe360000ULL
#define OD_HEAPEND 0xc8400000ULL
#define OD_FB      0xfc800000ULL
#define OD_N       0x02b00000ULL
#define OD_STRIDE  5088U
#define OD_VIEW    (5088ULL*2800ULL)
#define OD_W       64U
#define OD_H       48U
#define OD_Y       48U
STATIC BOOLEAN mOsCoreDisplayQualified;

STATIC __attribute__((noinline)) BOOLEAN
OsCoreTranslate (UINT64 A, BOOLEAN Write)
{
  UINT64 Result;
  if (Write) {
    __asm__ volatile ("at s1e1w, %1\n isb\n mrs %0, par_el1" : "=&r"(Result) : "r"(A) : "memory");
  } else {
    __asm__ volatile ("at s1e1r, %1\n isb\n mrs %0, par_el1" : "=&r"(Result) : "r"(A) : "memory");
  }
  /* Fixed SEC MAIR encodings: normal WB heap and normal WT splash. */
  return !(Result & 1U) && (Result >> 56)==(Write?0xbbU:0xffU) &&
         (Result & 0x000ffffffffff000ULL)==(A & ~0xfffULL);
}
STATIC BOOLEAN
OsCoreDisplayCpu (VOID)
{
  UINT64 Mi,Mp,El,Sc;
  __asm__ volatile ("mrs %0, midr_el1\n mrs %1, mpidr_el1\n mrs %2, CurrentEL\n mrs %3, sctlr_el1" :
                    "=&r"(Mi),"=&r"(Mp),"=&r"(El),"=&r"(Sc) :: "memory");
  return Mi==0x514f0014ULL && Mp==0x80000000ULL && El==4 && (Sc & 1);
}
STATIC BOOLEAN
OsCoreHobAllows (CONST VOID *HobStart)
{
  CONST EFI_HOB_HANDOFF_INFO_TABLE *H=HobStart;
  UINT64 Cursor=OD_HEAP,End;
  UINTN Found=0,Count=0;
  if ((UINTN)H!=OD_HEAP || !OsCoreTranslate(OD_HEAP,FALSE)) return FALSE;
  if (H->Header.HobType!=EFI_HOB_TYPE_HANDOFF || H->Header.HobLength!=sizeof(*H) ||
      H->Header.Reserved || H->Version!=EFI_HOB_HANDOFF_TABLE_VERSION || H->BootMode!=BOOT_WITH_DEFAULT_SETTINGS ||
      H->EfiMemoryBottom!=OD_HEAP || H->EfiMemoryTop!=OD_HEAPEND ||
      H->EfiFreeMemoryTop>OD_HEAPEND || H->EfiFreeMemoryBottom>H->EfiFreeMemoryTop) return FALSE;
  End=H->EfiEndOfHobList;
  if (End<OD_HEAP+sizeof(*H) || End>OD_HEAP+0x10000-sizeof(EFI_HOB_GENERIC_HEADER) ||
      (End & 7) || H->EfiFreeMemoryBottom!=End+sizeof(EFI_HOB_GENERIC_HEADER)) return FALSE;
  for (UINT64 A=OD_HEAP;A<End+sizeof(EFI_HOB_GENERIC_HEADER);A+=4096)
    if (!OsCoreTranslate(A,FALSE)) return FALSE;
  while (Cursor<End) {
    CONST EFI_HOB_GENERIC_HEADER *E=(CONST VOID *)(UINTN)Cursor;
    UINTN Len=E->HobLength;
    if (++Count>1024 || E->Reserved || Len<sizeof(*E) || (Len&7) || Len>End-Cursor ||
        E->HobType==EFI_HOB_TYPE_END_OF_HOB_LIST ||
        (E->HobType==EFI_HOB_TYPE_HANDOFF && Cursor!=OD_HEAP)) return FALSE;
    if (E->HobType==EFI_HOB_TYPE_RESOURCE_DESCRIPTOR) {
      CONST EFI_HOB_RESOURCE_DESCRIPTOR *R=(CONST VOID *)E;
      if (Len!=sizeof(*R) || R->ResourceLength>MAX_UINT64-R->PhysicalStart) return FALSE;
      if (R->PhysicalStart<OD_FB+OD_N && OD_FB<R->PhysicalStart+R->ResourceLength) {
        if (R->PhysicalStart!=OD_FB || R->ResourceLength!=OD_N ||
            R->ResourceType!=EFI_RESOURCE_MEMORY_RESERVED || R->ResourceAttribute!=0x703c07ULL || Found++) return FALSE;
      }
    } else if (E->HobType==EFI_HOB_TYPE_MEMORY_ALLOCATION) {
      CONST EFI_HOB_MEMORY_ALLOCATION *A=(CONST VOID *)E;
      if (Len<sizeof(*A) || A->AllocDescriptor.MemoryLength>MAX_UINT64-A->AllocDescriptor.MemoryBaseAddress)
        return FALSE;
      if (A->AllocDescriptor.MemoryBaseAddress<OD_FB+OD_N &&
          OD_FB<A->AllocDescriptor.MemoryBaseAddress+A->AllocDescriptor.MemoryLength) return FALSE;
    } else if (E->HobType==EFI_HOB_TYPE_RESOURCE_DESCRIPTOR2) {
      /* Not produced by this SEC. Don't overlook an extended overlapping resource. */
      return FALSE;
    }
    Cursor+=Len;
  }
  CONST EFI_HOB_GENERIC_HEADER *Last=(CONST VOID *)(UINTN)End;
  return Found==1 && !Last->Reserved && Last->HobType==EFI_HOB_TYPE_END_OF_HOB_LIST &&
         Last->HobLength==sizeof(*Last);
}

STATIC __attribute__((noinline)) BOOLEAN
OsCorePixelsReady (UINTN Stage)
{
  /* Span of each pixel row is preflighted before the first store. Both ends
   * are checked because a row can cross a 4 KiB page. Only two fixed labels. */
  UINTN X=(Stage==1)?1104:1184;
  if (Stage!=1 && Stage!=2) return FALSE;
  for (UINTN Y=0;Y<OD_H;Y++) {
    UINT64 A=OD_FB+(OD_Y+Y)*OD_STRIDE+4*X,B=A+4*OD_W-1;
    if (A<OD_FB || B>=OD_FB+OD_VIEW || !OsCoreTranslate(A,TRUE) ||
        ((A>>12)!=(B>>12) && !OsCoreTranslate(B,TRUE))) return FALSE;
  }
  return TRUE;
}

STATIC __attribute__((noinline)) VOID
OsCoreWriteDigits (UINTN Stage)
{
  UINTN X=(Stage==1)?1104:1184;
  CONST UINT8 D[5]={6,5,5,5,6}, One[5]={2,6,2,2,7}, Two[5]={7,1,7,4,7};
  CONST UINT8 *Number=(Stage==1)?One:Two;
  for (UINTN Y=0;Y<OD_H;Y++) {
    volatile UINT32 *At=(volatile UINT32 *)(UINTN)(OD_FB+(OD_Y+Y)*OD_STRIDE+4*X);
    for (UINTN I=0;I<OD_W;I++) {
      UINT32 Ink=0x00101010;
      if (Y>=4 && Y<44) {
        UINTN Row=(Y-4)/8;
        if ((I>=4 && I<28 && ((D[Row]>>(2-(I-4)/8))&1)) ||
            (I>=36 && I<60 && ((Number[Row]>>(2-(I-36)/8))&1))) Ink=0x00ffffff;
      }
      At[I]=Ink;
    }
  }
  __asm__ volatile ("dsb sy" ::: "memory");
}

STATIC __attribute__((noinline)) VOID
OsCoreDisplayMark (VOID *HobStart, UINTN Stage)
{
  UINT64 Saved,Restored;
  if ((Stage!=1 && Stage!=2) || !OsCoreDisplayCpu()) return;
  __asm__ volatile ("mrs %0, par_el1" : "=r"(Saved) :: "memory");
  BOOLEAN Good=FALSE;
  if (Stage==1) {
    mOsCoreDisplayQualified=FALSE;
    Good=OsCoreHobAllows(HobStart);
  } else if (mOsCoreDisplayQualified) {
    /* The PI core has copied the original HOB list by this point. Use its
     * live GCD map in addition to the saved SEC qualification. */
    EFI_GCD_MEMORY_SPACE_DESCRIPTOR Desc;
    if (!EFI_ERROR(CoreGetMemorySpaceDescriptor(OD_FB,&Desc)) &&
        Desc.GcdMemoryType==EfiGcdMemoryTypeReserved && Desc.BaseAddress<=OD_FB &&
        Desc.Length>=OD_N && OD_FB-Desc.BaseAddress<=Desc.Length-OD_N) Good=TRUE;
  }
  if (Good) Good=OsCorePixelsReady(Stage);
  __asm__ volatile ("msr par_el1, %1\n isb\n mrs %0, par_el1" : "=&r"(Restored) : "r"(Saved) : "memory");
  if (Restored!=Saved || !Good) {
    mOsCoreDisplayQualified=FALSE;
    return;
  }
  OsCoreWriteDigits(Stage);
  if (Stage==1) mOsCoreDisplayQualified=TRUE;
}
