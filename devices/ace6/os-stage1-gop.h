/* SPDX-License-Identifier: MIT
 * Optional OS-only GOP diagnostics. Call only after the exact PLQ110 graphics
 * instance has been found and before the trusted child begins its EBS attempt.
 * All output goes through GOP Blt and stays inside the verified active image.
 */
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL *OsGop;
STATIC BOOLEAN OsGopSealed;
STATIC UINTN OsStage;
STATIC BOOLEAN OsErrorShown;
STATIC UINTN OsMarkerAt;
STATIC BOOLEAN OsMarkerDrop;

/* Digits, A..F, I, R and space in 5x7, using the same scale/fill technique as
   the previously tested CP20 result display. No framebuffer cursor or raw stores. */
STATIC CONST UINT8 OsFont[][7] = {
 {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,2,4,8,31},{30,1,1,14,1,1,30},
 {2,6,10,18,31,2,2},{31,16,16,30,1,1,30},{14,16,16,30,17,17,14},{31,1,2,4,8,8,8},
 {14,17,17,14,17,17,14},{14,17,17,15,1,1,14},{14,17,17,31,17,17,17},{30,17,17,30,17,17,30},
 {14,17,16,16,16,17,14},{30,17,17,17,17,17,30},{31,16,16,30,16,16,31},{31,16,16,30,16,16,16},
 {14,4,4,4,4,4,14},{30,17,17,30,20,18,17},{0,0,0,0,0,0,0}
};
#define OS_GLYPH_E 14
#define OS_GLYPH_F 15
#define OS_GLYPH_I 16
#define OS_GLYPH_R 17
#define OS_GLYPH_SPACE 18
#define OS_CELL 18
#define OS_X 132
#define OS_Y 650

STATIC BOOLEAN OsGopGeometry (EFI_GRAPHICS_OUTPUT_PROTOCOL *G)
{
  return G && G->Blt && G->Mode && G->Mode->Info &&
      G->Mode->FrameBufferBase==0xfc800000ULL && G->Mode->FrameBufferSize>=5088ULL*2800 &&
      G->Mode->Info->HorizontalResolution==1272 && G->Mode->Info->VerticalResolution==2800 &&
      G->Mode->Info->PixelsPerScanLine==1272;
}
STATIC BOOLEAN OsGopArm (EFI_GRAPHICS_OUTPUT_PROTOCOL *G)
{
  if (OsGopSealed || !OsGopGeometry(G)) return FALSE;
  OsGop=G;return TRUE;
}
STATIC VOID OsGopClose (VOID) {OsGopSealed=TRUE;OsGop=NULL;}
STATIC BOOLEAN OsBltBox (EFI_GRAPHICS_OUTPUT_BLT_PIXEL *P,UINTN X,UINTN Y,UINTN W,UINTN H)
{
  if (!W||!H||X>=1272||Y>=2800||W>1272-X||H>2800-Y) return FALSE;
  return !EFI_ERROR(OsGop->Blt(OsGop,P,EfiBltVideoFill,0,0,X,Y,W,H,0));
}
STATIC BOOLEAN OsLineGlyphs (CONST UINT8 *Codes,UINTN N,UINTN Y,EFI_GRAPHICS_OUTPUT_BLT_PIXEL *Ink)
{
  if (N>8) return FALSE;
  for (UINTN Col=0;Col<N;Col++) {
    if (Codes[Col]>=sizeof(OsFont)/sizeof(OsFont[0])) return FALSE;
    for (UINTN R=0;R<7;R++)
      for (UINTN C=0;C<5;C++)
        if ((OsFont[Codes[Col]][R]&(1U<<(4-C))) &&
            !OsBltBox(Ink,OS_X+(6*Col+C)*OS_CELL,Y+R*OS_CELL,OS_CELL,OS_CELL)) return FALSE;
  }
  return TRUE;
}
STATIC BOOLEAN OsGopDraw (UINTN Stage,BOOLEAN Error,UINT64 Status)
{
  if (OsGopSealed || !OsGopGeometry(OsGop) || Stage>255) return FALSE;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Back={18,14,12,0},Ink={210,230,100,0},R={0},B={0};
  UINT8 Label[6]={OS_GLYPH_E,OS_GLYPH_F,OS_GLYPH_I,OS_GLYPH_SPACE,(UINT8)(Stage>>4),(UINT8)(Stage&15)};
  if (Error) {Label[1]=OS_GLYPH_R;Label[2]=OS_GLYPH_R;Ink.Blue=20;Ink.Green=90;Ink.Red=250;}
  if (!OsBltBox(&Back,0,OS_Y-OS_CELL,1272,27*OS_CELL)||!OsLineGlyphs(Label,6,OS_Y,&Ink)) return FALSE;
  if (Error) {
    UINT8 Digits[8];
    for (UINTN Row=0;Row<2;Row++) {
      for(UINTN I=0;I<8;I++)Digits[I]=(UINT8)((Status>>(4*(15-(8*Row+I))))&15);
      if(!OsLineGlyphs(Digits,8,OS_Y+(Row+1)*9*OS_CELL,&Ink))return FALSE;
    }
  }
  /* Top-left E stroke and the adjacent known background, on the active surface. */
  if (EFI_ERROR(OsGop->Blt(OsGop,&R,EfiBltVideoToBltBuffer,OS_X+OS_CELL/2,OS_Y+OS_CELL/2,0,0,1,1,sizeof(R))) ||
      EFI_ERROR(OsGop->Blt(OsGop,&B,EfiBltVideoToBltBuffer,OS_X-OS_CELL/2,OS_Y+OS_CELL/2,0,0,1,1,sizeof(B))))return FALSE;
  return R.Red==Ink.Red && R.Green==Ink.Green && R.Blue==Ink.Blue &&
         B.Red==Back.Red && B.Green==Back.Green && B.Blue==Back.Blue;
}
STATIC VOID OsMark (UINTN Stage)
{
  if (!OsGopSealed && Stage>OsStage && Stage<=8) {OsStage=Stage;(VOID)OsGopDraw(Stage,FALSE,0);}
}
STATIC VOID OsBeforeError (UINTN Stage,EFI_STATUS Status)
{
  if (OsGopSealed || OsErrorShown) return;
  OsErrorShown=TRUE;
  if (!OsGopDraw(Stage,TRUE,Status)) return;
#ifndef PLQ110_OS_GOP_HOST
  /* Counter reads only. No timer deadline, boot-services delay or IRQ writes. */
  UINT64 Hz,Begin,Now;
  __asm__ volatile("mrs %0, cntfrq_el0":"=r"(Hz));
  __asm__ volatile("mrs %0, cntvct_el0":"=r"(Begin));
  if (Hz!=19200000 || Begin>MAX_UINT64-20*Hz) return;
  for (UINTN I=0; I<2000000000ULL; I++) {
    __asm__ volatile("mrs %0, cntvct_el0":"=r"(Now));
    if (Now<Begin || Now-Begin>=20*Hz) break;
  }
#endif
}

/* The paired child prints exactly this before cache cleaning and its *first*
   GetMemoryMap. No driver API can open GOP after that line, even on an EFI
   error or an unexpected child return. Match a whole line without allocating. */
STATIC VOID OsChildCharacter (CHAR8 C)
{
  STATIC CONST CHAR8 Ready[]="PLQ110 OS run " PLQ110_OS_RUN_ID " preparing ExitBootServices.";
  if (OsGopSealed || OsStage!=7) return;
  if (C=='\r') return;
  if (C=='\n') {
    if (!OsMarkerDrop && OsMarkerAt==sizeof(Ready)-1) {OsMark(8);OsGopClose();}
    OsMarkerDrop=FALSE;OsMarkerAt=0;return;
  }
  if (OsMarkerDrop) return;
  if (OsMarkerAt==sizeof(Ready)-1 || C!=Ready[OsMarkerAt]) {OsMarkerDrop=TRUE;return;}
  ++OsMarkerAt;
}
