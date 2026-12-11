/* SPDX-License-Identifier: MIT
 * Keep the final outcome still and readable without scrolling the console.
 * Only the loader has enough evidence to report a positive checkpoint.
 */
STATIC BOOLEAN CheckpointPassed;

STATIC VOID ShowResult (EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop, BOOLEAN Passed)
{
  STATIC CONST UINT8 Glyphs[][7] = {
    {30,17,17,30,16,16,16}, /* P */
    {14,17,17,31,17,17,17}, /* A */
    {15,16,16,14,1,1,30},   /* S */
    {31,4,4,4,4,4,4},       /* T */
    {14,17,17,17,17,17,14}  /* O */
  };
  STATIC CONST UINT8 PassWord[] = {0,1,2,2}, StopWord[] = {2,3,4,0};
  CONST UINT8 *Word = Passed ? PassWord : StopWord;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Ink = {230,230,230,0};
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Back = Passed ?
    (EFI_GRAPHICS_OUTPUT_BLT_PIXEL){28,72,8,0} : (EFI_GRAPHICS_OUTPUT_BLT_PIXEL){10,28,84,0};
  CONST UINTN Cell = 42, Left = (1272 - 23 * Cell) / 2, Top = (2800 - 7 * Cell) / 2;
  EFI_STATUS Status;
  UINTN GlyphFills = 0;
  if (!Gop || !Gop->Blt || !Gop->Mode || !Gop->Mode->Info ||
      Gop->Mode->Info->HorizontalResolution != 1272 || Gop->Mode->Info->VerticalResolution != 2800) {
    Line ("PLQ110 framebuffer check skipped: incompatible GOP.\r\n");
    return;
  }
  Status = Gop->Blt (Gop, &Back, EfiBltVideoFill, 0, 0, 0, Top - Cell, 1272, 9 * Cell, 0);
  if (EFI_ERROR (Status)) {
    Line ("PLQ110 framebuffer background fill=%r\r\n", Status);
    return;
  }
  for (UINTN I = 0; I < 4; I++)
    for (UINTN Row = 0; Row < 7; Row++)
      for (UINTN Col = 0; Col < 5; Col++)
        if (Glyphs[Word[I]][Row] & (1U << (4-Col))) {
          Status = Gop->Blt (Gop, &Ink, EfiBltVideoFill, 0, 0, Left + (6*I + Col)*Cell,
                             Top + Row*Cell, Cell, Cell, 0);
          if (EFI_ERROR (Status)) {
            Line ("PLQ110 framebuffer glyph fill=%r completed=%u\r\n", Status, (UINT32)GlyphFills);
            return;
          }
          GlyphFills++;
        }
  /* Both words have ink in column 1 of row 0. Sample that cell and the
   * background beside the word. GOP readback does not prove panel visibility. */
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL InkRead = {0}, BackRead = {0};
  EFI_STATUS A = Gop->Blt (Gop, &InkRead, EfiBltVideoToBltBuffer, Left+Cell+Cell/2, Top+Cell/2,
                           0, 0, 1, 1, sizeof (InkRead));
  EFI_STATUS B = Gop->Blt (Gop, &BackRead, EfiBltVideoToBltBuffer, Left-Cell/2, Top+Cell/2,
                           0, 0, 1, 1, sizeof (BackRead));
  BOOLEAN Same = !EFI_ERROR (A) && !EFI_ERROR (B) &&
    InkRead.Red == Ink.Red && InkRead.Green == Ink.Green && InkRead.Blue == Ink.Blue &&
    BackRead.Red == Back.Red && BackRead.Green == Back.Green && BackRead.Blue == Back.Blue;
  Line ("PLQ110 framebuffer check %a fills=%u ink=%r background=%r\r\n",
        Same ? "MATCH" : "UNCONFIRMED", (UINT32)GlyphFills, A, B);
}
