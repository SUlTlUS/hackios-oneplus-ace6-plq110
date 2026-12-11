/* SPDX-License-Identifier: MIT
 * The original child-to-parent console callback remains available until the
 * final map. These complete, attempt-bound lines can paint only while the
 * paired child still has Boot Services. There is no callback on the exit path.
 */
STATIC VOID OsChildCharacter (CHAR8 C)
{
  STATIC CONST CHAR8 Ready[]="PLQ110 OS run " PLQ110_OS_RUN_ID " preparing ExitBootServices.";
  STATIC CONST CHAR8 Prefix[]="PLQ110 OS run " PLQ110_OS_RUN_ID " phase ";
  STATIC CHAR8 Line[sizeof(Ready)+8];
  if (OsGopSealed || OsStage<7) return;
  if (C=='\r') return;
  if (C!='\n') {
    if (!OsMarkerDrop && OsMarkerAt<sizeof(Line)) Line[OsMarkerAt++]=C;
    else OsMarkerDrop=TRUE;
    return;
  }
  if (!OsMarkerDrop && OsStage==7 && OsMarkerAt==sizeof(Ready)-1 &&
      CompareMem(Line,Ready,sizeof(Ready)-1)==0) {
    OsMark(8);
  } else if (!OsMarkerDrop && OsMarkerAt==sizeof(Prefix)+7 &&
             CompareMem(Line,Prefix,sizeof(Prefix)-1)==0 && Line[sizeof(Prefix)+1]==' ' && Line[OsMarkerAt-1]=='.') {
    UINTN Value=0; BOOLEAN Valid=TRUE;
    for (UINTN I=0;I<7;I++) {
      if (I==2) continue;
      CHAR8 D=Line[sizeof(Prefix)-1+I];
      if (D>='0' && D<='9') Value=Value*16+(UINTN)(D-'0');
      else if (D>='A' && D<='F') Value=Value*16+10+(UINTN)(D-'A');
      else {Valid=FALSE;break;}
    }
    UINTN Code=Value>>16; UINTN Detail=Value&0xFFFF;
    if (Valid && Detail==0 && ((OsStage==8 && Code==9) || (OsStage==9 && Code==10))) {
      OsStage=Code; (VOID)OsGopDraw(Code,FALSE,0);
    } else if (Valid && OsStage==10 && ((Code==11 && Detail==0) || (Code>=0x61 && Code<=0x6F) ||
                               (Code>=0xA0 && Code<=0xA4))) {
      OsStage=Code; (VOID)OsGopDraw(Code,Code!=11,Detail); OsGopClose();
    }
  }
  OsMarkerAt=0;OsMarkerDrop=FALSE;
}
