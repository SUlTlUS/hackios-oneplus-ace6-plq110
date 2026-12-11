"""Compile the actual glyph drawer against a GOP that can fail fills or readback."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from board import ROOT


class ScreenTests(unittest.TestCase):
    def test_gop_success_both_words_and_independent_failure_modes(self):
        source=r"""
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define STATIC static
#define VOID void
#define CONST const
#define EFI_ERROR(s) ((s)!=0)
typedef int BOOLEAN,EFI_STATUS;
typedef unsigned UINT32;
typedef unsigned char UINT8;
typedef size_t UINTN;
typedef struct {unsigned char Blue,Green,Red,Reserved;} EFI_GRAPHICS_OUTPUT_BLT_PIXEL;
enum {EfiBltVideoFill,EfiBltVideoToBltBuffer};
struct info {int HorizontalResolution,VerticalResolution;}; struct mode {struct info *Info;};
typedef struct gop EFI_GRAPHICS_OUTPUT_PROTOCOL;
struct gop {int (*Blt)(struct gop*,EFI_GRAPHICS_OUTPUT_BLT_PIXEL*,int,UINTN,UINTN,UINTN,UINTN,UINTN,UINTN,UINTN);struct mode *Mode;};
static char result[180];
static void Line(const char *fmt,...) {va_list a;va_start(a,fmt);
 if(strstr(fmt,"check %a")) snprintf(result,sizeof result,"%s",va_arg(a,const char *)); else snprintf(result,sizeof result,"%s",fmt);va_end(a);}
#include "result-screen.inc"
static unsigned calls;static int mode;
static EFI_GRAPHICS_OUTPUT_BLT_PIXEL pix[2];
static int blt(struct gop*g,EFI_GRAPHICS_OUTPUT_BLT_PIXEL*p,int op,UINTN x,UINTN y,UINTN dx,UINTN dy,UINTN w,UINTN h,UINTN delta) {
 const unsigned xs[]={216,132},ys[]={1274,1274}; /* independently computed glyph and margin samples */
 if(op==EfiBltVideoFill) {
  if(dx+w>1272 || dy+h>2800 || !w || !h) abort();
  ++calls;if((mode==1 && calls==1)||(mode==2 && calls==3)) return 1;
  for(int i=0;i<2;i++)if(dx<=xs[i]&&xs[i]<dx+w&&dy<=ys[i]&&ys[i]<dy+h)pix[i]=*p;
 } else {
  if(w!=1 || h!=1 || dx || dy || delta!=sizeof(*p) || y!=ys[0] || (x!=xs[0]&&x!=xs[1]))abort();
  *p=pix[x==xs[1]];if(mode==3)p->Red^=1;if(mode==4)return 1;
 }return 0;}
int main(void){struct info i={1272,2800};struct mode m={&i};struct gop g={blt,&m};
 for(int pass=0;pass<=1;pass++)for(mode=0;mode<=4;mode++) {
  calls=0;memset(pix,0,sizeof pix);result[0]=0;ShowResult(&g,pass);
  const char*want=mode==0?"MATCH":mode==1?"background fill":mode==2?"glyph fill":"UNCONFIRMED";
  if(!strstr(result,want))return 1;
  if(mode==0 && (calls<45 || pix[0].Red!=230 || pix[1].Red!=(pass?8:84)))return 2;
 }return 0;}
"""
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);(p/"test.c").write_text(source)
            subprocess.run([shutil.which("clang") or "cc","-I",str(ROOT/"devices/ace6"),str(p/"test.c"),"-o",str(p/"test")],check=True)
            subprocess.run([str(p/"test")],check=True)
