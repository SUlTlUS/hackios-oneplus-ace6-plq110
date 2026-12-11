// SPDX-License-Identifier: MIT
// RAM-only PLQ110 menu: there is no OS payload or storage/variable interface.
#include <Uefi.h>
#include <Protocol/GraphicsOutput.h>
#include <Library/BaseLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/IoLib.h>
#include <Library/PrintLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include "LogUsb.h"

typedef UINT8 uint8_t;
typedef UINT32 uint32_t;
typedef UINT64 uint64_t;
typedef UINTN uintptr_t;
#define UINT32_MAX MAX_UINT32
#define UINT32_C(n) n##U
#define UINT64_C(n) n##ULL
static struct {uintptr_t base; unsigned width,height,stride;} SCREEN;
#include "Pixels.h"
#define UI_MARGIN 70
static const char *menu_item_str(int i) {(void)i;return "USB report";}
static const char *menu_item_sub(int i) {
  return i==0?"Preview only - no kernel loaded":i==1?"Return to stock Android":"Read-only result over USB";
}
static const char *menu_item_badge(int i) {return i==0?"DEMO":i==1?"A":"USB";}
static const uint64_t *menu_item_icon(int i) {return i==0?ui_icon_apple:i==1?ui_icon_android:ui_icon_usb;}
#include "Cards.h"
#include "Keys.h"
static uint32_t rd(void *c,uint64_t a){(void)c;return MmioRead32((UINTN)a);}
static void wr(void *c,uint64_t a,uint32_t v){(void)c;MmioWrite32((UINTN)a,v);}
static void delay(void *c,uint32_t us){(void)c;MicroSecondDelay(us);}
static int begin(void *c){(void)c;return 1;} // Boot CPU only; sole observer in this synchronous app.
static void end(void *c){(void)c;}
static void line(const char *fmt,...) {
  CHAR8 out[180];VA_LIST args;VA_START(args,fmt);
  UINTN n=AsciiVSPrint(out,sizeof(out),fmt,args);VA_END(args);
  LogUsbRemember((UINT8*)out,n);
}
static int draw(int choice) {
  for(int i=0;i<3;i++)ui_draw_menu_card(i,i==choice);
  WriteBackInvalidateDataCacheRange((VOID *)SCREEN.base,SCREEN.stride*SCREEN.height);
  // Read card interior, outside icon/text/badge. Do not export the display or device data.
  volatile UINT32 *fb=(volatile UINT32*)SCREEN.base;
  for(int i=0;i<3;i++) {
    UINT32 color=fb[(620+i*236+12)*SCREEN.width+SCREEN.width/2]&0xffffff;
    if(color!=(i==choice?UI_CARD_SEL_BG:UI_CARD_BG))return 0;
  }
  return 1;
}
EFI_STATUS EFIAPI Ace6DiagnosticEntry(EFI_HANDLE img,EFI_SYSTEM_TABLE *st) {
  EFI_GRAPHICS_OUTPUT_PROTOCOL *g=NULL;
  int choice=1,confirmed=0,moved=0,polls=0,edges=0,pixels=0,keys=0;unsigned raw=0;
  struct ace6_buttons_io io={NULL,rd,wr,delay,begin,end};
  struct ace6_buttons_hw h={0};struct ace6_button_filter f={0};
  if(!EFI_ERROR(gBS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid,NULL,(void **)&g))&&g&&g->Mode&&g->Mode->Info&&
     g->Mode->FrameBufferBase==0xfc800000 && g->Mode->FrameBufferSize==14246400 &&
     g->Mode->Info->HorizontalResolution==1272 && g->Mode->Info->VerticalResolution==2800 && g->Mode->Info->PixelsPerScanLine==1272){
    SCREEN.base=g->Mode->FrameBufferBase;SCREEN.width=1272;SCREEN.height=2800;SCREEN.stride=5088;
    ui_fill(0,0,1272,2800,UI_BG);ui_draw_text_ex(70,275,"Ace 6  /  Boot menu",4,35,UI_WHITE,UI_BG,0,1);
    ui_draw_text_ex(70,420,"RAM test  -  no operating system will be installed",2,60,UI_TEXT_SEC,UI_BG,0,0);
    ui_draw_text_ex(70,1450,"Volume: move    Power: confirm and return",2,60,UI_WHITE,UI_BG,0,0);
    ui_draw_text_ex(70,1550,"No input: automatic return to Android A",2,60,UI_TEXT_SEC,UI_BG,0,0);
    pixels=draw(choice);keys=ace6_buttons_setup(&io,&h);
    for(unsigned i=0;i<1250&&!confirmed;i++) { // 25 s nominal; polling is bounded.
      if(keys){if(ace6_buttons_poll(&io,&h,&raw)){
        unsigned down=0,up=0;polls++;ace6_buttons_sample(&f,raw,7,&down,&up);
        if(down==2||down==4){choice=(choice+(down==2?2:1))%3;pixels=draw(choice)&&pixels;moved++;}
        else if(down==1)confirmed=1;
        edges|=down;
      }else keys=0;}
      MicroSecondDelay(20000);
    }
    (void)ace6_buttons_release(&f);
  }
  line("PLQ110 MENU 1 gop=%u pixels=%u keys=%u code=%u polls=%u edges=%u moves=%u choice=%u confirm=%u\r\n",
       (UINT32)(SCREEN.base!=0),pixels,keys,h.code,polls,edges,moved,choice,confirmed);
  LogUsbServe(img,st,(BOOLEAN)(pixels&&keys&&polls>0));
  register UINT64 reset __asm__("x0")=0x84000009;
  __asm__ volatile("smc #0":"+r"(reset)::"x1","x2","x3","memory");
  return EFI_DEVICE_ERROR;
}
