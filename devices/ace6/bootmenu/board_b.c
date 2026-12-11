// SPDX-License-Identifier: MIT
// Offline PLQ110 B layout candidate: board GPIO keys and framebuffer, not a
// UEFI Boot Manager. Never claim an OS has booted and never reboot on select.
#include <Uefi.h>
#include <Protocol/GraphicsOutput.h>
#include <Library/BaseLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include "LogId.h"
#include "BoardState.h"
typedef UINT8 uint8_t;
typedef UINT32 uint32_t;
typedef UINT64 uint64_t;
typedef UINTN uintptr_t;
#define UINT32_MAX MAX_UINT32
#define UINT32_C(n) n##U
#define UINT64_C(n) n##ULL
static struct {uintptr_t base;unsigned width,height,stride;} SCREEN;
#include "Pixels.h"
#define UI_MARGIN 70
static const char *menu_item_str(int i){(void)i;return "Build info";}
static const char *menu_item_sub(int i){return i==0?"No verified XNU in this image":i==1?"No verified route to stock slot A":"Show build and target layout";}
static const char *menu_item_badge(int i){return i==0?"OFF":i==1?"A / OFF":"INFO";}
static const uint64_t *menu_item_icon(int i){return i==0?ui_icon_apple:i==1?ui_icon_android:ui_icon_usb;}
#include "Cards.h"
#include "Keys.h"
static uint32_t rd(void *c,uint64_t a){(void)c;return MmioRead32((UINTN)a);}
static void wr(void *c,uint64_t a,uint32_t v){(void)c;MmioWrite32((UINTN)a,v);}
static void delay(void *c,uint32_t us){(void)c;MicroSecondDelay(us);}
static int begin(void *c){(void)c;return 1;}
static void end(void *c){(void)c;}
static void render(struct plq_state s,int keys){
 for(int i=0;i<3;i++)ui_draw_menu_card(i,i==(int)s.choice);
 ui_fill(60,1430,1160,160,UI_BG);
 ui_draw_text_ex(70,1460,keys?plq_message(s.feedback):"Physical keys unavailable. No OS launched.",2,60,UI_WHITE,UI_BG,0,0);
 WriteBackInvalidateDataCacheRange((VOID*)SCREEN.base,SCREEN.height*SCREEN.stride);
}
EFI_STATUS EFIAPI Ace6DiagnosticEntry(EFI_HANDLE image,EFI_SYSTEM_TABLE *st) {
 (void)image;(void)st;EFI_GRAPHICS_OUTPUT_PROTOCOL *g=NULL;
 if(EFI_ERROR(gBS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid,NULL,(void**)&g)) ||
    !g||!g->Mode||!g->Mode->Info||g->Mode->FrameBufferBase!=0xfc800000||
    g->Mode->FrameBufferSize!=14246400||g->Mode->Info->HorizontalResolution!=1272||
    g->Mode->Info->VerticalResolution!=2800||g->Mode->Info->PixelsPerScanLine!=1272)
    return EFI_UNSUPPORTED;
 SCREEN.base=g->Mode->FrameBufferBase;SCREEN.width=1272;SCREEN.height=2800;SCREEN.stride=5088;
 ui_fill(0,0,1272,2800,UI_BG);
 ui_draw_text_ex(70,275,"Ace 6  /  Boot menu",4,35,UI_WHITE,UI_BG,0,1);
 ui_draw_text_ex(70,410,"Target layout: menu on B, Android on A",2,60,UI_TEXT_SEC,UI_BG,0,0);
 ui_draw_text_ex(70,1600,"PLQ110 B MENU " PLQ110_LOG_ID,2,60,UI_TEXT_SEC,UI_BG,0,0);
 struct ace6_buttons_io io={NULL,rd,wr,delay,begin,end};
 struct ace6_buttons_hw h={0};struct ace6_button_filter f={0};
 struct plq_state state={PLQ_ANDROID,PLQ_IDLE};
 int keys=ace6_buttons_setup(&io,&h);
 render(state,keys);
 for(;;){unsigned raw=0,down=0,up=0;
   if(keys){if(!ace6_buttons_poll(&io,&h,&raw)){(void)ace6_buttons_release(&f);keys=0;render(state,0);}
    else {ace6_buttons_sample(&f,raw,7,&down,&up);
          if(plq_key(&state,down))render(state,1);}}
   MicroSecondDelay(20000);
 }
}
