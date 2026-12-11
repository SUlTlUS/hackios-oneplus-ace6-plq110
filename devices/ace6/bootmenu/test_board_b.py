"""Run the board-B DXE entry on a Mac with a private framebuffer and simulated keys."""
import subprocess,tempfile
from pathlib import Path
import board_b

MOCK=r"""
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
typedef uint8_t UINT8;typedef uint32_t UINT32;typedef uint64_t UINT64;
typedef uintptr_t UINTN;typedef void VOID;
typedef void *EFI_HANDLE;typedef int EFI_STATUS;typedef int EFI_SYSTEM_TABLE;
#define EFIAPI
#define EFI_ERROR(x) ((x)!=0)
#define EFI_UNSUPPORTED 3
#undef UINT32_MAX
#undef UINT32_C
#undef UINT64_C
#define MAX_UINT32 0xffffffffu
#define PLQ110_LOG_ID "HOST"
typedef struct {unsigned HorizontalResolution,VerticalResolution,PixelsPerScanLine;} Info;
typedef struct {uintptr_t FrameBufferBase;unsigned FrameBufferSize;Info *Info;} Mode;
typedef struct {Mode *Mode;} EFI_GRAPHICS_OUTPUT_PROTOCOL;
static UINT32 mock_frame[1272*2800];static Info inf={1272,2800,1272};
static Mode mode={(uintptr_t)mock_frame,sizeof(mock_frame),&inf};
static EFI_GRAPHICS_OUTPUT_PROTOCOL gop={&mode};static int gEfiGraphicsOutputProtocolGuid;
static int locate(void*a,void*b,void**p){(void)a;(void)b;*p=&gop;return 0;}
static struct {int (*LocateProtocol)(void*,void*,void**);} services={locate},*gBS=&services;
static unsigned MmioRead32(UINTN a){(void)a;abort();}
static void MmioWrite32(UINTN a,UINT32 b){(void)a;(void)b;abort();}
static unsigned remaining,keyat,klen;static const unsigned *klist;static int key_ok;
static jmp_buf done;
static void MicroSecondDelay(unsigned us){assert(us==20000);if(!--remaining)longjmp(done,1);}
static void WriteBackInvalidateDataCacheRange(void *p,unsigned n){assert(p==mock_frame&&n==sizeof(mock_frame));}
"""
KEYS=r"""
struct ace6_buttons_io {void*c;uint32_t(*r)(void*,uint64_t);void(*w)(void*,uint64_t,uint32_t);
 void(*d)(void*,uint32_t);int(*b)(void*);void(*e)(void*);};
struct ace6_buttons_hw {int a;};struct ace6_button_filter {int a;};
static int ace6_buttons_setup(void*a,void*b){(void)a;(void)b;return key_ok;}
static int ace6_buttons_poll(void*a,void*b,unsigned*c){(void)a;(void)b;*c=keyat<klen?klist[keyat++]:0;return *c!=99;}
static void ace6_buttons_sample(void*a,unsigned b,unsigned c,unsigned*d,unsigned*e){(void)a;(void)c;*d=b;*e=0;}
static int ace6_buttons_release(void*a){(void)a;return 0;}
"""
TEST=r"""
static uint32_t snapshot[1272*400];
static void compare(const unsigned *events,unsigned n,enum plq_choice choice,enum plq_feedback msg,int final_keys){
 memset(mock_frame,0,sizeof(mock_frame));keyat=0;klist=events;klen=n;remaining=n+2;
 if(!setjmp(done)){(void)Ace6DiagnosticEntry(NULL,NULL);assert(0&&"unexpected entry return");}
 const size_t offset=1400*1272;memcpy(snapshot,mock_frame+offset,sizeof(snapshot));
 assert(mock_frame[(620+choice*236+12)*1272+636]==UI_CARD_SEL_BG);
 memset(mock_frame+offset,0,sizeof(snapshot));render((struct plq_state){choice,msg},final_keys);
 /* render rewrites the feedback section only; compare its pixels incl. glyphs. */
 assert(!memcmp(snapshot+30*1272,mock_frame+offset+30*1272,150*1272*sizeof(uint32_t)));
}
int main(void){
 key_ok=1;
 inf.HorizontalResolution--;assert(Ace6DiagnosticEntry(NULL,NULL)==EFI_UNSUPPORTED);inf.HorizontalResolution++;
 mode.FrameBufferBase++;assert(Ace6DiagnosticEntry(NULL,NULL)==EFI_UNSUPPORTED);mode.FrameBufferBase--;
 compare(NULL,0,PLQ_ANDROID,PLQ_IDLE,1);
 compare((unsigned[]){1,1},2,PLQ_ANDROID,PLQ_NO_ANDROID_A,1);
 compare((unsigned[]){2,1,1},3,PLQ_XNU,PLQ_NO_XNU,1);
 compare((unsigned[]){4,1},2,PLQ_INFO,PLQ_ABOUT,1);
 compare((unsigned[]){4,4,4},3,PLQ_ANDROID,PLQ_IDLE,1);
 compare((unsigned[]){1,2},2,PLQ_XNU,PLQ_IDLE,1);
 compare((unsigned[]){3,6,7},3,PLQ_ANDROID,PLQ_IDLE,1);
 compare((unsigned[]){99,1},2,PLQ_ANDROID,PLQ_IDLE,0);
 key_ok=0;compare((unsigned[]){1},1,PLQ_ANDROID,PLQ_IDLE,0);
 assert(strcmp(plq_message(PLQ_NO_ANDROID_A),plq_message(PLQ_NO_XNU))!=0);
 puts("11 board-DXE scenarios passed");
}
"""
def main():
    sources=board_b.sources()
    # Only relocate the board's fixed framebuffer address in the native test.
    # All menu drawing, control-flow and EFI entry code run as built.
    body=sources["Diagnostic.c"].decode()
    assert body.count("0xfc800000")==1
    body="\n".join(line for line in body.splitlines() if not line.startswith("#include <") and line!='#include "LogId.h"')
    body=body.replace("0xfc800000","(uintptr_t)mock_frame")
    with tempfile.TemporaryDirectory() as tmp:
        t=Path(tmp)
        for n in ("BoardState.h","Cards.h","Pixels.h"):(t/n).write_bytes(sources[n])
        (t/"Keys.h").write_text(KEYS);(t/"entry.c").write_text(MOCK+body+"\n"+TEST)
        subprocess.run(["/usr/bin/clang","-std=c11","-O2",str(t/"entry.c"),"-o",str(t/"test")],check=True)
        subprocess.run([t/"test"],check=True)
if __name__=="__main__":main()
