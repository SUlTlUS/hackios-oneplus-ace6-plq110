/* SPDX-License-Identifier: MIT
 * Compile the emitted Mu ExitBootServices function against instrumented services.
 * Timer and GIC input defaults are from rooted20b on the PLQ110 boot CPU.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef uint64_t UINT64, UINTN, EFI_STATUS;
typedef uint32_t UINT32;
typedef unsigned char BOOLEAN;
typedef void VOID;
typedef void *EFI_HANDLE;
#define STATIC static
#define CONST const
#define EFIAPI
#define IN
#define FALSE 0
#define TRUE 1
#define MAX_UINTN UINT64_MAX
#define EFI_SUCCESS 0
#define EFI_ERROR(x) ((x)!=0)
#define EFI_INVALID_PARAMETER 2
#define EFI_UNSUPPORTED 3
#define EFI_DEVICE_ERROR 7
#define EFI_ABORTED 21
#define EFI_SYSTEM_TABLE_SIGNATURE 0x5453595320494249ULL
#define PLQ110_OS_TIMER_HOST
enum reg {r_CurrentEL,r_MPIDR_EL1,r_DAIF,r_ICC_SRE_EL1,r_CNTFRQ_EL0,r_ICC_IGRPEN1_EL1,
          r_ICC_RPR_EL1,r_ICC_AP1R0_EL1,r_CNTV_CTL_EL0,r_CNTV_CVAL_EL0,r_CNTVCT_EL0,r_count};
static UINT64 regs[r_count],rdtyper;
static UINT32 wake,group,mod,edge,enabled,active,pending;
static int mapped,ctlwrites,irqwrites,dropwrite,changecompare,gtimer,lostmask;
static char events[128]; static size_t events_n;
static void emit(char e){events[events_n++]=e;events[events_n]=0;}
static UINT32 readmm(UINTN p){switch(p){
 case 0x16080014:return wake; case 0x16090080:return group;case 0x16090d00:return mod;
 case 0x16090200:return pending;case 0x16090c04:return edge; case 0x16090100:return enabled;case 0x16090300:return active;
 default:abort();}}
static UINT64 read64(UINTN p){assert(p==0x16080008);return rdtyper;}
static BOOLEAN OsMappedIo(UINTN p){return (p==0x16080000||p==0x16090000) && mapped;}
static void setctl(UINT64 v){
 assert(v<=3);++ctlwrites;
 if(!dropwrite){regs[r_CNTV_CTL_EL0]=v|((v&1)?4:0);}
 if(changecompare){regs[r_CNTV_CVAL_EL0]++;changecompare=0;}
}
#define OS_REG(R) regs[r_##R]
#define OS_RD32(A) readmm(A)
#define OS_RD64(A) read64(A)
#define OS_CTL(V) setctl(V)
#define OS_MASK_IRQ_FIQ() do{++irqwrites;if(!lostmask)regs[r_DAIF]|=0xc0;else regs[r_DAIF]&=~0xc0;emit('I');}while(0)
static UINT32 CalculateCrc32(VOID *data,UINTN n){
 const uint8_t *p=data; UINT32 c=~0U;
 while(n--){c^=*p++;for(int i=0;i<8;i++)c=(c>>1)^((0U-(c&1U))&0xedb88320U);}
 return ~c;
}
#include "os-efi-timer.h"
typedef struct {UINT64 Signature;UINT32 Revision,HeaderSize,CRC32,Reserved;} EFI_TABLE_HEADER;
typedef EFI_STATUS (*crc_fn)(void*,UINTN,UINT32*);
typedef struct {unsigned other;crc_fn CalculateCrc32;} EFI_BOOT_SERVICES;
typedef struct {EFI_TABLE_HEADER Hdr;EFI_BOOT_SERVICES *BootServices;void *ConIn,*ConsoleInHandle,*ConOut,*ConsoleOutHandle,*StdErr,*StandardErrorHandle;} EFI_SYSTEM_TABLE;
typedef struct Cpu {EFI_STATUS (*DisableInterrupt)(struct Cpu*);} Cpu;
typedef struct {BOOLEAN AtRuntime;} Runtime;
static Cpu cpu,*gCpu;
static Runtime gRuntimeTemplate,*gRuntime;
static EFI_SYSTEM_TABLE st,*gDxeCoreST;
static EFI_BOOT_SERVICES bs,*gBS;
static void *gTimer;
static int mExitBootServicesCalled,gMemoryMapTerminated,cpu_fail;
static int gEfiEventBeforeExitBootServicesGuid='B',gEventExitBootServicesFailedGuid='F',gEfiEventExitBootServicesGuid='E';
static jmp_buf fatal;
static void CpuDeadLoop(void){longjmp(fatal,1);}
static EFI_STATUS cpuoff(Cpu *v){assert(v==&cpu);emit('C');return cpu_fail?EFI_DEVICE_ERROR:EFI_SUCCESS;}
static void CoreNotifySignalList(int *p){emit(*p);}
static EFI_STATUS CoreTerminateMemoryMap(UINTN v){emit('K');return v==412?EFI_SUCCESS:EFI_INVALID_PARAMETER;}
#define REPORT_STATUS_CODE(a,b) emit('S')
static void MemoryProtectionExitBootServicesCallback(void){emit('M');}
static void SaveAndSetDebugTimerInterrupt(int b){assert(!b);emit('D');}
static void CalculateEfiHdrCrc(EFI_TABLE_HEADER *h){UINT32 crc=0;h->CRC32=0;assert(gBS->CalculateCrc32(h,h->HeaderSize,&crc)==0);h->CRC32=crc;emit('H');}
static void ZeroMem(void *d,UINTN n){assert(d==&bs&&n==sizeof(bs));memset(d,0,n);emit('Z');}
#include "core-exit.inc"
static void setup(void){
 memset(regs,0,sizeof(regs));regs[r_CurrentEL]=4;regs[r_MPIDR_EL1]=0x80000000;regs[r_DAIF]=0x2c0;
 regs[r_ICC_SRE_EL1]=7;regs[r_CNTFRQ_EL0]=19200000;regs[r_ICC_RPR_EL1]=255;
 regs[r_CNTV_CTL_EL0]=5;regs[r_CNTV_CVAL_EL0]=0x1122334455667788ULL;
 regs[r_CNTVCT_EL0]=regs[r_CNTV_CVAL_EL0]+150;wake=6;pending=group=1<<27;mod=edge=enabled=active=0;rdtyper=1;mapped=1;ctlwrites=irqwrites=dropwrite=changecompare=lostmask=0;
 mExitBootServicesCalled=gMemoryMapTerminated=cpu_fail=0;gTimer=NULL;gRuntime=&gRuntimeTemplate;
 gRuntime->AtRuntime=FALSE;gCpu=&cpu;cpu.DisableInterrupt=cpuoff;gDxeCoreST=&st;gBS=&bs;
 bs.other=123;bs.CalculateCrc32=OsBootCalculateCrc32;memset(&st,0xff,sizeof(st));
 st.BootServices=&bs;st.Hdr.Signature=EFI_SYSTEM_TABLE_SIGNATURE;st.Hdr.HeaderSize=sizeof(st);
 events_n=0;events[0]=0;
}
#define OK(b) assert(b)
static void bail_before(void){
 OK(CoreExitBootServices(NULL,412)==EFI_UNSUPPORTED);OK(!ctlwrites&&!irqwrites&&!gMemoryMapTerminated);
 OK(gBS==&bs && !gRuntime->AtRuntime);
}
int main(void){
 setup(); UINT32 crc=123;OK(OsBootCalculateCrc32("123456789",9,&crc)==0&&crc==0xcbf43926U);
 OK(OsBootCalculateCrc32(NULL,17,&crc)==EFI_INVALID_PARAMETER);
 OK(OsBootCalculateCrc32("x",0,&crc)==EFI_INVALID_PARAMETER);
 OK(OsBootCalculateCrc32("x",1,NULL)==EFI_INVALID_PARAMETER);
 OK(OsBootCalculateCrc32((void*)(UINTN)(~0ULL-2),8,&crc)==EFI_INVALID_PARAMETER);
 OK(CoreExitBootServices(NULL,412)==0);OK(!strcmp(events,"BKESMDCIHZ"));
 OK(ctlwrites==1&&irqwrites==1&&regs[r_CNTV_CTL_EL0]==2&&regs[r_CNTV_CVAL_EL0]==0x1122334455667788ULL);
 OK(gRuntime->AtRuntime&&gMemoryMapTerminated&&!gBS&&!st.BootServices&&!st.ConIn&&!st.ConOut&&!st.StdErr);
 OK(!bs.other&&!bs.CalculateCrc32);crc=st.Hdr.CRC32;st.Hdr.CRC32=0;OK(crc==CalculateCrc32(&st,sizeof(st)));
 setup();OK(CoreExitBootServices(NULL,411)==EFI_INVALID_PARAMETER);OK(!strcmp(events,"BKF"));
 OK(ctlwrites==2&&regs[r_CNTV_CTL_EL0]==5&&regs[r_CNTV_CVAL_EL0]==0x1122334455667788ULL);
 OK(!gMemoryMapTerminated&&!gRuntime->AtRuntime&&gBS==&bs&&st.BootServices==gBS);
 OK(CoreExitBootServices(NULL,412)==0);OK(!strcmp(events,"BKFKESMDCIHZ"));
 setup();regs[r_CNTV_CTL_EL0]=6;OK(CoreExitBootServices(NULL,412)==0&&ctlwrites==0);
 setup();gTimer=&gtimer;bail_before();OK(!events_n);
 setup();gCpu=NULL;bail_before();
 setup();gRuntime=NULL;bail_before();
 setup();bs.CalculateCrc32=NULL;bail_before();
 setup();st.Hdr.HeaderSize=2;bail_before();
 setup();regs[r_MPIDR_EL1]|=2;bail_before();
 setup();regs[r_CurrentEL]=8;bail_before();
 setup();regs[r_DAIF]&=~0x80;bail_before();
 setup();regs[r_ICC_IGRPEN1_EL1]=1;bail_before();
 setup();regs[r_ICC_RPR_EL1]=42;bail_before();
 setup();regs[r_ICC_AP1R0_EL1]=1;bail_before();
 setup();rdtyper=1ULL<<32;bail_before();
 setup();mapped=0;bail_before();
 setup();active=1U<<27;bail_before();
 setup();enabled=1U<<27;bail_before();
 setup();mod=1U<<27;bail_before();
 setup();group=0;bail_before();
 setup();edge=2U<<(2*(27-16));bail_before();
 setup();regs[r_CNTV_CTL_EL0]=1;bail_before();
 setup();regs[r_CNTV_CVAL_EL0]=regs[r_CNTVCT_EL0]+3;bail_before();
 setup();pending=0;bail_before();
 setup();dropwrite=1;OK(CoreExitBootServices(NULL,412)==EFI_DEVICE_ERROR&&!gMemoryMapTerminated);
 setup();changecompare=1;OK(CoreExitBootServices(NULL,412)==EFI_ABORTED&&!gMemoryMapTerminated);
 setup();cpu_fail=1;if(!setjmp(fatal)){CoreExitBootServices(NULL,412);abort();}
 OK(gMemoryMapTerminated&&gBS==&bs&&!gRuntime->AtRuntime);
 setup();lostmask=1;if(!setjmp(fatal)){CoreExitBootServices(NULL,412);abort();}
 OK(gMemoryMapTerminated&&gBS==&bs&&!gRuntime->AtRuntime);
 puts("OS core timer, real map-key rollback, exit ordering and CRC cases passed");
 return 0;
}
