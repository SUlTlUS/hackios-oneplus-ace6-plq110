// SPDX-License-Identifier: MIT
// PLQ110 Synaptics S3910 touch and read-only SPMI physical buttons driver for XNU 26.
// Adapted directly from devices/ace6/reference/drivers/input/hakios.ace6_{s3910,buttons}.c.
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <kern/sched_prim.h>
#include <libkern/libkern.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <sys/annibale_input.h>
#include <sys/annibale_audio.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t, vm_size_t);
extern kern_return_t thread_terminate(thread_t);
extern void annibale_tl(const char *format, ...) __printflike(1, 2);
extern bool plq110_board_profile(void);
extern void plq110_ramoops_flush_console(void);
extern __attribute__((noreturn)) void plq110_os_reset_after_display(void);

void plq110_input_stop(void);
void plq110_input_quiesce(void);
void plq110_input_stats(uint32_t *t_ready, uint32_t *t_frames, uint32_t *t_down,
    uint32_t *t_bad, uint32_t *b_ready, uint32_t *b_samples);

static LCK_GRP_DECLARE(plq_rsc_group, "plq-rsc");
static LCK_MTX_DECLARE(hakios_rsc_lock, &plq_rsc_group);

#define hakios_tl                 annibale_tl
#define hakios_spmi_lock          annibale_spmi_lock
#define hakios_spmi_unlock        annibale_spmi_unlock
#define hakios_touch_post         annibale_touch_post
#define HAKIOS_TOUCH_DOWN         ANNIBALE_TOUCH_DOWN
#define HAKIOS_TOUCH_MOVE         ANNIBALE_TOUCH_MOVE
#define HAKIOS_TOUCH_UP           ANNIBALE_TOUCH_UP
#define HAKIOS_BUTTON_DOWN        ANNIBALE_BUTTON_DOWN
#define HAKIOS_BUTTON_UP          ANNIBALE_BUTTON_UP
#define HAKIOS_BUTTON_LOCK        ANNIBALE_BUTTON_LOCK
#define HAKIOS_BUTTON_VOLUME_UP   ANNIBALE_BUTTON_VOLUME_UP
#define HAKIOS_BUTTON_VOLUME_DOWN ANNIBALE_BUTTON_VOLUME_DOWN
#define ACE6_TOUCH_SPMI_LOCK(ctx)   annibale_spmi_lock()
#define ACE6_TOUCH_SPMI_UNLOCK(ctx) annibale_spmi_unlock()
#define ACE6_TOUCH_RSC_LOCK(ctx)    lck_mtx_lock(&hakios_rsc_lock)
#define ACE6_TOUCH_RSC_UNLOCK(ctx)  lck_mtx_unlock(&hakios_rsc_lock)

// ---- TouchClock.h ----
// SPDX-License-Identifier: MIT
// Ace6 QUP1 SE4 clock acquisition and read-only engine snapshot.
// Addresses/masks: pinned OnePlus gcc-sun.c and geni-se.h (touch-hardware.json).
// No pin, rate, reset, PMIC, FIFO, DMA or command-register writes.
#ifndef ACE6_TOUCH_CLOCK_H
#define ACE6_TOUCH_CLOCK_H
#include <stdint.h>
#define ACE6_TOUCH_VOTE UINT64_C(0x152008)
#define ACE6_TOUCH_BUS_MASK UINT32_C(0x00300000)
#define ACE6_TOUCH_SE_MASK UINT32_C(0x04000000)
#define ACE6_TOUCH_MASK (ACE6_TOUCH_BUS_MASK | ACE6_TOUCH_SE_MASK)
#define ACE6_TOUCH_ENGINE UINT64_C(0xa90000)
enum ace6_touch_clock_code {
  TouchClockUnreadable, TouchClockBusTimeout, TouchClockSeTimeout,
  TouchClockVoteRejected, TouchClockEngineUnreadable, TouchClockCaptured,
  TouchClockRestoreFailed
};
struct ace6_touch_clock_io {
  void *ctx;
  uint32_t (*read)(void *, uint64_t);
  void (*write)(void *, uint64_t, uint32_t);
  void (*delay)(void *, uint32_t);
};
struct ace6_touch_clock {
  enum ace6_touch_clock_code code;
  uint32_t before, enabled, restored, added, writes, restore_ok, captured;
  uint32_t branches_before[3], branches_on[3];
  // Read-only root-clock command/config/M/N/D and selected SE state.
  uint32_t root[5], engine[8];
  uint32_t gpio_cfg[6], gpio_io[6];
};
static const char *ace6_touch_clock_name(enum ace6_touch_clock_code c) {
  switch(c) {
    case TouchClockBusTimeout:return "BUS_CLOCK_TIMEOUT";
    case TouchClockSeTimeout:return "SE_CLOCK_TIMEOUT";
    case TouchClockVoteRejected:return "VOTE_REJECTED";
    case TouchClockEngineUnreadable:return "ENGINE_UNREADABLE";
    case TouchClockCaptured:return "ENGINE_STATE_CAPTURED";
    case TouchClockRestoreFailed:return "RESTORE_FAILED";
    default:return "GCC_UNREADABLE";
  }
}
static int ace6_touch_clock_wait(struct ace6_touch_clock_io *io, uint64_t a) {
  for(unsigned i=0;i<1000;i++) {
    uint32_t v=io->read(io->ctx,a);
    if(v==UINT32_MAX)return 0;
    if(!(v&UINT32_C(0x80000000)))return 1;
    io->delay(io->ctx,10);
  }
  return 0;
}
static int ace6_touch_clock_vote(struct ace6_touch_clock_io *io,
    struct ace6_touch_clock *r,uint32_t mask) {
  uint32_t v=io->read(io->ctx,ACE6_TOUCH_VOTE);
  if(v==UINT32_MAX)return 0;
  uint32_t add=mask&~v;
  if(add) {
    // Only bits this invocation acquired can be released on exit.
    r->added|=add;r->writes++;
    io->write(io->ctx,ACE6_TOUCH_VOTE,v|add);
  }
  r->enabled=io->read(io->ctx,ACE6_TOUCH_VOTE);
  return r->enabled!=UINT32_MAX&&(r->enabled&mask)==mask;
}
static void ace6_touch_clock_probe(struct ace6_touch_clock_io *io,
    struct ace6_touch_clock *r) {
  static const uint64_t branch[]={0x1183cc,0x123140,0x123144};
  static const unsigned pins[]={48,49,50,51,161,162};
  static const unsigned offsets[]={0x68,0x40,0x64,0xe24,0xe28,0x48,0x7c,0x800};
  *r=(struct ace6_touch_clock){0};
  r->before=io->read(io->ctx,ACE6_TOUCH_VOTE);
  r->enabled=r->restored=r->before;
  for(unsigned i=0;i<6;i++) {
    uint64_t a=UINT64_C(0xf100000)+(uint64_t)pins[i]*0x1000;
    r->gpio_cfg[i]=io->read(io->ctx,a);r->gpio_io[i]=io->read(io->ctx,a+4);
  }
  // Do not touch any clock when the initial snapshot is inaccessible.
  if(r->before==UINT32_MAX)return;
  for(unsigned i=0;i<3;i++) {
    r->branches_before[i]=io->read(io->ctx,branch[i]);
    if(r->branches_before[i]==UINT32_MAX)return;
  }
  if(!ace6_touch_clock_vote(io,r,ACE6_TOUCH_BUS_MASK)) {
    r->code=TouchClockVoteRejected;goto restore;
  }
  if(!ace6_touch_clock_wait(io,branch[1])||!ace6_touch_clock_wait(io,branch[2])) {
    r->code=TouchClockBusTimeout;goto restore;
  }
  if(!ace6_touch_clock_vote(io,r,ACE6_TOUCH_MASK)) {
    r->code=TouchClockVoteRejected;goto restore;
  }
  if(!ace6_touch_clock_wait(io,branch[0])) {
    r->code=TouchClockSeTimeout;goto restore;
  }
  for(unsigned i=0;i<3;i++)r->branches_on[i]=io->read(io->ctx,branch[i]);
  // Recheck all gates together before the first SE read.
  for(unsigned i=0;i<3;i++)if(r->branches_on[i]&UINT32_C(0x80000000)) {
    r->code=TouchClockSeTimeout;goto restore;
  }
  for(unsigned i=0;i<5;i++)r->root[i]=io->read(io->ctx,UINT64_C(0x1183dc)+4*i);
  for(unsigned i=0;i<8;i++) {
    r->engine[i]=io->read(io->ctx,ACE6_TOUCH_ENGINE+offsets[i]);
    if(r->engine[i]==UINT32_MAX) {
      r->code=TouchClockEngineUnreadable;goto restore;
    }
  }
  r->captured=1;r->code=TouchClockCaptured;
restore:
  // Preserve votes owned before this call and unrelated votes changed meanwhile.
  r->restored=io->read(io->ctx,ACE6_TOUCH_VOTE);
  if(r->added&&r->restored!=UINT32_MAX) {
    io->write(io->ctx,ACE6_TOUCH_VOTE,r->restored&~r->added);r->writes++;
    r->restored=io->read(io->ctx,ACE6_TOUCH_VOTE);
  }
  r->restore_ok=r->restored!=UINT32_MAX&&
    (r->restored&ACE6_TOUCH_MASK)==(r->before&ACE6_TOUCH_MASK);
  if(!r->restore_ok)r->code=TouchClockRestoreFailed;
}
#endif


// ---- S3910Identify.h ----
// SPDX-License-Identifier: MIT
// Device-owned TouchComm v1 startup identification, from pinned Synaptics source.
// Transport and power are supplied by the caller. No reset/firmware/flash command.
#ifndef ACE6_S3910_IDENTIFY_H
#define ACE6_S3910_IDENTIFY_H
#include <stddef.h>
#include <stdint.h>
enum ace6_s3910_result {
  S3910IdentifyOk, S3910BadHeader, S3910NotIdentify, S3910BadLength,
  S3910BadContinuation, S3910BadPadding, S3910UnsupportedIntegrity,
  S3910BadIdentity, S3910BusError
};
struct ace6_s3910_identity {
  uint8_t version,mode;
  char part[17];
  uint32_t build;
  uint16_t max_write,max_read;
};
static enum ace6_s3910_result ace6_s3910_decode_identify(
    const uint8_t *header,size_t hn,const uint8_t *continuation,size_t cn,
    struct ace6_s3910_identity *out) {
  struct ace6_s3910_identity id={0};
  if(!out)return S3910BadHeader;
  *out=id;
  if(!header||hn!=4||header[0]!=0xa5)return S3910BadHeader;
  if(header[1]!=0x10)return S3910NotIdentify;
  unsigned n=(unsigned)header[2]|((unsigned)header[3]<<8);
  // OnePlus copies MIN(sizeof(id_info), payload_length), not an exact struct
  // size. Ace6 reports 28 bytes; accept bounded partial extensions after the
  // complete 24-byte base. This still handles TouchComm v1 framing only.
  if(n<24||n>32)return S3910BadLength;
  if(!continuation||cn!=n+7)return S3910BadLength;
  if(continuation[0]!=0xa5||continuation[1]!=3)return S3910BadContinuation;
  const uint8_t *p=continuation+2;
  if(p[n]!=0x5a)return S3910BadPadding;
  // Probe four trailer bytes as OnePlus v1_detect does. Integrity extensions
  // require a dedicated verifier before this port can accept their payload.
  for(unsigned i=1;i<=4;i++)if(p[n+i]!=0x5a)return S3910UnsupportedIntegrity;
  id.version=p[0];id.mode=p[1];
  if(id.version!=1||id.mode==0||id.mode==0xff)return S3910BadIdentity;
  unsigned printable=0;
  for(unsigned i=0;i<16;i++) {
    if(p[2+i]>=0x20&&p[2+i]<=0x7e){id.part[i]=(char)p[2+i];printable++;}
    else if(p[2+i]==0)id.part[i]=0;
    else return S3910BadIdentity;
  }
  if(!printable)return S3910BadIdentity;
  id.build=(uint32_t)p[18]|((uint32_t)p[19]<<8)|((uint32_t)p[20]<<16)|((uint32_t)p[21]<<24);
  id.max_write=(uint16_t)(p[22]|((uint16_t)p[23]<<8));
  if(n>=26)id.max_read=(uint16_t)(p[24]|((uint16_t)p[25]<<8));
  if(id.max_write<3||id.max_write==UINT16_MAX)return S3910BadIdentity;
  *out=id;return S3910IdentifyOk;
}
// A transfer must clock exactly n bytes under one chip-select assertion,
// mode 0, MSB first. Pure reads transmit 0xff, matching hbp_spi.c.
struct ace6_s3910_bus {
  void *ctx;
  int (*transfer)(void *,const uint8_t *,uint8_t *,size_t);
};
static enum ace6_s3910_result ace6_s3910_read_startup(
    struct ace6_s3910_bus *bus,struct ace6_s3910_identity *out) {
  uint8_t tx[39],header[4],body[39];
  if(!out)return S3910BadHeader;
  *out=(struct ace6_s3910_identity){0};
  if(!bus||!bus->transfer)return S3910BusError;
  for(unsigned i=0;i<sizeof(tx);i++)tx[i]=0xff;
  if(!bus->transfer(bus->ctx,tx,header,sizeof(header)))return S3910BusError;
  if(header[0]!=0xa5)return S3910BadHeader;
  if(header[1]!=0x10)return S3910NotIdentify;
  unsigned n=(unsigned)header[2]|((unsigned)header[3]<<8);
  if(n<24||n>32)return S3910BadLength;
  if(!bus->transfer(bus->ctx,tx,body,n+7))return S3910BusError;
  return ace6_s3910_decode_identify(header,sizeof(header),body,n+7,out);
}
#endif


// ---- TouchPower.h ----
// SPDX-License-Identifier: MIT
// Ace6 only: AP RSC DRV2 active TCSes, ldob4/1.8V, SPMIv7 SID8 GPIO3.
// Register definitions follow the pinned OnePlus rpmh-rsc/spmi-pmic-arb sources.
#ifndef ACE6_TOUCH_POWER_H
#define ACE6_TOUCH_POWER_H

#ifndef ACE6_TOUCH_SPMI_LOCK
#define ACE6_TOUCH_SPMI_LOCK(ctx) ((void)(ctx))
#define ACE6_TOUCH_SPMI_UNLOCK(ctx) ((void)(ctx))
#endif
#ifndef ACE6_TOUCH_RSC_LOCK
#define ACE6_TOUCH_RSC_LOCK(ctx) ((void)(ctx))
#define ACE6_TOUCH_RSC_UNLOCK(ctx) ((void)(ctx))
#endif
enum ace6_touch_power_code {
  TouchPowerInitial,TouchPowerDatabase,TouchPowerRscVersion,TouchPowerRscBusy,
  TouchPowerRscTimeout,TouchPowerRscCompletion,TouchPowerSpmiVersion,
  TouchPowerSpmiMapping,TouchPowerSpmiTransfer,TouchPowerPmicIdentity,
  TouchPowerAvddConfig,TouchPowerReady,TouchPowerRestoreFailed
};
struct ace6_touch_power {
  enum ace6_touch_power_code code;
  uint32_t resource,rsc_id,rsc_config,tcs,tcs_status[2],rsc_restored,vddi_vote_retained;
  uint32_t arb_id,groups,apid,owner,matches,spmi_status;
  uint8_t type,subtype,pmic[7],changed,avdd_restored;
};
static uint32_t atp_rd(struct ace6_touch_clock_io *io,uint64_t a) {return io->read(io->ctx,a);}
static void atp_wr(struct ace6_touch_clock_io *io,uint64_t a,uint32_t v) {io->write(io->ctx,a,v);}
static int atp_sync(struct ace6_touch_clock_io *io,uint64_t a,uint32_t v) {
  atp_wr(io,a,v);return atp_rd(io,a)==v;
}
static uint32_t ace6_touch_resource(struct ace6_touch_clock_io *io) {
  const uint64_t base=UINT64_C(0x81c60000);
  if(atp_rd(io,base+4)!=UINT32_C(0x0c0330db))return 0;
  uint32_t found=0;
  for(unsigned s=0;s<8;s++) {
    uint32_t h=atp_rd(io,base+8+16*s),c=atp_rd(io,base+12+16*s);
    unsigned id=h&65535,off=h>>16,count=c>>16;
    if(!id)break;
    if(h==UINT32_MAX||c==UINT32_MAX||off>0x20000-144||count>(0x20000-144-off)/24)return 0;
    for(unsigned i=0;i<count;i++) {
      uint64_t e=base+144+off+24*i;
      if(atp_rd(io,e)==UINT32_C(0x626f646c)&&atp_rd(io,e+4)==0x34) {
        if(found)return 0;
        found=atp_rd(io,e+16);
      }
    }
  }
  return found==0x40800?found:0;
}
static int ace6_touch_vddi_locked(struct ace6_touch_clock_io *io,struct ace6_touch_power *r) {
  const uint64_t base=UINT64_C(0x16520000),tbase=base+0xd00;
  r->resource=ace6_touch_resource(io);
  if(!r->resource){r->code=TouchPowerDatabase;return 0;}
  r->rsc_id=atp_rd(io,base);r->rsc_config=atp_rd(io,base+12);
  unsigned major=(r->rsc_id>>16)&255;
  // Sun's pinned driver uses the v3 layout for major >=3. Bound this port to
  // v3/v4 rather than assuming an arbitrary future register layout.
  if((major!=3&&major!=4)||r->rsc_config==UINT32_MAX||
     ((r->rsc_config>>12)&63)<8||((r->rsc_config>>27)&31)<2) {
    r->code=TouchPowerRscVersion;return 0;
  }
  uint64_t t=0;unsigned slot;
  for(slot=0;slot<3;slot++) {
    uint64_t a=tbase+0x2a0*slot;
    uint32_t st=atp_rd(io,a+0x28),ctl=atp_rd(io,a+0x24);
    if(st!=UINT32_MAX&&st&&ctl!=UINT32_MAX&&!(ctl&0x1010000)&&
       !atp_rd(io,a+0x2c)&&!atp_rd(io,a+0x20)) {t=a;break;}
  }
  if(!t){r->code=TouchPowerRscBusy;return 0;}
  r->tcs=slot;
  const unsigned offsets[]={0x20,0x24,0x2c,0x34,0x38,0x3c,0x4c,0x50,0x54};
  uint32_t saved[9],irq=atp_rd(io,tbase);
  for(unsigned i=0;i<9;i++){saved[i]=atp_rd(io,t+offsets[i]);if(saved[i]==UINT32_MAX){r->code=TouchPowerRscBusy;return 0;}}
  if(irq==UINT32_MAX){r->code=TouchPowerRscBusy;return 0;}
  uint32_t mask=1u<<slot;
  // A pre-existing completion belongs to firmware, so do not consume it.
  if(atp_rd(io,tbase+4)&mask){r->code=TouchPowerRscBusy;return 0;}
  if(!atp_sync(io,t+0x24,0)||!atp_sync(io,t+0x34,0x10108)||
     !atp_sync(io,t+0x38,r->resource)||!atp_sync(io,t+0x3c,1800)||
     !atp_sync(io,t+0x4c,0x10108)||!atp_sync(io,t+0x50,r->resource+4)||
     !atp_sync(io,t+0x54,1)||!atp_sync(io,t+0x20,3)||
     !atp_sync(io,t+0x2c,3)||!atp_sync(io,tbase,irq|mask)||
     !atp_sync(io,t+0x24,0x10000)) {
    r->code=TouchPowerRscCompletion;goto restore;
  }
  r->vddi_vote_retained=1;atp_wr(io,t+0x24,0x1010000);
  for(unsigned i=0;i<10000;i++) {
    uint32_t v=atp_rd(io,tbase+4);
    if(v!=UINT32_MAX&&(v&mask))goto completed;
    io->delay(io->ctx,1);
  }
  // RSC has no generic cancel. Do not rewrite an in-flight TCS after timeout.
  r->code=TouchPowerRscTimeout;return 0;
completed:
  r->tcs_status[0]=atp_rd(io,t+0x40);r->tcs_status[1]=atp_rd(io,t+0x58);
  r->code=((r->tcs_status[0]&0x10100)==0x10100&&
           (r->tcs_status[1]&0x10100)==0x10100)?TouchPowerReady:TouchPowerRscCompletion;
restore:
  if(!atp_rd(io,t+0x28)||atp_rd(io,t+0x28)==UINT32_MAX){r->code=TouchPowerRscTimeout;return 0;}
  // Follow hardware ordering: trigger clear, AMC enable clear, then restore.
  uint32_t ctl=atp_rd(io,t+0x24);
  int ok=atp_sync(io,t+0x24,ctl&~0x1000000u);
  ok=atp_sync(io,t+0x24,ctl&~0x1010000u)&&ok;
  for(unsigned i=0;i<9;i++)ok=atp_sync(io,t+offsets[i],saved[i])&&ok;
  if(r->vddi_vote_retained)atp_wr(io,tbase+8,mask);
  ok=atp_sync(io,tbase,irq)&&ok;r->rsc_restored=ok;
  if(!ok)r->code=TouchPowerRestoreFailed;
  return ok&&r->code==TouchPowerReady;
}
static int ace6_touch_vddi(struct ace6_touch_clock_io *io,struct ace6_touch_power *r) {
  ACE6_TOUCH_RSC_LOCK(io->ctx);
  int ok=ace6_touch_vddi_locked(io,r);
  ACE6_TOUCH_RSC_UNLOCK(io->ctx);return ok;
}
static int ace6_touch_spmi(struct ace6_touch_clock_io *io,struct ace6_touch_power *r,
    unsigned reg,uint8_t *value,int write) {
  // Only the measured AVDD GPIO peripheral. No regulator/PON/other PMIC access.
  if(reg!=4&&reg!=5&&(reg<0x40||reg>0x46))return 0;
  if(write&&reg!=0x40&&reg!=0x42&&reg!=0x44&&reg!=0x45&&reg!=0x46)return 0;
  uint64_t a=(write?UINT64_C(0xc500000)+0x1000*r->apid:
                        UINT64_C(0xc440000)+0x20*r->apid);
  int ok=0;
  uint64_t start=mach_absolute_time(),ns=0ULL;
  ACE6_TOUCH_SPMI_LOCK(io->ctx);
  if(write)atp_wr(io,a+0x10,*value);
  atp_wr(io,a,(write?0:UINT32_C(1)<<27)|(reg<<4));
  for(;;) {
    r->spmi_status=atp_rd(io,a+8);
    if(r->spmi_status&1) {
      if(r->spmi_status&14)goto done;
      if(!write)*value=(uint8_t)atp_rd(io,a+0x18);
      ok=1;goto done;
    }
    absolutetime_to_nanoseconds(mach_absolute_time()-start,&ns);
    if(ns>=2000000ULL)goto done;
    __builtin_arm_yield();
  }
done:
  ACE6_TOUCH_SPMI_UNLOCK(io->ctx);return ok;
}
static int ace6_touch_avdd_snapshot(struct ace6_touch_clock_io *io,struct ace6_touch_power *r) {
  r->arb_id=atp_rd(io,0xc400000);r->groups=atp_rd(io,0xc400004)&2047;
  if(r->arb_id<0x70000000||r->arb_id>=0x80000000||!r->groups||r->groups>1024) {
    r->code=TouchPowerSpmiVersion;return 0;
  }
  for(unsigned i=0;i<r->groups;i++) {
    uint32_t v=atp_rd(io,0xc402000+4*i);
    if(v==UINT32_MAX){r->code=TouchPowerSpmiMapping;return 0;}
    if(v&&((v>>8)&4095)==0x88a) {
      uint32_t owner=atp_rd(io,0xc42d000+4*i);
      if(owner!=UINT32_MAX&&(owner&7)==0){r->apid=i;r->owner=owner;r->matches++;}
    }
  }
  if(r->matches!=1){r->code=TouchPowerSpmiMapping;return 0;}
  if(!ace6_touch_spmi(io,r,4,&r->type,0)||!ace6_touch_spmi(io,r,5,&r->subtype,0))goto io_failed;
  if(r->type!=0x10||r->subtype!=0x13){r->code=TouchPowerPmicIdentity;return 0;}
  for(unsigned i=0;i<7;i++)if(!ace6_touch_spmi(io,r,0x40+i,&r->pmic[i],0))goto io_failed;
  // The measured VIN1 and source's normal GPIO function must agree. Do not
  // select a different PMIC supply or a DTEST/alternate function.
  if(r->pmic[1]!=1||(r->pmic[4]&15)){r->code=TouchPowerPmicIdentity;return 0;}
  return 1;
io_failed:r->code=TouchPowerSpmiTransfer;return 0;
}
static int ace6_touch_pmic_change(struct ace6_touch_clock_io *io,struct ace6_touch_power *r,
    unsigned index,uint8_t mask,uint8_t bits) {
  uint8_t v=r->pmic[index],back;
  uint8_t next=(uint8_t)((v&~mask)|(bits&mask));
  if(next==v)return 1;
  r->changed|=(uint8_t)(1u<<index);
  return ace6_touch_spmi(io,r,0x40+index,&next,1)&&
    ace6_touch_spmi(io,r,0x40+index,&back,0)&&back==next;
}
static int ace6_touch_avdd_on(struct ace6_touch_clock_io *io,struct ace6_touch_power *r) {
  int ok=ace6_touch_pmic_change(io,r,4,0x8f,0x80)&&
    ace6_touch_pmic_change(io,r,5,0x33,2)&&ace6_touch_pmic_change(io,r,2,7,4)&&
    ace6_touch_pmic_change(io,r,0,3,1)&&ace6_touch_pmic_change(io,r,6,0x80,0x80);
  if(!ok)r->code=TouchPowerAvddConfig;
  return ok;
}
static void ace6_touch_avdd_restore(struct ace6_touch_clock_io *io,struct ace6_touch_power *r) {
  int ok=1;
  for(int i=6;i>=0;i--)if(r->changed&(1u<<i)) {
    uint8_t v=r->pmic[i],back=0;
    int done=ace6_touch_spmi(io,r,0x40+(unsigned)i,&v,1)&&
      ace6_touch_spmi(io,r,0x40+(unsigned)i,&back,0)&&back==v;
    ok=done&&ok;
  }
  r->avdd_restored=ok;if(!ok)r->code=TouchPowerRestoreFailed;
}
#endif


// ---- TouchIdentify.h ----
// SPDX-License-Identifier: MIT
// Bounded Ace6 S3910 bring-up: acquire power, reset, read startup identity,
// restore GPIO/AVDD configuration. The AP ldob4 vote stays at 1.8V until reboot;
// its prior firmware vote cannot be inferred from a TCS command buffer.
#ifndef ACE6_TOUCH_IDENTIFY_H
#define ACE6_TOUCH_IDENTIFY_H


struct ace6_touch_identify {
  struct ace6_touch_clock clock;
  struct ace6_touch_power power;
  struct ace6_s3910_identity identity;
  enum ace6_s3910_result protocol;
  uint32_t phase,passed,gpio_saved,gpio_restored,spi_bytes,irq_before;
  uint32_t cfg[6],out[6];
  uint8_t header[4],body[39];unsigned body_bytes;
};
struct ace6_touch_bitbang {
  struct ace6_touch_clock_io *io;
  struct ace6_touch_identify *result;
  unsigned transfers;
};
static const unsigned ati_pins[]={48,49,50,51,161,162};
static uint64_t ati_pin(unsigned n) {return UINT64_C(0xf100000)+0x1000*n;}
static void ati_output(struct ace6_touch_clock_io *io,unsigned pin,unsigned high) {
  atp_wr(io,ati_pin(pin)+4,high?2:0);
}
static int ati_cfg(struct ace6_touch_clock_io *io,unsigned pin,uint32_t lowbits) {
  uint64_t a=ati_pin(pin);uint32_t v=atp_rd(io,a);
  if(v==UINT32_MAX)return 0;
  atp_wr(io,a,(v&~0x3ffu)|lowbits);
  return (atp_rd(io,a)&0x3ff)==lowbits;
}
static int ati_save(struct ace6_touch_clock_io *io,struct ace6_touch_identify *r) {
  for(unsigned i=0;i<6;i++) {
    uint64_t a=ati_pin(ati_pins[i]);r->cfg[i]=atp_rd(io,a);r->out[i]=atp_rd(io,a+4);
    if(r->cfg[i]==UINT32_MAX||r->out[i]==UINT32_MAX||
       (r->cfg[i]&0x1800)||((r->cfg[i]>>2)&15)>1)return 0;
  }
  r->gpio_saved=1;return 1;
}
static int ati_gpio_init(struct ace6_touch_clock_io *io) {
  // Latch levels before enabling outputs. MISO/ATTN remain inputs.
  ati_output(io,51,1);ati_output(io,50,0);ati_output(io,49,1);ati_output(io,161,0);
  return ati_cfg(io,48,0x80)&&ati_cfg(io,49,0x240)&&ati_cfg(io,50,0x280)&&
    ati_cfg(io,51,0x240)&&ati_cfg(io,161,0x2c0)&&ati_cfg(io,162,0xc0);
}
#define ACE6_SPI_STARTUP_HALF_US 10u
#define ACE6_SPI_FAST_HALF_US    1u
#define ACE6_SPI_REPORT_HALF_US  0u

static int ati_wire(struct ace6_touch_clock_io *io,const uint8_t *tx,uint8_t *rx,size_t n,uint32_t half_us) {
  if(!tx||!rx||!n||n>515)return 0;
  ati_output(io,51,0);io->delay(io->ctx,10);
  for(size_t i=0;i<n;i++) {
    uint8_t value=0;
    for(int bit=7;bit>=0;bit--) {
      ati_output(io,49,(tx[i]>>bit)&1);
      if(half_us)io->delay(io->ctx,half_us);
      ati_output(io,50,1);
      if(half_us)io->delay(io->ctx,half_us);
      uint32_t in=atp_rd(io,ati_pin(48)+4);
      if(in==UINT32_MAX){ati_output(io,50,0);ati_output(io,51,1);return 0;}
      value=(uint8_t)((value<<1)|(in&1));ati_output(io,50,0);
    }
    rx[i]=value;
  }
  io->delay(io->ctx,10);ati_output(io,51,1);io->delay(io->ctx,200);
  return 1;
}
static int ati_transfer(void *ctx,const uint8_t *tx,uint8_t *rx,size_t n) {
  struct ace6_touch_bitbang *b=ctx;struct ace6_touch_clock_io *io=b->io;
  struct ace6_touch_identify *r=b->result;
  if(!tx||!rx||n>39||!n||b->transfers>=2)return 0;
  for(size_t i=0;i<n;i++)if(tx[i]!=0xff)return 0;
  if(!ati_wire(io,tx,rx,n,ACE6_SPI_STARTUP_HALF_US))return 0;
  if(!b->transfers&&n==4)for(unsigned i=0;i<4;i++)r->header[i]=rx[i];
  else {for(size_t i=0;i<n;i++)r->body[i]=rx[i];r->body_bytes=(unsigned)n;}
  b->transfers++;r->spi_bytes+=(uint32_t)n;return 1;
}
static void ati_restore(struct ace6_touch_clock_io *io,struct ace6_touch_identify *r) {
  int ok=1;
  // Disable GPIO output drivers before restoring latches and original mux.
  for(unsigned i=0;i<6;i++)ok=ati_cfg(io,ati_pins[i],r->cfg[i]&0x1ff)&&ok;
  for(unsigned i=0;i<6;i++)ati_output(io,ati_pins[i],(r->out[i]>>1)&1);
  for(unsigned i=0;i<6;i++) {
    ok=ati_cfg(io,ati_pins[i],r->cfg[i]&0x3ff)&&ok;
    ok=((atp_rd(io,ati_pin(ati_pins[i])+4)^r->out[i])&2)==0&&ok;
  }
  r->gpio_restored=ok;
}
static void ace6_touch_identify_stop(struct ace6_touch_clock_io *io,struct ace6_touch_identify *r) {
  ati_output(io,51,1);ati_output(io,50,0);ati_output(io,161,0);
  ace6_touch_avdd_restore(io,&r->power);ati_restore(io,r);
  r->passed=r->protocol==S3910IdentifyOk&&r->identity.mode==1&&r->gpio_restored&&
    r->power.avdd_restored&&r->power.rsc_restored;r->phase=r->passed?8:r->phase;
}
// The live variant owns GPIO/AVDD until its caller invokes stop. It is used
// only by the bounded contact service, never as an implicit persistent setup.
static int ace6_touch_identify_start(struct ace6_touch_clock_io *io,struct ace6_touch_identify *r) {
  *r=(struct ace6_touch_identify){0};r->protocol=S3910BusError;r->phase=1;
  ace6_touch_clock_probe(io,&r->clock);
  if(!r->clock.captured||!r->clock.restore_ok||
     ((r->clock.engine[0]>>8)&255)!=1||(r->clock.engine[1]&0x1001))return 0;
  r->phase=2;
  if(!ace6_touch_avdd_snapshot(io,&r->power))return 0;
  r->phase=3;if(!ati_save(io,r))return 0;
  r->phase=4;if(!ace6_touch_vddi(io,&r->power))return 0;
  r->phase=5;
  if(!ati_gpio_init(io))goto restore;
  io->delay(io->ctx,10000);
  if(!ace6_touch_avdd_on(io,&r->power))goto restore;
  io->delay(io->ctx,10000);
  ati_output(io,161,1);io->delay(io->ctx,200000);r->phase=6;
  r->irq_before=atp_rd(io,ati_pin(162)+4);
  struct ace6_touch_bitbang b={io,r,0};struct ace6_s3910_bus bus={&b,ati_transfer};
  r->protocol=ace6_s3910_read_startup(&bus,&r->identity);r->phase=7;
  if(r->protocol==S3910IdentifyOk&&r->identity.mode==1)return 1;
restore:
  ace6_touch_identify_stop(io,r);return 0;
}
static inline void ace6_touch_identify(struct ace6_touch_clock_io *io,struct ace6_touch_identify *r) {
  if(ace6_touch_identify_start(io,r))ace6_touch_identify_stop(io,r);
}
#endif


// ---- S3910Contacts.h ----
// SPDX-License-Identifier: MIT
// TouchComm v1/no-CRC session, negotiated from the verified startup identity.
// Only volatile report/DC commands are allowed; no NVM commit or firmware ops.
#ifndef ACE6_S3910_CONTACTS_H
#define ACE6_S3910_CONTACTS_H
#include <stddef.h>
#include <stdint.h>
#define ACE6_TCM_MAX 512
struct ace6_tcm_bus {
  void *ctx;
  int (*transfer)(void *,const uint8_t *,uint8_t *,size_t);
  void (*delay)(void *,uint32_t);
};
struct ace6_tcm_packet {uint8_t code;unsigned n;uint8_t data[ACE6_TCM_MAX];};
struct ace6_tcm_info {unsigned x,y,slots,config_bytes,payload_bytes;};
struct ace6_tcm_point {unsigned active,x,y;};
static const uint8_t ace6_tcm_layout[]={2,6,4,7,4,8,16,9,16,3,0};
static unsigned act_le(const uint8_t *p){return p[0]|((unsigned)p[1]<<8);}
enum ace6_tcm_read_reason {
  Ace6ReadOk, Ace6ReadHeaderTransfer, Ace6ReadMarker, Ace6ReadLength,
  Ace6ReadStatus, Ace6ReadBodyTransfer, Ace6ReadPrefix, Ace6ReadPadding
};
// Valid bit 0: complete header; bit 1: complete continuation. Failed bus
// transfers expose no bytes, since a backend may leave its RX buffer unwritten.
struct ace6_tcm_wire {uint8_t header[4],prefix[2],padding,valid;unsigned bytes;};
static enum ace6_tcm_read_reason ace6_tcm_read_detailed(struct ace6_tcm_bus *b,
    struct ace6_tcm_packet *p,struct ace6_tcm_wire *wire) {
  uint8_t tx[ACE6_TCM_MAX+3],rx[ACE6_TCM_MAX+3],h[4];
  *wire=(struct ace6_tcm_wire){0};
  p->code=0xff;p->n=0;
  for(unsigned i=0;i<sizeof(tx);i++)tx[i]=0xff;
  if(!b->transfer(b->ctx,tx,h,4))return Ace6ReadHeaderTransfer;
  for(unsigned i=0;i<4;i++)wire->header[i]=h[i];
  wire->valid=1;wire->bytes=act_le(h+2);
  if(h[0]!=0xa5)return Ace6ReadMarker;
  unsigned n=wire->bytes;if(n>ACE6_TCM_MAX)return Ace6ReadLength;
  if(h[1]==3||h[1]==0xff)return Ace6ReadStatus;
  p->code=h[1];
  if(!n)return Ace6ReadOk;
  b->delay(b->ctx,200);
  if(!b->transfer(b->ctx,tx,rx,n+3))return Ace6ReadBodyTransfer;
  wire->valid=3;wire->prefix[0]=rx[0];wire->prefix[1]=rx[1];wire->padding=rx[n+2];
  if(rx[0]!=0xa5||rx[1]!=3)return Ace6ReadPrefix;
  if(rx[n+2]!=0x5a)return Ace6ReadPadding;
  for(unsigned i=0;i<n;i++)p->data[i]=rx[i+2];
  p->n=n;return Ace6ReadOk;
}
static int ace6_tcm_read(struct ace6_tcm_bus *b,struct ace6_tcm_packet *p) {
  struct ace6_tcm_wire wire;
  return ace6_tcm_read_detailed(b,p,&wire)==Ace6ReadOk;
}
static int ace6_tcm_command_allowed(uint8_t c,const uint8_t *p,unsigned n) {
  if(c==0x20||c==0x25)return n==0;
  if(c==5||c==6)return p&&n==1&&p[0]==0x11;
  if(c==0x24)return p&&n==3&&((p[0]==0x11&&p[1]==2)||(p[0]==1&&p[1]==1))&&p[2]==0;
  if(c==0x26) {
    if(!p||n<sizeof(ace6_tcm_layout)||n>ACE6_TCM_MAX)return 0;
    for(unsigned i=0;i<sizeof(ace6_tcm_layout);i++)if(p[i]!=ace6_tcm_layout[i])return 0;
    for(unsigned i=sizeof(ace6_tcm_layout);i<n;i++)if(p[i])return 0;
    return 1;
  }
  return 0;
}
static int ace6_tcm_command(struct ace6_tcm_bus *b,uint8_t cmd,const uint8_t *data,
    unsigned n,struct ace6_tcm_packet *response) {
  uint8_t tx[ACE6_TCM_MAX+3],rx[ACE6_TCM_MAX+3];
  if(!ace6_tcm_command_allowed(cmd,data,n))return 0;
  tx[0]=cmd;tx[1]=(uint8_t)n;tx[2]=(uint8_t)(n>>8);
  for(unsigned i=0;i<n;i++)tx[i+3]=data[i];
  if(!b->transfer(b->ctx,tx,rx,n+3))return 0;
  for(unsigned i=0;i<25;i++) {
    b->delay(b->ctx,20000);
    if(!ace6_tcm_read(b,response))return 0;
    if(response->code==1)return 1;
    if(response->code==0x10)return 0; // unexpected reset loses this session
    if(response->code<0x10&&response->code!=0&&response->code!=4)return 0;
  }
  return 0;
}
static int ace6_tcm_app_info(const struct ace6_tcm_packet *p,struct ace6_tcm_info *i) {
  *i=(struct ace6_tcm_info){0};
  if(p->code!=1||p->n<38||act_le(p->data+2))return 0;
  i->config_bytes=act_le(p->data+12);i->payload_bytes=act_le(p->data+14);
  i->x=act_le(p->data+32);i->y=act_le(p->data+34);i->slots=act_le(p->data+36);
  return i->config_bytes>=sizeof(ace6_tcm_layout)&&i->config_bytes<=ACE6_TCM_MAX&&
    i->slots>0&&i->slots<=10&&i->payload_bytes>=5*i->slots&&
    i->x>=1271&&i->y>=2799;
}
enum ace6_tcm_decode_reason {Ace6DecodeOk,Ace6DecodeLayout,Ace6DecodeSlot,
  Ace6DecodeDuplicate,Ace6DecodeCoordinate};
static enum ace6_tcm_decode_reason ace6_tcm_decode_detailed(const struct ace6_tcm_packet *p,
    const struct ace6_tcm_info *info,struct ace6_tcm_point points[10],unsigned *index) {
  *index=0xff;
  if(!info->slots||info->slots>10||p->code!=0x11||p->n!=5*info->slots)return Ace6DecodeLayout;
  struct ace6_tcm_point result[10]={{0}};unsigned seen=0;
  for(unsigned i=0;i<info->slots;i++) {
    const uint8_t *d=p->data+5*i;unsigned id=d[0]&15,status=d[0]>>4;
    *index=i;
    if(id>=info->slots)return Ace6DecodeSlot;
    if(seen&(1u<<id))return Ace6DecodeDuplicate;
    seen|=1u<<id;
    if(status==1||status==2) {
      unsigned x=act_le(d+1),y=act_le(d+3);
      if(x>info->x||y>info->y)return Ace6DecodeCoordinate;
      result[id]=(struct ace6_tcm_point){1,x,y};
    }
  }
  for(unsigned i=0;i<10;i++)points[i]=result[i];
  *index=0xff;return Ace6DecodeOk;
}
static int ace6_tcm_decode(const struct ace6_tcm_packet *p,const struct ace6_tcm_info *info,
    struct ace6_tcm_point points[10]) {
  unsigned index;return ace6_tcm_decode_detailed(p,info,points,&index)==Ace6DecodeOk;
}
#endif


// ---- TouchDiagnostics.h ----
// SPDX-License-Identifier: MIT
#ifndef ACE6_TOUCH_DIAGNOSTICS_H
#define ACE6_TOUCH_DIAGNOSTICS_H

// Caller supplies snprintf (libkern in XNU; libc in native tests).
struct ace6_touch_diagnostics {
  unsigned frames,bad,read_bad,decode_bad,stop_bad;
  unsigned last_read,last_decode,index,code,bytes;
  struct ace6_tcm_wire wire;
};
static int ace6_touch_format(unsigned selector,const struct ace6_touch_diagnostics *d,
    char *out,size_t capacity) {
  int n;
  if(!out||capacity<56||selector>2)return 0;
  if(selector==0)n=snprintf(out,capacity,"f=%x b=%x r=%x d=%x s=%x",
    d->frames,d->bad,d->read_bad,d->decode_bad,d->stop_bad);
  else if(selector==1)n=snprintf(out,capacity,"r=%x d=%x i=%x c=%x n=%x",
    d->last_read,d->last_decode,d->index,d->code,d->bytes);
  else n=snprintf(out,capacity,"h=%02x%02x%02x%02x p=%02x%02x t=%02x v=%x",
    d->wire.header[0],d->wire.header[1],d->wire.header[2],d->wire.header[3],
    d->wire.prefix[0],d->wire.prefix[1],d->wire.padding,d->wire.valid);
  return n>=0&&(size_t)n<capacity;
}
#endif


#include "plq110-s3910-runtime.inc"

// ---- Ace6Buttons.h ----
// SPDX-License-Identifier: MIT
// Ace6 FDT + Android key events: PON SID0/1300 power, RESIN volume-up;
// PM8550 SID1 GPIO6 (8d00), active-low, volume-down. SPMI arbiter v7.
// PMIC transactions are READ ONLY: only observer READ command words are written.
#ifndef ACE6_BUTTONS_H
#define ACE6_BUTTONS_H
#include <stdint.h>
struct ace6_buttons_io {
 void *ctx;uint32_t (*read)(void *,uint64_t);
 void (*write)(void *,uint64_t,uint32_t);void (*delay)(void *,uint32_t);
 int (*begin)(void *);void (*end)(void *);
};
enum ace6_buttons_code {Ace6ButtonsReady,Ace6ButtonsVersion,Ace6ButtonsMapping,
 Ace6ButtonsTransfer,Ace6ButtonsIdentity,Ace6ButtonsPinConfig};
struct ace6_buttons_hw {
 uint32_t code,phase,arb_id,groups,apid[2],owner[2],matches[2],preferred[2];
 uint32_t bound,last_status,reads,failed;
 uint8_t type[2],subtype[2],gpio[7],pon_status,gpio_status;
};
static int ace6_buttons_reg_allowed(unsigned p,unsigned reg) {
 return p<2&&(reg==4||reg==5||reg==0x10||(p==1&&reg>=0x40&&reg<=0x46));
}
static int ace6_buttons_read(struct ace6_buttons_io *io,struct ace6_buttons_hw *h,
 unsigned p,unsigned reg,uint8_t *out) {
 if(!io||!h||!out||!h->bound||!ace6_buttons_reg_allowed(p,reg)||h->apid[p]>=h->groups||!io->begin||!io->end)return 0;
 if(!io->begin(io->ctx))return 0;
 uint64_t a=UINT64_C(0xc440000)+0x20*h->apid[p];int ok=0;
 uint64_t start=mach_absolute_time(),ns=0ULL;
 h->reads++;
 io->write(io->ctx,a,(UINT32_C(1)<<27)|(reg<<4));
 for(;;){
  h->last_status=io->read(io->ctx,a+8);
  if(h->last_status==UINT32_MAX)break;
  if(h->last_status&1){
   if(!(h->last_status&14)){uint32_t value=io->read(io->ctx,a+0x18);if(value!=UINT32_MAX){*out=(uint8_t)value;ok=1;}}
   break;
  }
  absolutetime_to_nanoseconds(mach_absolute_time()-start,&ns);
  if(ns>=2000000ULL)break;
  __builtin_arm_yield();
 }
 io->end(io->ctx);if(!ok)h->failed++;return ok;
}
static int ace6_buttons_poll(struct ace6_buttons_io *io,struct ace6_buttons_hw *h,unsigned *mask){
 if(!ace6_buttons_read(io,h,0,0x10,&h->pon_status)||!ace6_buttons_read(io,h,1,0x10,&h->gpio_status))return 0;
 *mask=((h->pon_status&0x80)?1U:0U)|((h->pon_status&0x40)?2U:0U)|((h->gpio_status&1)?0U:4U);return 1;
}
static int ace6_buttons_setup(struct ace6_buttons_io *io,struct ace6_buttons_hw *h){
 *h=(struct ace6_buttons_hw){0};h->phase=1;
 h->arb_id=io->read(io->ctx,0xc400000);h->groups=io->read(io->ctx,0xc400004)&2047;
 if(h->arb_id<0x70000000U||h->arb_id>=0x80000000U||!h->groups||h->groups>1024){h->code=Ace6ButtonsVersion;return 0;}
 h->phase=2;
 for(unsigned i=0;i<h->groups;i++){
  uint32_t map=io->read(io->ctx,UINT64_C(0xc402000)+4*i);
  if(map==UINT32_MAX){h->code=Ace6ButtonsMapping;return 0;}
  if(!map)continue;unsigned id=(map>>8)&4095,p;
  if(id==0x013)p=0;else if(id==0x18d)p=1;else continue;
  uint32_t owner=io->read(io->ctx,UINT64_C(0xc42d000)+4*i);
  if(owner==UINT32_MAX){h->code=Ace6ButtonsMapping;return 0;}
  if(!h->matches[p]++){h->apid[p]=i;h->owner[p]=owner;}
  if(!(owner&7)){h->preferred[p]++;h->apid[p]=i;h->owner[p]=owner;}
 }
 for(unsigned p=0;p<2;p++)if(h->preferred[p]>1||(!h->preferred[p]&&h->matches[p]!=1)){h->code=Ace6ButtonsMapping;return 0;}
 h->bound=1;h->phase=3;
 for(unsigned p=0;p<2;p++)if(!ace6_buttons_read(io,h,p,4,&h->type[p])||!ace6_buttons_read(io,h,p,5,&h->subtype[p]))goto transfer_failed;
 if(h->type[0]!=1||h->subtype[0]!=9||h->type[1]!=0x10||h->subtype[1]<0x10||h->subtype[1]>0x13){h->code=Ace6ButtonsIdentity;return 0;}
 h->phase=4;
 for(unsigned i=0;i<7;i++)if(!ace6_buttons_read(io,h,1,0x40+i,&h->gpio[i]))goto transfer_failed;
 if((h->gpio[0]&3)!=0||(h->gpio[1]&7)!=1||(h->gpio[2]&7)>3||(h->gpio[4]&15)!=0||!(h->gpio[6]&0x80)){h->code=Ace6ButtonsPinConfig;return 0;}
 unsigned mask;h->phase=5;if(!ace6_buttons_poll(io,h,&mask))goto transfer_failed;
 h->code=Ace6ButtonsReady;return 1;
transfer_failed:h->code=Ace6ButtonsTransfer;return 0;
}
struct ace6_button_key {uint8_t last,valid,stable,armed,down;};
struct ace6_button_filter {struct ace6_button_key keys[3];};
// Require two equal samples and a released state before believing a press.
static void ace6_buttons_sample(struct ace6_button_filter *f,unsigned raw,unsigned valid,unsigned *down,unsigned *up){
 *down=*up=0;
 for(unsigned i=0;i<3;i++){struct ace6_button_key *k=&f->keys[i];unsigned b=1U<<i;uint8_t p=(raw&b)!=0;
  if(!(valid&b)){k->valid=k->stable=0;continue;}
  if(!k->valid||k->last!=p){k->valid=1;k->last=p;k->stable=1;continue;}
  if(k->stable<2)k->stable++;
  if(!k->armed){if(!p)k->armed=1;continue;}
  if(k->down!=p){k->down=p;if(p)*down|=b;else *up|=b;}
 }
}
static unsigned ace6_buttons_release(struct ace6_button_filter *f){
 unsigned up=0;for(unsigned i=0;i<3;i++){if(f->keys[i].down)up|=1U<<i;f->keys[i]=(struct ace6_button_key){0};}return up;
}
#endif

// ---- XnuButtons.inc ----
// SPDX-License-Identifier: MIT
struct ab_map {uint64_t physical,size;vm_offset_t virtual_address;};
static struct ab_map ab_maps[]={{0xc400000,0x3000,0},{0xc42d000,0x1000,0},{0xc440000,0x8000,0}};
static LCK_GRP_DECLARE(ab_group,"ace6-buttons");
static LCK_MTX_DECLARE(ab_lock,&ab_group);
static uint32_t ab_stop_requested;static unsigned ab_ready,ab_samples,ab_errors,ab_fail_run,ab_down[3],ab_up[3];
static struct ace6_buttons_hw ab_hw;static struct ace6_button_filter ab_filter;
static boolean_t ab_irq_previous;
SYSCTL_UINT(_kern_annibale,OID_AUTO,ace6_buttons_ready,CTLFLAG_RD|CTLFLAG_LOCKED,&ab_ready,0,"Ace6 physical button reader ready");
SYSCTL_UINT(_kern_annibale,OID_AUTO,ace6_buttons_samples,CTLFLAG_RD|CTLFLAG_LOCKED,&ab_samples,0,"Ace6 button samples");
static vm_offset_t ab_address(uint64_t a){
 for(unsigned i=0;i<sizeof(ab_maps)/sizeof(ab_maps[0]);i++)if(a>=ab_maps[i].physical&&a-ab_maps[i].physical<=ab_maps[i].size-4)return ab_maps[i].virtual_address+(vm_offset_t)(a-ab_maps[i].physical);
 return 0;
}
static uint32_t ab_read(void *ctx,uint64_t a){
 (void)ctx;if(__atomic_load_n(&ab_stop_requested,__ATOMIC_ACQUIRE))return UINT32_MAX;
 vm_offset_t v=ab_address(a);if(!v)return UINT32_MAX;
 __asm__ volatile("dmb osh"::: "memory");uint32_t r=*(volatile uint32_t *)v;__asm__ volatile("dmb osh"::: "memory");return r;
}
static void ab_write(void *ctx,uint64_t a,uint32_t value){
 (void)ctx;if(__atomic_load_n(&ab_stop_requested,__ATOMIC_ACQUIRE))return;
 // Defense in depth: observer command only, never a PMIC-write opcode/data.
 if(a<0xc440000||a>=0xc448000||(a-0xc440000)%0x20||(value&0xf800000fU)!=(1U<<27))return;
 vm_offset_t v=ab_address(a);if(!v)return;
 __asm__ volatile("dmb osh"::: "memory");*(volatile uint32_t *)v=value;__asm__ volatile("dmb osh"::: "memory");
}
static void ab_delay(void *ctx,uint32_t us){(void)ctx;delay_for_interval(us,NSEC_PER_USEC);}
static int ab_begin(void *ctx){
 (void)ctx;ab_irq_previous=ml_set_interrupts_enabled(FALSE);hakios_spmi_lock();
 if(__atomic_load_n(&ab_stop_requested,__ATOMIC_ACQUIRE)){hakios_spmi_unlock();ml_set_interrupts_enabled(ab_irq_previous);return 0;}
 return 1;
}
static void ab_end(void *ctx){(void)ctx;hakios_spmi_unlock();ml_set_interrupts_enabled(ab_irq_previous);}
static struct ace6_buttons_io ab_io={NULL,ab_read,ab_write,ab_delay,ab_begin,ab_end};
static void ab_post(unsigned mask,int down){
 static const unsigned ids[]={HAKIOS_BUTTON_LOCK,HAKIOS_BUTTON_VOLUME_UP,HAKIOS_BUTTON_VOLUME_DOWN};
 for(unsigned i=0;i<3;i++)if(mask&(1U<<i)){
  if(down)ab_down[i]++;else ab_up[i]++;
  hakios_touch_post(down?HAKIOS_BUTTON_DOWN:HAKIOS_BUTTON_UP,ids[i],0,0);
  hakios_tl("ace6-buttons: key=%u %s\n",ids[i],down?"down":"up");
 }
}
static void hakios_ace6_buttons_stop(void){
 __atomic_store_n(&ab_stop_requested,1,__ATOMIC_RELEASE);lck_mtx_lock(&ab_lock);
 ab_ready=0;ab_post(ace6_buttons_release(&ab_filter),0);lck_mtx_unlock(&ab_lock);
}
static uint32_t plq_buttons_quiesced;
static void hakios_ace6_buttons_quiesce(void){
 if(__atomic_exchange_n(&plq_buttons_quiesced,1u,__ATOMIC_ACQ_REL))return;
 // No PMIC configuration or interrupt source was acquired; no cleanup MMIO.
 // Every observer transaction holds the common spinlock with IRQs masked.
 __atomic_store_n(&ab_stop_requested,1,__ATOMIC_RELEASE);ab_ready=0;
 hakios_tl("ace6-buttons: quiesced samples=%u errors=%u power=%u/%u volup=%u/%u voldown=%u/%u reads=%u failed=%u\n",
  ab_samples,ab_errors,ab_down[0],ab_up[0],ab_down[1],ab_up[1],ab_down[2],ab_up[2],ab_hw.reads,ab_hw.failed);
}
static bool ab_setup(void){
 for(unsigned i=0;i<sizeof(ab_maps)/sizeof(ab_maps[0]);i++){ab_maps[i].virtual_address=ml_io_map((vm_offset_t)ab_maps[i].physical,(vm_size_t)ab_maps[i].size);if(!ab_maps[i].virtual_address)return false;}
 bool ok=ace6_buttons_setup(&ab_io,&ab_hw)!=0;
 hakios_tl("ace6-buttons: setup code=%u phase=%u arb=%x groups=%u pon=%u owner=%u matches=%u gpio=%u owner=%u matches=%u\n",
  ab_hw.code,ab_hw.phase,ab_hw.arb_id,ab_hw.groups,ab_hw.apid[0],ab_hw.owner[0],ab_hw.matches[0],ab_hw.apid[1],ab_hw.owner[1],ab_hw.matches[1]);
 hakios_tl("ace6-buttons: type=%x/%x subtype=%x/%x GPIO40=%x %x %x %x %x %x %x status=%x pon=%x pin=%x\n",
  ab_hw.type[0],ab_hw.type[1],ab_hw.subtype[0],ab_hw.subtype[1],ab_hw.gpio[0],ab_hw.gpio[1],ab_hw.gpio[2],ab_hw.gpio[3],ab_hw.gpio[4],ab_hw.gpio[5],ab_hw.gpio[6],ab_hw.last_status,ab_hw.pon_status,ab_hw.gpio_status);
 if(ok){ab_ready=1;hakios_tl("ACE6 XNU BUTTONS READY; power=PON7 volup=PON6 voldown=PM8550.GPIO6 read-only\n");}
 return ok;
}
static void ab_thread(__unused void *parameter,__unused wait_result_t result){
 lck_mtx_lock(&ab_lock);bool good=ab_setup();lck_mtx_unlock(&ab_lock);
 while(good&&!__atomic_load_n(&ab_stop_requested,__ATOMIC_ACQUIRE)){
  lck_mtx_lock(&ab_lock);
  if(!__atomic_load_n(&ab_stop_requested,__ATOMIC_ACQUIRE)){
   unsigned raw=0,down,up;int valid=ace6_buttons_poll(&ab_io,&ab_hw,&raw);ab_samples++;
   ace6_buttons_sample(&ab_filter,raw,valid?7:0,&down,&up);
   if(valid){ab_fail_run=0;ab_post(down,1);ab_post(up,0);}
   else {ab_errors++;if(++ab_fail_run>=3){ab_post(ace6_buttons_release(&ab_filter),0);ab_ready=0;good=false;hakios_tl("ace6-buttons: stopped after repeated read failure status=%x\n",ab_hw.last_status);}}
  }
  lck_mtx_unlock(&ab_lock);
  if(!good)break;assert_wait_timeout((event_t)&ab_stop_requested,THREAD_UNINT,20,NSEC_PER_MSEC);thread_block(THREAD_CONTINUE_NULL);
 }
 thread_terminate(current_thread());
}
static void plq110_buttons_init(void){
 uint32_t enabled=0;thread_t thread;
 if(!plq110_board_profile()||!PE_parse_boot_argn("ace6_buttons",&enabled,sizeof(enabled))||enabled==0)return;
 hakios_tl("ace6-buttons: runtime worker enabled; kernel topology owns CPU count\n");
 if(kernel_thread_start(ab_thread,NULL,&thread)==KERN_SUCCESS)thread_deallocate(thread);
}


void annibale_goodix_init(void) {
  plq110_s3910_init();
  plq110_buttons_init();
}

void annibale_touch_display_power(bool on) {
  (void)on;
}

void plq110_input_stop(void) {
  hakios_ace6_s3910_stop();
  hakios_ace6_buttons_stop();
  hakios_ace6_s3910_quiesce();
  hakios_ace6_buttons_quiesce();
}

void plq110_input_quiesce(void) {
  hakios_ace6_s3910_quiesce();
  hakios_ace6_buttons_quiesce();
}

void plq110_input_stats(uint32_t *t_ready, uint32_t *t_frames, uint32_t *t_down,
    uint32_t *t_bad, uint32_t *b_ready, uint32_t *b_samples) {
  if (t_ready)   *t_ready   = __atomic_load_n(&ace6_ready, __ATOMIC_RELAXED);
  if (t_frames)  *t_frames  = __atomic_load_n(&ace6_frames, __ATOMIC_RELAXED);
  if (t_down)    *t_down    = __atomic_load_n(&ace6_down, __ATOMIC_RELAXED);
  if (t_bad)     *t_bad     = __atomic_load_n(&ace6_bad, __ATOMIC_RELAXED);
  if (b_ready)   *b_ready   = __atomic_load_n(&ab_ready, __ATOMIC_RELAXED);
  if (b_samples) *b_samples = __atomic_load_n(&ab_samples, __ATOMIC_RELAXED);
}
