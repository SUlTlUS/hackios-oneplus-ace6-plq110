#include "plq110-s3910-geni.h"
// SPDX-License-Identifier: MIT
// Compiled only by the Ace6 driver manifest; shared protocol/MMIO primitives
// are embedded by make-xnu-touch.py so generic XNU sync needs only this .c file.
struct ace6_map {uint64_t physical,size;vm_offset_t virtual_address;};
static struct ace6_map ace6_maps[]={
  {0x100000,0x1f5000,0},{0xa90000,0x4000,0},{0xf100000,0x100000,0},
  {0xc400000,0x3000,0},{0xc42d000,0x1000,0},{0xc440000,0x8000,0},
  {0xc500000,0x400000,0},{0x16520000,0x10000,0},{0x81c60000,0x20000,0}
};
static LCK_GRP_DECLARE(ace6_touch_group,"ace6-s3910");
static LCK_MTX_DECLARE(ace6_touch_lock,&ace6_touch_group);
static uint32_t ace6_stop_requested,ace6_cleanup_io,ace6_mapped,ace6_session;
static unsigned ace6_ready,ace6_frames,ace6_bad,ace6_down,ace6_moves,ace6_up;
static struct ace6_touch_diagnostics ace6_diag;
static struct ace6_touch_identify ace6_id;
static struct ace6_tcm_info ace6_info;
static uint64_t ace6_report_total, ace6_report_max;
static unsigned ace6_report_reads, ace6_transport_failures;
static uint32_t ace6_gpio_half_us = ACE6_SPI_STARTUP_HALF_US;
static bool ace6_geni_live;
static struct ace6_touch_clock ace6_geni_vote;
static struct ace6_tcm_point ace6_points[10];
static struct ace6_tcm_packet ace6_packet;
static uint8_t ace6_config[ACE6_TCM_MAX];
SYSCTL_DECL(_kern_annibale);
SYSCTL_UINT(_kern_annibale,OID_AUTO,ace6_touch_ready,CTLFLAG_RD|CTLFLAG_LOCKED,&ace6_ready,0,"Ace6 touch session ready");
SYSCTL_UINT(_kern_annibale,OID_AUTO,ace6_touch_frames,CTLFLAG_RD|CTLFLAG_LOCKED,&ace6_frames,0,"Ace6 decoded report frames");
SYSCTL_UINT(_kern_annibale,OID_AUTO,ace6_touch_bad,CTLFLAG_RD|CTLFLAG_LOCKED,&ace6_bad,0,"Ace6 rejected report frames");
static int ace6_io_allowed(void) {
  return !__atomic_load_n(&ace6_stop_requested,__ATOMIC_ACQUIRE)||
    __atomic_load_n(&ace6_cleanup_io,__ATOMIC_ACQUIRE);
}
static vm_offset_t ace6_address(uint64_t physical) {
  for(unsigned i=0;i<sizeof(ace6_maps)/sizeof(ace6_maps[0]);i++) {
    struct ace6_map *m=&ace6_maps[i];
    if(physical>=m->physical&&physical-m->physical<=m->size-4)
      return m->virtual_address+(vm_offset_t)(physical-m->physical);
  }
  return 0;
}
static uint32_t ace6_read(void *ctx,uint64_t physical) {
  (void)ctx;if(!ace6_io_allowed())return UINT32_MAX;
  vm_offset_t a=ace6_address(physical);if(!a)return UINT32_MAX;
  __asm__ volatile("dmb osh" ::: "memory");uint32_t v=*(volatile uint32_t *)a;
  __asm__ volatile("dmb osh" ::: "memory");return v;
}
static void ace6_write(void *ctx,uint64_t physical,uint32_t v) {
  (void)ctx;if(!ace6_io_allowed())return;
  vm_offset_t a=ace6_address(physical);if(!a)return;
  __asm__ volatile("dmb osh" ::: "memory");*(volatile uint32_t *)a=v;
  __asm__ volatile("dmb osh" ::: "memory");
}
static void ace6_delay(void *ctx, uint32_t us)
{
  (void)ctx;
  if (!us) {
    return;
  }
  if (us > 250u && !__atomic_load_n(&ace6_cleanup_io, __ATOMIC_ACQUIRE)) {
    delay_for_interval(us, NSEC_PER_USEC);
    return;
  }
  uint64_t deadline;
  clock_interval_to_deadline(us, NSEC_PER_USEC, &deadline);
  while (mach_absolute_time() < deadline) {
    __builtin_arm_yield();
  }
}
static uint64_t ace6_micros_now(void)
{
  uint64_t ns = 0;
  absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
  return ns / 1000ULL;
}
static struct ace6_touch_clock_io ace6_io = {NULL, ace6_read, ace6_write, ace6_delay};
static struct plq_geni ace6_geni = {.io = &ace6_io};

static void ace6_geni_release_votes(void)
{
  uint32_t votes = ace6_read(NULL, ACE6_TOUCH_VOTE);
  if (ace6_geni_vote.added && votes != UINT32_MAX) {
    ace6_write(NULL, ACE6_TOUCH_VOTE, votes & ~ace6_geni_vote.added);
  }
  ace6_geni_vote.added = 0;
}

static bool ace6_gpio_spi_pins(void)
{
  return ati_cfg(&ace6_io, 48, 0x80) && ati_cfg(&ace6_io, 49, 0x240) &&
    ati_cfg(&ace6_io, 50, 0x280);
}

static bool ace6_geni_close(void)
{
  ace6_geni_live = false;
  ati_output(&ace6_io, 51, 1);
  bool pins = ace6_gpio_spi_pins();
  bool idle = plq_geni_restore(&ace6_geni);
  if (idle) {
    ace6_geni_release_votes();
  }
  return pins && idle;
}

static bool ace6_geni_open(void)
{
  ace6_geni_vote = (struct ace6_touch_clock){0};
  uint32_t hz = 0;
  if (ace6_touch_clock_vote(&ace6_io, &ace6_geni_vote, ACE6_TOUCH_BUS_MASK) &&
      ace6_touch_clock_wait(&ace6_io, 0x123140) && ace6_touch_clock_wait(&ace6_io, 0x123144) &&
      ace6_touch_clock_vote(&ace6_io, &ace6_geni_vote, ACE6_TOUCH_MASK) &&
      ace6_touch_clock_wait(&ace6_io, 0x1183cc)) {
    hz = plq_geni_source_hz(&ace6_io);
    if (plq_geni_init(&ace6_geni, hz) &&
        ati_cfg(&ace6_io, 48, 0x84) && ati_cfg(&ace6_io, 49, 0x44) &&
        ati_cfg(&ace6_io, 50, 0x84)) {
      hakios_tl("ace6-touch: GENI configured source=%u hz=%u fw=%x if=%x clk=%x dma=%x\n",
        hz, ace6_geni.hz, plq_geni_read(&ace6_geni, PLQ_GENI_FIRMWARE), ace6_geni.if_disable,
        plq_geni_read(&ace6_geni, PLQ_GENI_CLOCK), plq_geni_read(&ace6_geni, PLQ_GENI_DMA_MODE_EN));
      ace6_geni_live = true;
      return true;
    }
    hakios_tl("ace6-touch: GENI probe source=%u fw=%x if=%x hw=%x status=%x tx=%x rx=%x reg=%x\n",
      hz, plq_geni_read(&ace6_geni, PLQ_GENI_FIRMWARE), plq_geni_read(&ace6_geni, PLQ_GENI_IF_DISABLE),
      plq_geni_read(&ace6_geni, PLQ_GENI_HW_PARAM), plq_geni_read(&ace6_geni, PLQ_GENI_STATUS),
      plq_geni_read(&ace6_geni, PLQ_GENI_TX_STATUS), plq_geni_read(&ace6_geni, PLQ_GENI_RX_STATUS),
      ace6_geni.unreadable);
  }
  hakios_tl("ace6-touch: GENI setup unavailable source=%u\n", hz);
  if (!ace6_geni_close()) {
    hakios_tl("ace6-touch: GENI rollback failed\n");
  }
  return false;
}

static int ace6_transfer(void *ctx, const uint8_t *tx, uint8_t *rx, size_t n)
{
  (void)ctx;
  if (!ace6_io_allowed()) {
    return 0;
  }
  if (!ace6_geni_live) {
    return !ace6_geni.configured && ati_wire(&ace6_io, tx, rx, n, ace6_gpio_half_us);
  }
  // Keep TouchComm's original GPIO CS framing and inter-transfer delays.
  ati_output(&ace6_io, 51, 0);
  ace6_delay(NULL, 10);
  bool ok = plq_geni_transfer(&ace6_geni, tx, rx, n);
  ace6_delay(NULL, 10);
  ati_output(&ace6_io, 51, 1);
  ace6_delay(NULL, 200);
  return ok;
}
static struct ace6_tcm_bus ace6_bus={NULL,ace6_transfer,ace6_delay};
static void ace6_release_points(void) {
  for(unsigned i=0;i<10;i++)if(ace6_points[i].active) {
    hakios_touch_post(HAKIOS_TOUCH_UP,i,ace6_points[i].x*65535u/ace6_info.x,
      ace6_points[i].y*65535u/ace6_info.y);ace6_points[i].active=0;ace6_up++;
  }
}
static void ace6_cleanup(void) {
  __atomic_store_n(&ace6_cleanup_io,1,__ATOMIC_RELEASE);ace6_ready=0;
  if (__atomic_exchange_n(&ace6_session,0,__ATOMIC_ACQ_REL)) {
    if (ace6_geni.configured || ace6_geni_vote.added) {
      (void)ace6_geni_close();
    }
    ace6_touch_identify_stop(&ace6_io,&ace6_id);
  }
  __atomic_store_n(&ace6_cleanup_io,0,__ATOMIC_RELEASE);
}
static void hakios_ace6_s3910_stop(void) {
  // Finish an already locked bus transaction before denying further IO.
  lck_mtx_lock(&ace6_touch_lock);
  __atomic_store_n(&ace6_stop_requested,1,__ATOMIC_RELEASE);
  ace6_release_points();ace6_cleanup();
  lck_mtx_unlock(&ace6_touch_lock);
}
// Invoked under the USB mutex: never wait for touch, and never access hardware.
static int hakios_ace6_s3910_diagnostics(unsigned selector,char *out,unsigned bytes) {
  if(selector>2||bytes<56||!out||!lck_mtx_try_lock(&ace6_touch_lock))return 0;
  ace6_diag.frames=ace6_frames;ace6_diag.bad=ace6_bad;
  int ok=ace6_touch_format(selector,&ace6_diag,out,bytes);
  lck_mtx_unlock(&ace6_touch_lock);return ok;
}
// A single-core return/panic may interrupt the polling thread mid-SPI. Mask
// IRQs while deasserting CS/reset and restoring the owned session; after that
// all resumed worker IO is denied. No sleeping mutex is taken on this path.
static uint32_t plq_s3910_quiesced;
static void hakios_ace6_s3910_quiesce(void) {
  __atomic_store_n(&ace6_stop_requested,1,__ATOMIC_RELEASE);
  if(__atomic_exchange_n(&plq_s3910_quiesced,1u,__ATOMIC_ACQ_REL))return;
  if(!__atomic_load_n(&ace6_mapped,__ATOMIC_ACQUIRE))return;
  boolean_t old=ml_set_interrupts_enabled(FALSE);
  if(__atomic_load_n(&ace6_session,__ATOMIC_ACQUIRE))ace6_cleanup();
  else if(ace6_id.gpio_saved&&!ace6_id.gpio_restored&&ace6_id.phase>=5) {
    __atomic_store_n(&ace6_cleanup_io,1,__ATOMIC_RELEASE);
    ati_output(&ace6_io,51,1);ati_output(&ace6_io,161,0);
    __atomic_store_n(&ace6_cleanup_io,0,__ATOMIC_RELEASE);
  }
  ml_set_interrupts_enabled(old);
  hakios_tl("ace6-touch: quiesced frames=%u bad=%u down=%u move=%u up=%u gpio=%u avdd=%u rsc=%u\n",
    ace6_frames,ace6_bad,ace6_down,ace6_moves,ace6_up,
    ace6_id.gpio_restored,ace6_id.power.avdd_restored,ace6_id.power.rsc_restored);
  if (ace6_report_reads != 0) {
    uint64_t mean_ns, max_ns;
    absolutetime_to_nanoseconds(ace6_report_total / ace6_report_reads, &mean_ns);
    absolutetime_to_nanoseconds(ace6_report_max, &max_ns);
    hakios_tl("ace6-touch: report reads=%u mean_us=%llu max_us=%llu\n",
      ace6_report_reads, mean_ns / 1000, max_ns / 1000);
  }
  hakios_tl("ace6-touch: faults read=%u decode=%u stop=%u last_read=%u last_decode=%u index=%u code=%x bytes=%u\n",
    ace6_diag.read_bad,ace6_diag.decode_bad,ace6_diag.stop_bad,ace6_diag.last_read,
    ace6_diag.last_decode,ace6_diag.index,ace6_diag.code,ace6_diag.bytes);
  hakios_tl("ace6-touch: wire h=%02x%02x%02x%02x p=%02x%02x t=%02x valid=%u\n",
    ace6_diag.wire.header[0],ace6_diag.wire.header[1],ace6_diag.wire.header[2],ace6_diag.wire.header[3],
    ace6_diag.wire.prefix[0],ace6_diag.wire.prefix[1],ace6_diag.wire.padding,ace6_diag.wire.valid);
}
static bool ace6_cmd(uint8_t code,const uint8_t *p,unsigned n) {
  return ace6_tcm_command(&ace6_bus,code,p,n,&ace6_packet)!=0;
}
static bool ace6_verify_bus(void)
{
  struct ace6_tcm_info check;
  return ace6_cmd(0x20, NULL, 0) && ace6_tcm_app_info(&ace6_packet, &check) &&
    check.x == ace6_info.x && check.y == ace6_info.y && check.slots == ace6_info.slots;
}

static bool ace6_setup(void) {
  for(unsigned i=0;i<sizeof(ace6_maps)/sizeof(ace6_maps[0]);i++) {
    ace6_maps[i].virtual_address=ml_io_map((vm_offset_t)ace6_maps[i].physical,(vm_size_t)ace6_maps[i].size);
    if(!ace6_maps[i].virtual_address)return false;
  }
  __atomic_store_n(&ace6_mapped,1,__ATOMIC_RELEASE);
  if(!ace6_touch_identify_start(&ace6_io,&ace6_id)) {
    hakios_tl("ace6-touch: init blocked phase=%u power=%u protocol=%u clock=%s\n",
      ace6_id.phase,ace6_id.power.code,ace6_id.protocol,ace6_touch_clock_name(ace6_id.clock.code));
    return false;
  }
  __atomic_store_n(&ace6_session,1,__ATOMIC_RELEASE);
  uint8_t report=0x11,lbp[]={0x11,2,0},doze[]={1,1,0};
  if(!ace6_cmd(6,&report,1))return false;
  bool got=false;
  for(unsigned i=0;i<5;i++) {
    if(!ace6_cmd(0x20,NULL,0))return false;
    if(ace6_tcm_app_info(&ace6_packet,&ace6_info)){got=true;break;}
    ace6_delay(NULL,50000);
  }
  if(!got||!ace6_cmd(0x24,lbp,3)||!ace6_cmd(0x24,doze,3))return false;
  bzero(ace6_config,sizeof(ace6_config));memcpy(ace6_config,ace6_tcm_layout,sizeof(ace6_tcm_layout));
  if(!ace6_cmd(0x26,ace6_config,ace6_info.config_bytes)||!ace6_cmd(0x25,NULL,0)||
     ace6_packet.n<sizeof(ace6_tcm_layout)||memcmp(ace6_packet.data,ace6_tcm_layout,sizeof(ace6_tcm_layout)))return false;

  // Confirm a complete read-only TouchComm command before enabling reports.
  if (ace6_geni_open() && !ace6_verify_bus()) {
    hakios_tl("ace6-touch: GENI TouchComm verification failed irq=%x sent=%u rx=%u\n",
      ace6_geni.last_irq, ace6_geni.last_sent, ace6_geni.last_received);
    if (!ace6_geni_close()) {
      return false;
    }
  }
  if (!ace6_geni_live) {
    // Try zero-delay MMIO bitbang (~2-3 MHz, under the 19 MHz chip max), then 1 us, then 10 us.
    ace6_gpio_half_us = ACE6_SPI_REPORT_HALF_US;
    if (!ace6_verify_bus()) {
      hakios_tl("ace6-touch: fast GPIO half_us=%u handshake failed; trying %u us\n",
        ace6_gpio_half_us, ACE6_SPI_FAST_HALF_US);
      ace6_gpio_half_us = ACE6_SPI_FAST_HALF_US;
      if (!ace6_verify_bus()) {
        ace6_gpio_half_us = ACE6_SPI_STARTUP_HALF_US;
        hakios_tl("ace6-touch: fast GPIO handshake failed; using startup clock\n");
      }
    }
  }
  if (!ace6_cmd(5, &report, 1)) {
    if (ace6_geni_live && !ace6_geni_close()) {
      return false;
    }
    ace6_gpio_half_us = ACE6_SPI_STARTUP_HALF_US;
    if (!ace6_cmd(5, &report, 1)) {
      return false;
    }
  }
  ace6_ready=1;
  hakios_tl("ACE6 XNU TOUCH READY; part=%s raw=%ux%u slots=%u mode=%s clock_hz=%u gpio_half_us=%u active=%u idle=%u\n",
    ace6_id.identity.part, ace6_info.x, ace6_info.y, ace6_info.slots,
    ace6_geni_live ? "GENI-FIFO" : "software-SPI", ace6_geni_live ? ace6_geni.hz : 0,
    ace6_geni_live ? 0 : ace6_gpio_half_us, 2000u, 8000u);
  return true;
}
static void ace6_transport_failed(void)
{
  if (++ace6_transport_failures < 3) {
    return;
  }
  ace6_transport_failures = 0;
  if (ace6_geni_live) {
    bool restored = ace6_geni_close();
    ace6_gpio_half_us = ACE6_SPI_FAST_HALF_US;
    hakios_tl("ace6-touch: GENI runtime fallback restored=%u\n", restored);
    if (!restored) {
      __atomic_store_n(&ace6_stop_requested, 1, __ATOMIC_RELEASE);
    }
  } else if (ace6_gpio_half_us == ACE6_SPI_REPORT_HALF_US) {
    ace6_gpio_half_us = ACE6_SPI_FAST_HALF_US;
    hakios_tl("ace6-touch: fast GPIO runtime fallback to %u us\n", ace6_gpio_half_us);
  } else if (ace6_gpio_half_us < ACE6_SPI_STARTUP_HALF_US) {
    ace6_gpio_half_us = ACE6_SPI_STARTUP_HALF_US;
    hakios_tl("ace6-touch: fast GPIO runtime fallback to startup clock\n");
  }
}

static bool ace6_poll(void) {
  if(ace6_read(NULL,ati_pin(162)+4)&1)return false;
  struct ace6_tcm_wire wire;
  uint64_t began = mach_absolute_time();
  unsigned reason=ace6_tcm_read_detailed(&ace6_bus,&ace6_packet,&wire),index=0xff;
  if(reason){
    ace6_bad++;ace6_diag.read_bad++;ace6_diag.last_read=reason;
    ace6_diag.index=0xff;ace6_diag.code=ace6_packet.code;ace6_diag.bytes=wire.bytes;ace6_diag.wire=wire;
    unsigned stopped=__atomic_load_n(&ace6_stop_requested,__ATOMIC_ACQUIRE)!=0;
    ace6_diag.stop_bad+=stopped;
    if(ace6_bad<=8)hakios_tl("ace6-touch: reject read=%u stop=%u h=%02x%02x%02x%02x p=%02x%02x t=%02x valid=%u\n",
      reason,stopped,wire.header[0],wire.header[1],wire.header[2],wire.header[3],wire.prefix[0],wire.prefix[1],wire.padding,wire.valid);
    ace6_release_points();ace6_transport_failed();return true;
  }
  if(ace6_packet.code!=0x11)return true;
  struct ace6_tcm_point points[10];
  reason=ace6_tcm_decode_detailed(&ace6_packet,&ace6_info,points,&index);
  if(reason){
    ace6_bad++;ace6_diag.decode_bad++;ace6_diag.last_decode=reason;
    ace6_diag.index=index;ace6_diag.code=ace6_packet.code;ace6_diag.bytes=ace6_packet.n;ace6_diag.wire=wire;
    unsigned stopped=__atomic_load_n(&ace6_stop_requested,__ATOMIC_ACQUIRE)!=0;ace6_diag.stop_bad+=stopped;
    if(ace6_bad<=8)hakios_tl("ace6-touch: reject decode=%u index=%u stop=%u code=%x bytes=%u\n",
      reason,index,stopped,ace6_packet.code,ace6_packet.n);
    ace6_transport_failed();
    return true;
  }
  ace6_transport_failures = 0;
  uint64_t elapsed = mach_absolute_time() - began;
  ace6_report_total += elapsed;
  if (elapsed > ace6_report_max) {
    ace6_report_max = elapsed;
  }
  ++ace6_report_reads;
  ace6_frames++;
  for(unsigned i=0;i<10;i++) {
    if(points[i].active) {
      unsigned x=points[i].x*65535u/ace6_info.x,y=points[i].y*65535u/ace6_info.y;
      if(!ace6_points[i].active){ace6_down++;hakios_touch_post(HAKIOS_TOUCH_DOWN,i,x,y);}
      else if(points[i].x!=ace6_points[i].x||points[i].y!=ace6_points[i].y) {
        ace6_moves++;hakios_touch_post(HAKIOS_TOUCH_MOVE,i,x,y);
      }
    }else if(ace6_points[i].active) {
      ace6_up++;hakios_touch_post(HAKIOS_TOUCH_UP,i,ace6_points[i].x*65535u/ace6_info.x,
        ace6_points[i].y*65535u/ace6_info.y);
    }
    ace6_points[i]=points[i];
  }
  return true;
}
static uint64_t ace6_five_since_us;
static uint32_t plq_five_finger_exit;

#define ACE6_ACTIVE_POLL_US 2000u
#define ACE6_IDLE_POLL_US   8000u
#define ACE6_IDLE_HOLD_US   200000u

static bool ace6_any_down(void)
{
  for (unsigned i = 0; i < 10; i++) {
    if (ace6_points[i].active) {
      return true;
    }
  }
  return false;
}

static uint32_t ace6_poll_next_sleep_us(uint64_t looked_us, uint64_t done_us,
    bool got_event, bool any_down, uint64_t *last_active_us, uint64_t *next_deadline_us, bool *in_active)
{
  bool prev_active = *in_active;
  if (got_event || any_down) {
    *last_active_us = done_us;
    *in_active = true;
  } else if (*in_active && done_us >= *last_active_us &&
             done_us - *last_active_us >= ACE6_IDLE_HOLD_US) {
    *in_active = false;
  }
  uint32_t period = *in_active ? ACE6_ACTIVE_POLL_US : ACE6_IDLE_POLL_US;
  uint64_t desired = (*next_deadline_us == 0 || *in_active != prev_active)
      ? looked_us + period
      : *next_deadline_us + period;
  if (desired <= done_us || desired - done_us > (uint64_t)period * 2u) {
    desired = done_us + period;
  }
  *next_deadline_us = desired;
  return (uint32_t)(desired - done_us);
}

static void ace6_thread(__unused void *parameter,__unused wait_result_t result) {
  lck_mtx_lock(&ace6_touch_lock);
  bool good=ace6_setup();
  if(!good){hakios_tl("ace6-touch: setup failed code=%x bytes=%u\n",ace6_packet.code,ace6_packet.n);ace6_cleanup();}
  lck_mtx_unlock(&ace6_touch_lock);
  uint64_t last_active_us = 0, next_deadline_us = 0;
  bool in_active = false;
  while(good&&!__atomic_load_n(&ace6_stop_requested,__ATOMIC_ACQUIRE)) {
    uint64_t looked_us = ace6_micros_now();
    bool got_event = false, any_down = false;
    int do_five_exit=0;
    lck_mtx_lock(&ace6_touch_lock);
    if(!__atomic_load_n(&ace6_stop_requested,__ATOMIC_ACQUIRE)) {
      got_event = ace6_poll();
      any_down = ace6_any_down();
      unsigned active_count=0;
      for(unsigned i=0;i<10;i++)if(ace6_points[i].active)active_count++;
      if(active_count>=5) {
        if(ace6_five_since_us == 0)ace6_five_since_us = looked_us;
        else if(looked_us >= ace6_five_since_us && looked_us - ace6_five_since_us >= 1500000ULL &&
                !__atomic_load_n(&plq_five_finger_exit,__ATOMIC_ACQUIRE)) {
          __atomic_store_n(&plq_five_finger_exit,1u,__ATOMIC_RELEASE);
          do_five_exit=1;
        }
      } else {
        ace6_five_since_us=0;
      }
    }
    lck_mtx_unlock(&ace6_touch_lock);
    if(do_five_exit) {
      annibale_tl("PLQ110 5-FINGER RETURN\n");
      plq110_input_stop();
      plq110_ramoops_flush_console();
      plq110_os_reset_after_display();
    }
    uint64_t done_us = ace6_micros_now();
    uint32_t next_us = ace6_poll_next_sleep_us(looked_us, done_us, got_event, any_down,
        &last_active_us, &next_deadline_us, &in_active);
    assert_wait_timeout((event_t)&ace6_stop_requested,THREAD_UNINT,next_us,NSEC_PER_USEC);
    thread_block(THREAD_CONTINUE_NULL);
  }
  thread_terminate(current_thread());
}
static void plq110_s3910_init(void) {
  uint32_t enabled=0;thread_t thread;
  if(!plq110_board_profile()||!PE_parse_boot_argn("touchscreen",&enabled,sizeof(enabled))||enabled==0)return;
  hakios_tl("ace6-touch: runtime worker enabled; kernel topology owns CPU count\n");
  if(kernel_thread_start(ace6_thread,NULL,&thread)==KERN_SUCCESS)thread_deallocate(thread);
}
