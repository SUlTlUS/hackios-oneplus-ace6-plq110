#!/usr/bin/env python3
"""Run the production feeder with simulated ring, DSP and amplifier results."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(os.environ.get('AUDIO_REACH_SOURCE', ROOT / 'xnu/files/bsd/dev/annibale/annibale_audio_reach.c'))
text = SOURCE.read_text()
functions = []
for name in ('recover_audioreach_playback', 'reach_gpr_event', 'reach_feeder_thread', 'reach_audio_sink', 'annibale_audio_reach_is_active'):
    match = re.search(r'(?:static )?(?:void|bool|uint32_t)\s+' + name + r'\([^;]*?\)\s*\{', text)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    functions.append(text[match.start():end])
function = '\n'.join(functions)
HARNESS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#define PERIOD_FRAMES 960
#define QUIET_PERIODS 250
#define STALL_TIMEOUT_MS 500u
#define MAX_STALL_RECOVERIES 4u
#define SLOTS 8
#define IN_FLIGHT 4
#define RING_FRAMES 32768u
#define RING_MASK (RING_FRAMES-1u)
#define NSEC_PER_MSEC 1000000ULL
#define ANNIBALE_GUARD_SILENT 999
#define THREAD_UNINT 0
#define THREAD_AWAKENED 0
#define THREAD_CONTINUE_NULL 0
#define audio_spin_lock ((void *)1)
#define CHANNELS 2u
#define PERIOD_BYTES (PERIOD_FRAMES * CHANNELS * 2u)
#define OUR_PORT 0x2001u
#define IID_PLAY_SHMEM 0x6001u
#define OP_WRITE_DONE 0x05001004u
#define OP_GRAPH_PREPARE 0x01001001u
#define OP_GRAPH_START 0x01001002u
#define OP_GRAPH_STOP 0x01001003u
#define OP_GRAPH_FLUSH 0x01001005u
#define SG_PLAY 0x4001u
#define SG_SPEAKER 0x4005u
#ifndef __DECONST
#define __DECONST(t, v) ((t)(uintptr_t)(const void *)(v))
#endif
#ifndef __DEVOLATILE
#define __DEVOLATILE(t, v) ((t)(uintptr_t)(v))
#endif
static uint8_t mock_dma[0x10000];
static volatile uint8_t *reach_buffer = mock_dma;
typedef int wait_result_t;
typedef void *event_t;
static uint32_t ring_head=960, ring_tail, in_flight_mask, reach_sent_count=100, reach_done_count=100;
static uint32_t reach_sync_mode, map_handle=0x1234, reach_recovery_count;
static uint64_t dsp_address=0x1cf66f000ULL, sim_now_ns;
static bool reach_write_failed, reach_stream_active, reach_recovering, locked;
static unsigned reports, iterations, feeds, amp_on, amp_off, graph_cmds, stop_play_cmds;
static bool loud, fail, second;
static bool fail_start, fail_stop, fail_submission;
static bool sim_stall_single, sim_stall_stop_fail, stall_injected, sim_flush_event;
static uint32_t stuck_mask;
static int16_t ring_data[2*RING_FRAMES];
static int16_t *ring_storage=ring_data;
static jmp_buf finished;
static bool annibale_mic_gpr_event(uint32_t a, uint32_t b, uint32_t c, const void *d, uint32_t e) {
    (void)a;(void)b;(void)c;(void)d;(void)e;return false;
}
static void clock_get_uptime(uint64_t *out) { *out = sim_now_ns; }
static void absolutetime_to_nanoseconds(uint64_t ticks, uint64_t *out) { *out = ticks; }
static bool reach_gpr_event(uint32_t src_port, uint32_t dst_port, uint32_t opcode,
    uint32_t token, const void *payload, uint32_t len);
static bool gpr_graph_cmd(uint32_t opcode, uint32_t sg, const char *descr) {
    (void)descr; graph_cmds++;
    if (opcode == OP_GRAPH_STOP && sg == SG_PLAY) {
        stop_play_cmds++;
        if (sim_stall_stop_fail) return false;
        if (sim_flush_event) {
            uint32_t w[8] = { (uint32_t)dsp_address, (uint32_t)(dsp_address >> 32), map_handle, 9u, 0, 0, 0, 0 };
            assert(reach_gpr_event(IID_PLAY_SHMEM, OUR_PORT, OP_WRITE_DONE, 0, w, sizeof(w)));
            assert(!reach_write_failed);
        }
    }
    return true;
}
static void lck_spin_lock(void *p) { (void)p;assert(!locked);locked=true; }
static void lck_spin_unlock(void *p) { (void)p;assert(locked);locked=false; }
static void say(const char *format,...) {
    if(strncmp(format,"PCM drained:",12)) return;
    assert(!locked);
    va_list ap;va_start(ap,format);
    unsigned sent=va_arg(ap,unsigned),done=va_arg(ap,unsigned),backlog=va_arg(ap,unsigned);
    unsigned inflight=va_arg(ap,unsigned),error=va_arg(ap,unsigned);va_end(ap);
    assert(sent==reach_sent_count && done==reach_done_count && sent>100);
    assert(sim_stall_single ? (sent > done) : (sent == done));
    assert(!backlog && !inflight && !error && !reach_stream_active);
    reports++;
}
static bool annibale_adsp_gpr_ready(void) { return true; }
static bool build_audioreach_graphs(void) { return true; }
static void delay_for_interval(int a,int b) { (void)a;(void)b; }
static void *current_thread(void) { return NULL; }
static void thread_terminate(void *p) {
    (void)p;assert((fail || fail_submission || sim_stall_stop_fail) && reports==0u);
    assert(reach_write_failed && !reach_stream_active);longjmp(finished,1);
}
static bool annibale_audio_volume(uint32_t *a,bool *b,uint32_t *c) { (void)a;(void)b;(void)c;return false; }
static void annibale_guard_attenuation(uint32_t a) { (void)a; }
static void annibale_audio_amp_set_volume(uint32_t a,bool b) { (void)a;(void)b; }
static bool annibale_audio_amp_power(bool on) {
    if(on) {amp_on++;return !fail_start;}
    amp_off++;return !fail_stop;
}
static bool fill_period_slot(uint32_t slot,bool muted) {
    (void)slot;(void)muted;
    ring_tail=ring_head;feeds++;return loud && feeds==1;
}
static bool queue_audio_period_async(uint32_t slot) {
    if(fail_submission) return false;
    assert(!(in_flight_mask&(1u<<slot)));in_flight_mask|=1u<<slot;reach_sent_count++;return true;
}
static bool send_audio_period(uint32_t slot) { (void)slot;reach_sent_count++;reach_done_count++;return true; }
static void clock_interval_to_deadline(uint32_t ms,int scale,uint64_t *out) { (void)ms;(void)scale;*out=0; }
static void assert_wait_deadline(event_t e,int mode,uint64_t deadline) { (void)e;(void)mode;(void)deadline; }
static void clear_wait(void *thread,int reason) { (void)thread;(void)reason; }
static void thread_wakeup(event_t e) { (void)e; }
static void thread_block(int mode) {
    (void)mode;assert(++iterations<2000);
    sim_now_ns += 50ULL * NSEC_PER_MSEC;
    if(fail) {reach_write_failed=true;return;}
    if((sim_stall_single || sim_stall_stop_fail) && !stall_injected && in_flight_mask != 0) {
        /* Pin one slot so completion stops advancing until stall recovery fires. */
        stuck_mask = in_flight_mask & (~in_flight_mask + 1u);
        stall_injected = true;
    }
    uint32_t completing = in_flight_mask & ~stuck_mask;
    reach_done_count += (unsigned)__builtin_popcount(completing);
    in_flight_mask &= stuck_mask;
    if (reach_recovery_count > 0) {
        stuck_mask = 0;
    }
    if(reports==1 && !second) {ring_head+=960;second=true;}
    if(fail_start && iterations >= 10) longjmp(finished, 1);
    if(reports==2 && iterations>300) longjmp(finished,1);
}
PRODUCTION_FUNCTION
int main(int argc,char **argv) {
    assert(argc==2);
    reach_sync_mode=!strcmp(argv[1],"sync");fail=!strcmp(argv[1],"error");
    fail_start=!strcmp(argv[1],"startup-failure");fail_stop=!strcmp(argv[1],"shutdown-failure");
    fail_submission=!strcmp(argv[1],"submission-failure");
    sim_stall_single=!strcmp(argv[1],"stall-recover");
    sim_stall_stop_fail=!strcmp(argv[1],"stall-stop-fail");
    sim_flush_event=sim_stall_single;
    loud=!strcmp(argv[1],"loud") || fail_start || fail_stop;
    if(!setjmp(finished)) reach_feeder_thread(NULL,0);
    bool failed=fail || fail_submission || sim_stall_stop_fail;
    assert(reports==(failed ? 0u : 2u));
    if(sim_stall_stop_fail) {
        /* STOP SG_PLAY failed: stuck slot MUST remain pinned and not be reclaimed. */
        assert(stop_play_cmds == 1 && reach_recovery_count == 0);
        assert(in_flight_mask == stuck_mask && in_flight_mask != 0);
    } else if(sim_stall_single) {
        assert(stop_play_cmds == 1 && reach_recovery_count == 1 && graph_cmds == 7);
        assert(in_flight_mask == 0 && !reach_write_failed);
    } else if(fail || fail_submission) assert(!amp_on && amp_off==1);
    else if(fail_start) assert(amp_on>=1 && !amp_off && !reach_write_failed);
    else if(fail_stop) assert(amp_on==1 && amp_off==1 && !reach_write_failed);
    else assert(amp_on==(loud ? 1u : 0u) && amp_off==amp_on);
    if(failed) {
        uint32_t head=ring_head,pending=in_flight_mask;
        const int16_t frames[2]={100,-100};
        assert(reach_audio_sink(frames,1)==0 && ring_head==head);
        assert(in_flight_mask==pending && ring_storage==ring_data);
        assert(annibale_audio_reach_is_active()==(pending!=0));
    } else if(fail_start || fail_stop || sim_stall_single) {
        const int16_t frames[2]={100,-100};
        assert(reach_audio_sink(frames,1)==1);
    }
    /* Outside recovery, a non-zero OP_WRITE_DONE status must fail playback. */
    if(sim_stall_single) {
        uint32_t w[8] = { (uint32_t)dsp_address, (uint32_t)(dsp_address >> 32), map_handle, 9u, 0, 0, 0, 0 };
        assert(reach_gpr_event(IID_PLAY_SHMEM, OUR_PORT, OP_WRITE_DONE, 0, w, sizeof(w)));
        assert(reach_write_failed);
    }
    puts("PASS: feeder drain and amplifier failure contract");
}
'''
with tempfile.TemporaryDirectory(prefix='audio-drain-') as temp:
    folder = Path(temp)
    src = folder / 'test.c'
    binary = folder / 'test'
    src.write_text(HARNESS.replace('PRODUCTION_FUNCTION', function))
    subprocess.run(['clang', '-std=gnu11', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(binary)], check=True)
    for case in ['async', 'sync', 'loud', 'error', 'submission-failure', 'startup-failure', 'shutdown-failure', 'stall-recover', 'stall-stop-fail']:
        result = subprocess.run([binary, case], capture_output=True, text=True, timeout=5)
        assert result.returncode == 0, (case, result.stdout, result.stderr)
        print(f'PASS {case}: {result.stdout.strip()}')
