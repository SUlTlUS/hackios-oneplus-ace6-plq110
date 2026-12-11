"""Test the post-EBS drawing contract on ordinary host memory and the linked halt on Arm64."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

import userspace_evidence_os as normal
import userspace_evidence as e
from verify import MachO

# These callbacks implement a host text grid and mapping query only. This
# fixture creates no process, syscall, mount, physical display or board receipt.
PREFIX = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ATTR_NONE 0
typedef uintptr_t vm_offset_t;
static int vm_initialized,gc_initialized,gc_enabled,gc_acquired,gc_graphics_boot,serial,locked,can_lock;
static unsigned PAGE_SIZE,vcputc_lock,vconsole_lck_grp,drawn,lookups;
static uint64_t bad_at,lastVideoVirt,lastVideoMapSize;
static char grid[64];
static char *vc_rendered_font;
static struct { unsigned v_width,v_height,v_depth,v_rowbytes,v_rotate,v_columns,v_rows; uint64_t v_baseaddr,v_physaddr; } vinfo;
static void vc_paint_char(void) {}
static void other_backend(void) {}
static struct { void (*paint_char)(void); } gc_ops;
static bool console_is_serial(void) {return serial;}
static bool lck_ticket_lock_try(unsigned *a,unsigned *b) {assert(!locked); return locked=can_lock;}
#define VCPUTC_LOCK_UNLOCK() do {assert(locked); locked=0;} while(0)
static uint64_t kvtophys(uint64_t v) {
    uint64_t off=v-lastVideoVirt;
    assert(locked && off<14246400);
    assert(off==((uint64_t)lookups<<14) || (lookups==870 && off==14246399));
    lookups++;
    return 0xfc800000ULL+off+(off==bad_at?16384:0);
}
static void gc_paint_char(unsigned x,unsigned y,unsigned char c,int attr) {
    assert(locked && y==1 && x==drawn && x<sizeof(grid)-1 && attr==0 && lookups==871);
    grid[drawn++]=(char)c;
}
'''
MAIN = r'''
int main(void) {
    for (unsigned i=0; i<19; ++i) {
        uint8_t token[]={0,1,0x12,0x34,0x56,0x9a,0xcd,0xef};
        unsigned expected_calls=0, failure=0;
        vm_initialized=gc_initialized=gc_enabled=gc_acquired=can_lock=1;
        gc_graphics_boot=serial=locked=0; PAGE_SIZE=16384; lookups=drawn=0;
        bad_at=(uint64_t)-1; lastVideoVirt=0x200000; lastVideoMapSize=0xd98000;
        vc_rendered_font=grid; memset(grid,0,sizeof(grid)); gc_ops.paint_char=vc_paint_char;
        vinfo=(typeof(vinfo)){1272,2800,32,5088,0,100,100,lastVideoVirt,0xfc800000};
        switch(i) {
            case 0: expected_calls=46; break;
            case 1: memset(token,0,8);break;
            case 2: vm_initialized=0;break;
            case 3: gc_acquired=0;break;
            case 4: serial=1;break;
            case 5: can_lock=0;break;
            case 6: gc_ops.paint_char=other_backend;break;
            case 7: vinfo.v_rowbytes+=4;break;
            case 8: lastVideoMapSize+=16384;break;
            case 9: bad_at=0;break;
            case 10: bad_at=16384*400;break;
            case 11: bad_at=14246399;break;
            case 12: vinfo.v_rotate=1;break;
            case 13: gc_graphics_boot=1;break;
            case 14: vc_rendered_font=NULL;break;
            case 15: failure=1;expected_calls=46;break;
            case 16: failure=20;expected_calls=46;break;
            case 17: failure=21;break;
            case 18: failure=99;break;
        }
        bool r=plq110_stage0_glyphs(token,failure);
        assert(!locked && r==(expected_calls!=0) && drawn==expected_calls);
        if (i==0) {assert(strcmp(grid,"PLQ110 00011234569acdef APFS MD0 PID1 EL0 OPEN")==0);}
        if (i==15||i==16) {assert(strncmp(grid,i==15 ?
            "PLQ110 00011234569acdef GIC STOP R01" : "PLQ110 00011234569acdef GIC STOP R20",36)==0 &&
            strspn(grid+36," ")==10 && !strstr(grid,"PID1"));}
    }
    puts("19 text-grid and address checks passed");
}
'''


def check_renderer():
    with tempfile.TemporaryDirectory(dir=e.BUILD,prefix="userspace-grid-") as d:
        d=Path(d)
        p,exe=d/"test.c",d/"test"
        p.write_text(PREFIX+normal.SCREEN+MAIN)
        subprocess.run(["/usr/bin/xcrun","clang","-std=gnu11","-Wall","-Werror","-O2",str(p),"-o",str(exe)],
                       cwd=d,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        done=subprocess.check_output([str(exe)],cwd=d,timeout=5)
        e.require(done==b"19 text-grid and address checks passed\n","host grid controls failed")
    return dict(cases=19,positive_text_cells=46,positive_page_queries=871,physical_pixels_written=0,
                process_created=False,device_access=False)


def check_halt(m, reboot):
    import unicorn as u
    from unicorn import arm64_const as a
    e.require(u.__version__=="2.1.4","unknown emulator")
    normal.review(m)
    cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
    cpu.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    spans=[]
    for name in ("_halt_all_cpus","_plq110_stage0_keep_screen"):
        x,b=m.body(name); cpu.mem_map(x&~4095,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(x,b);spans.append((x,x+len(b),name))
    endpoint=e.sym(m,"_plq110_os_reset_after_display")
    first=e.sym(m,"_plq110_stage0_first_svc")
    cpu.mem_map(first&~4095,4096,u.UC_PROT_READ)
    # A fresh BSS has no PID1 evidence and may never invoke the display.
    stack=0x210000
    cpu.mem_map(stack,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.reg_write(a.UC_ARM64_REG_SP,stack+4096)
    cpu.reg_write(a.UC_ARM64_REG_PSTATE,5)
    cpu.reg_write(a.UC_ARM64_REG_X0,int(reboot))
    pcs=[]; reads=[]
    def code(uc,pc,size,_):
        e.require(size==4 and any(lo<=pc<hi for lo,hi,_ in spans),"halt left its reviewed functions")
        pcs.append(pc)
    def mem(uc,access,addr,n,val,_):
        if stack<=addr and addr+n<=stack+4096: return
        e.require(access==u.UC_MEM_READ and addr==first and n==4,"unreviewed halt data or hardware access")
        reads.append(addr)
    cpu.hook_add(u.UC_HOOK_CODE,code)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    try:
        cpu.emu_start(spans[0][0],endpoint,count=100)
    except u.UcError as exc:
        raise ValueError(f"terminal emulation stopped at {cpu.reg_read(a.UC_ARM64_REG_PC):#x}; "
                         f"last instruction {pcs[-1] if pcs else 0:#x}: {exc}") from exc
    e.require(cpu.reg_read(a.UC_ARM64_REG_PC)==endpoint and
              reads==([] if reboot else [first]),"failed to reach only the reviewed reset service")
    return dict(reboot_request=bool(reboot), instructions_seen=len(pcs), stopped_before_reset_service=True,
                reset_service_va=hex(endpoint), efi_calls=0,hardware_access=False)


def check(kernel):
    m=MachO(kernel)
    return dict(scope="host-only renderer and terminal control", kernel_sha256=e.sha(m.data),
                linked=normal.review(m),renderer=check_renderer(),
                terminal=[check_halt(m,False),check_halt(m,True)], device_execution=False)


if __name__=="__main__":
    import argparse
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel",type=Path)
    print(json.dumps(check(p.parse_args().kernel),indent=2))
