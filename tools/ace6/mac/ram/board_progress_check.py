"""Check the passive backup kernel with linked ARM64 and strictly local host fixtures."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import board_progress as p
import os_console_coverage as c
import userspace_evidence as e
from irq_replay import segments

KERNEL=e.BUILD/'board-progress-uc5mg0ac'/(p.NAME+'.bin')
PIN='4b176aeb09b8188caccf72905f8ac8064f508ade80d6007b4fc0ac052af76592'
PAGES=[0x24000,0x28000,0x2c000,0x30000,0x34000,0x38000,0x3ac9f]

def linked(m):
    e.require(e.sha(m.data)==PIN,'different native progress kernel')
    sites={'_arm_init':[('_PE_init_platform',0x1d0),('_plq110_progress_note',0x1d8),('_arm_vm_init',0x514),
                         ('_plq110_progress_note',0x51c),('_PE_init_platform',0x93c)],
           '_initialize_screen':[('_ml_io_map_unmappable',0x1f8),('_plq110_progress_note',0x434),('_plq110_progress_show',0x868)],
           '_vcattach':[('_initialize_screen',0x58),('_initialize_screen',0x64),('_plq110_progress_show',0xdc)],
           '_bsd_init':[('_plq110_progress_note',0x50),('_plq110_progress_show',0x54),('_IOFindBSDRoot',0x758),
                        ('_mdevlookup',0x780),('_plq110_progress_note',0x798),('_plq110_progress_show',0x79c),
                        ('_vfs_mountroot',0x7f4),('_VFS_ROOT',0x860),('_plq110_progress_root',0xa44)]}
    for caller,entries in sites.items():
        want=[(i,k) for k,i in entries]
        e.require(c.link_calls(m,caller,{k for k,_ in entries})==want,'changed milestone ordering '+caller)
    expected={'_plq110_progress_note':set(),'_plq110_progress_text':set(),
              '_plq110_progress_id':{'_plq110_board_profile','_SecureDTLookupEntry','_SecureDTGetProperty'},
              '_plq110_progress_root':{'_vfs_rootvnode','_mdevlookup','_strcmp','_vnode_mount','_vfs_devvp',
                 '_vnode_specrdev','_vfs_statfs','_vfs_flags','_vnode_put','_plq110_progress_note','_plq110_progress_show'},
              '_plq110_progress_show':{'___stack_chk_fail','_console_is_serial','_kvtophys','_lck_ticket_lock_try',
                 '_lck_ticket_unlock','_plq110_progress_id','_plq110_progress_note','_plq110_progress_text','_vc_paint_char'}}
    for name,edges in expected.items(): e.require(m.edges(name)==edges,'unexpected backend or hardware call from '+name)
    prior=p.MachO(p.pairing.KERNEL)
    for name in ('_unix_syscall','_plq110_stage0_observe_first_svc','_plq110_stage0_glyphs','_plq110_public_id',
                 '_plq110_stage0_screen','_plq110_irq_notice',p.board.GATE,p.board.START):
        e.require(prior.edges(name)==m.edges(name),'original evidence/board flow changed')
    return dict(milestone_call_sites={k:[(n,hex(v)) for n,v in l] for k,l in sites.items()},
                note_callees=[],screen_callees=sorted(expected['_plq110_progress_show']))

def native_notes(m):
    import unicorn as u
    from unicorn import arm64_const as a
    e.require(u.__version__=='2.1.4','different guest engine')
    f,code=m.body('_plq110_progress_note');ram=e.sym(m,'_plq110_progress_mask')
    cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);cpu.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
    cpu.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    cpu.mem_map(f&~4095,4096,u.UC_PROT_READ|u.UC_PROT_EXEC);cpu.mem_write(f,code)
    cpu.mem_map(ram&~4095,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    seen=[]
    def access(uc,k,addr,n,v,_):
        e.require(addr==ram and n==4,'native early progress touched unowned memory')
        seen.append(k)
    cpu.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,access)
    exp=0;check=[]
    for event in (0,3,1,2,4,128,8,16,32,64,64,0xffffffff):
        cpu.reg_write(a.UC_ARM64_REG_X0,event);cpu.reg_write(a.UC_ARM64_REG_LR,0x310000)
        cpu.emu_start(f,0x310000,count=32);e.require(cpu.reg_read(a.UC_ARM64_REG_PC)==0x310000,'native note failed to return')
        if event in (1,2,4,8,16,32,64):exp|=event
        got=struct.unpack('<I',cpu.mem_read(ram,4))[0];e.require(got==exp,'invented progress')
        check.append([event,got])
    return dict(input_and_mask=check,data_access_only_single_bss_word=True,external_access=False)

PREFIX=r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uintptr_t vm_offset_t;
typedef void *DTEntry;
enum {kSuccess=1,ISO_CHAR_HEIGHT=16,ISO_CHAR_WIDTH=8,ATTR_NONE=0};
static int vm_initialized,gc_initialized,gc_enabled,gc_acquired,gc_graphics_boot,disableConsoleOutput,serial,board,canlock,lock;
static unsigned vconsole_lck_grp,vcputc_lock,lookups,drawn,failpoint;
static uint64_t lastVideoVirt,lastVideoMapSize,PAGE_SIZE;
static void *vc_rendered_font;
static uint8_t id[8];static char glyph[53];
static struct {unsigned v_width,v_height,v_rotate,v_rowbytes,v_depth,v_columns,v_rows; uint64_t v_baseaddr,v_physaddr;} vinfo;
static void vc_paint_char(void){} static void other(void){}
static struct {void (*paint_char)(void);} gc_ops;
static void gc_paint_char(unsigned x,unsigned y,unsigned char ch,int attr) {
    assert(lock && x==drawn && x<52 && y==2 && attr==0 && lookups==7); glyph[drawn++]=(char)ch;
}
static bool console_is_serial(void){return serial;}
static bool lck_ticket_lock_try(unsigned *a,unsigned *b){assert(!lock);return lock=canlock;}
#define VCPUTC_LOCK_UNLOCK() do { assert(lock);lock=0; } while(0)
bool plq110_board_profile(void){assert(!lock);return board;}
static int SecureDTLookupEntry(void *z,const char *k,DTEntry *d){assert(!z && !strcmp(k,"/chosen"));*d=(void*)1;return 1;}
static int SecureDTGetProperty(void *z,const char *k,const void **p,unsigned *n){assert(z==(void*)1 && !strcmp(k,"plq110-run-id"));*p=id;*n=8;return 1;}
static uint64_t kvtophys(uint64_t a){
    static const unsigned checked[]={0x24000,0x28000,0x2c000,0x30000,0x34000,0x38000,0x3ac9f};
    assert(lock && lookups<7 && a==lastVideoVirt+checked[lookups]);lookups++;
    return 0xfc800000ULL+checked[lookups-1]+(failpoint==lookups?0x4000:0);
}
"""
MAIN=r"""
int main(void) {
  for(unsigned i=0;i<24;i++) {
    lastVideoVirt=0x200000;lastVideoMapSize=0xd98000;PAGE_SIZE=16384;
    vm_initialized=gc_initialized=gc_acquired=gc_enabled=canlock=board=1;
    gc_graphics_boot=disableConsoleOutput=serial=lock=lookups=drawn=failpoint=0;
    vinfo=(typeof(vinfo)){1272,2800,0,5088,32,100,100,lastVideoVirt,0xfc800000};
    vc_rendered_font=glyph;gc_ops.paint_char=vc_paint_char;
    memset(glyph,0,sizeof(glyph));memset(id,0,8);id[0]=0xab;id[7]=0xcd;
    plq110_progress_mask=0;plq110_progress_last_painted=0;
    plq110_progress_note(1);plq110_progress_note(2);plq110_progress_note(4);
    if(i==1||i==2){plq110_progress_note(16);plq110_progress_note(32);}
    if(i==2){plq110_progress_note(64);}
    switch(i) {
      case 3:vm_initialized=0;break;case 4:gc_initialized=0;break;case 5:gc_acquired=0;break;
      case 6:gc_enabled=0;break;case 7:gc_graphics_boot=1;break;case 8:disableConsoleOutput=1;break;
      case 9:serial=1;break;case 10:board=0;break;case 11:memset(id,0,8);break;
      case 12:canlock=0;break;case 13:vc_rendered_font=0;break;case 14:gc_ops.paint_char=other;break;
      case 15:vinfo.v_baseaddr+=16384;break;case 16:lastVideoMapSize+=16384;break;
      case 17:PAGE_SIZE=4096;break;case 18:vinfo.v_rowbytes+=4;break;case 19:vinfo.v_physaddr+=16384;break;
      case 20:failpoint=1;break;case 21:failpoint=4;break;case 22:failpoint=6;break;case 23:failpoint=7;break;
    }
    uint32_t before=plq110_progress_mask;plq110_progress_show();
    assert(!lock && !strstr(glyph,"PID1") && !strstr(glyph,"EL0"));
    if(i<3) {
      assert(drawn==52 && lookups==7 && plq110_progress_last_painted==(before|8));
      const char *s=i==0?"PLQ110 ab000000000000cd XNU PE VM FB VC --- --- ----":i==1?
       "PLQ110 ab000000000000cd XNU PE VM FB VC BSD MD0 ----":"PLQ110 ab000000000000cd XNU PE VM FB VC BSD MD0 APFS";
      assert(!strcmp(glyph,s));
    } else {assert(!drawn && plq110_progress_mask==before && plq110_progress_last_painted==0);}
  }
}
"""
ROOTPREFIX=r"""
#include <assert.h>
#include <stdbool.h>
#include <string.h>
typedef int dev_t;typedef void *vnode_t;typedef void *mount_t;
enum {NODEV=-1,MNT_RDONLY=1,MNT_ROOTFS=0x4000};static const vnode_t NULLVP=0;
static unsigned writes,displayed,puts,flag,which;static dev_t rootdev;static char rootdevice[5];
static struct {const char *f_fstypename;} fs;
static dev_t mdevlookup(int unit){assert(unit==0);return which==1?NODEV:7;}
static vnode_t vfs_rootvnode(void){return which==2?0:(void*)1;}
static mount_t vnode_mount(vnode_t n){assert(n==(void*)1);return which==3?0:(void*)2;}
static vnode_t vfs_devvp(mount_t m){assert(m==(void*)2);return which==4?0:(void*)3;}
static dev_t vnode_specrdev(vnode_t n){assert(n==(void*)3);return which==5?8:7;}
static typeof(fs) *vfs_statfs(mount_t m){assert(m==(void*)2);return &fs;}
static unsigned vfs_flags(mount_t m){assert(m==(void*)2);return flag;}
static void vnode_put(vnode_t n){assert(n==(void*)1);puts++;}
static void plq110_progress_note(unsigned n){assert(n==64);writes++;}
static void plq110_progress_show(void){assert(writes==1);displayed++;}
"""
ROOTMAIN=r"""
int main(void) {
 for(which=0;which<11;which++){
  flag=MNT_RDONLY|MNT_ROOTFS; rootdev=7;strcpy(rootdevice,"md0");fs.f_fstypename="apfs";puts=writes=displayed=0;
  if(which==6){rootdev=8;} if(which==7){strcpy(rootdevice,"md1");} if(which==8){fs.f_fstypename="devfs";}
  if(which==9){flag=MNT_RDONLY;} if(which==10){flag=MNT_ROOTFS;}
  plq110_progress_root();
  assert(puts==(which!=2) && writes==(which==0) && displayed==(which==0));
 }
}
"""
def fixtures():
    src=e.read(p.INC,18000).decode()
    with tempfile.TemporaryDirectory(prefix='plq110-passive-check-') as t:
        d=Path(t)
        items={'display':PREFIX+src.replace('#include <pexpert/device_tree.h>','')+MAIN,
               'root':ROOTPREFIX+p.ROOTCODE+ROOTMAIN}
        for n,body in items.items():
            f=d/(n+'.c');f.write_text(body)
            subprocess.run(['/usr/bin/cc','-std=gnu11','-O2','-Werror',str(f),'-o',str(d/n)],check=True)
            subprocess.run([str(d/n)],timeout=4,check=True)
    return dict(host_display_grid_cases=24,host_mount_predicate_cases=11,row=2,glyphs=52,
                framebuffer_offsets_checked=[hex(v) for v in PAGES],physical_pixels=0)

def glyph_row(m):
    """Execute XNU's linked native painter into six host RAM pages with guarded byte spans."""
    import unicorn as u
    from unicorn import arm64_const as a
    at,code=m.body('_vc_paint_char')
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
    c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    fb,font,stop=0x400000,0x600000,0x800000
    v=e.sym(m,'_vinfo')
    initial={v:struct.pack('<4IQ',2800,1272,32,5088,fb),
             e.sym(m,'_vc_color_fore'):struct.pack('<I',0xffffff),
             e.sym(m,'_vc_color_back'):bytes(4),
             e.sym(m,'_vc_rendered_font'):struct.pack('<Q',font),
             e.sym(m,'_vc_rendered_char_size'):struct.pack('<I',512),
             font:bytes.fromhex('ffffffff00000000')*(256*512//8)}
    pm={}
    def add(addr,n,prot):
        for page in range(addr&~4095,(addr+n+4095)&~4095,4096):pm[page]=pm.get(page,0)|prot
    add(at,len(code),u.UC_PROT_EXEC|u.UC_PROT_READ)
    for addr,data in initial.items(): add(addr,len(data),u.UC_PROT_READ)
    for page in PAGES[:-1]:add(fb+page,16384,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for page,prot in pm.items():c.mem_map(page,4096,prot)
    c.mem_write(at,code)
    for addr,data in initial.items():c.mem_write(addr,data)
    touched=set();col=0;calls=0
    def access(uc,kind,addr,n,val,_):
        nonlocal calls
        if kind==u.UC_MEM_WRITE:
            offset=addr-fb
            scan,x=divmod(offset,5088)
            e.require(32<=scan<=47 and col*32<=x and x+n<=(col+1)*32,
                      'native glyph wrote outside the currently verified row/cell')
            touched.update(range(offset,offset+n));calls+=1;return
        e.require(any(start<=addr and addr+n<=start+len(data) for start,data in initial.items()),
                  'native painter read an unapproved address '+hex(addr))
    def block(uc,pc,n,_):e.require(at<=pc and pc+n<=at+len(code),'native row left linked painter')
    c.hook_add(u.UC_HOOK_BLOCK,block);c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    reg=[getattr(a,'UC_ARM64_REG_X'+str(i)) for i in range(6)]
    line=b'PLQ110 ab000000000000cd XNU PE VM FB VC BSD MD0 APFS'
    for col,glyph in enumerate(line):
        c.reg_write(a.UC_ARM64_REG_LR,stop)
        for n,x in zip(reg,(col,2,glyph,0,0,0)):c.reg_write(n,x)
        c.emu_start(at,stop,count=20000)
        e.require(c.reg_read(a.UC_ARM64_REG_PC)==stop,'incomplete native glyph')
    expected={y*5088+x for y in range(32,48) for x in range(52*8*4)}
    e.require(touched==expected and sorted({x&~16383 for x in touched})==PAGES[:-1], 'incomplete XNU glyph row')
    return dict(guest_glyphs=52,guest_visible_pixels=len(touched)//4,
                guest_visible_bytes=len(touched),hardware_granules_16k=len(PAGES)-1,
                first_offset=hex(min(touched)),last_offset=hex(max(touched)),
                stores=calls,render_target='owned host test RAM only',physical_display=False)


def check():
    m=p.MachO(KERNEL); cfg=p.profile()
    e.require(cfg['kernel_sha256']==PIN and [int(a,16) for a in cfg['visible_page_offsets']]+[int(cfg['final_glyph_byte_offset'],16)]==PAGES,
              'reviewed backup scope changed')
    return dict(kernel_sha256=PIN,**linked(m),ram=native_notes(m),fixtures=fixtures(),guest_row=glyph_row(m),
                stage0_evidence_unchanged=True,physical_screen_observed=False,actual_root=False,actual_pid1=False)

if __name__=='__main__':
    os.umask(0o077);print(json.dumps(check(),indent=2))
