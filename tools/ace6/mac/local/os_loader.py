"""Build the single-root, non-returning PLQ110 OS loader; no device interface."""
import argparse
from pathlib import Path
import json
import os
import shutil
import struct
import zlib

import rooted_loader as pair
from os_tree import make
from hardware import read_bounded
from layout import require
from par_firmware import section

KPIN='0386362aa542604451416cc354d35d27a0c22febda524156757edd1f6aa0ee2a'
KERNEL=pair.BASE/'mac-build/userspace-os-rftt6wj7/mach.plq110.userspace-os.bin'
ABI=b'A6OSLD05'
REQUEST=0x31534f36
MAGIC=b'PLQ1OS01'
DTMAGIC=b'AC6OSDT1'
VIRT=0xfffffff004000000
PHYS=0x900000000
SLIDE=0x18fc000000
BASE_EFI='bc6f47a20f901a552755b9d23ce4c540f037257353b34e4448574b0ab59a621e'

PRIOR_SOURCE = {
    'xnuloader/loader.c': 'ea6e3da2ede5c7352d91381522889a32bf21684097ec523b0bcef4fd4c36d4f1',
    'xnuloader/return-path.h': 'b7ae585166f6f5d61e9795b4ea4c306b0aa456bef86a0bd5f19e5d4fb74cc2d9',
    'devices/ace6/early-loader-entry.h': '2e0ab86f38ec9a1f6e5da4845ede5d7adf95be38b24992ee9d0e6e2405a8b409',
    'devices/ace6/early-loader-contract.h': '228e5b95475ededb7115bb3fe441cac61fd31c527ccbd5553ea9a1716098ce3e',
    'devices/ace6/ram-root-profile.h': '66469271871f24d3f7226ae08a0c7483c95117ce3dfc8557da3700602c137a29',
    'devices/ace6/rooted-fw-state.h': '33bdd12c6e4081b07def469c7e42e11f18618bf814cb2403de941b1a4885ef31',
}


def geometry(b,m,*,root_pa=0x905940000,slot_pa=0x9035457f0):
    n=struct.unpack_from('<I',b,16)[0];p=32;segments=[];entries=[]
    for _ in range(n):
        cmd,size=struct.unpack_from('<II',b,p)
        require(size>=8 and p+size<=len(b),'malformed Mach-O command')
        if cmd==25:
            va,vm,off,count=struct.unpack_from('<QQQQ',b,p+24)
            require(off+count<=len(b) and count<=vm and va>=VIRT,'bad XNU segment')
            if vm:segments.append((va,vm,off,count))
        if cmd==5:
            require(size>=16+33*8,'unexpected thread command');entries.append(struct.unpack_from('<Q',b,p+16+32*8)[0])
        p+=size
    require(len(entries)==1 and not entries[0]&3 and 0x903000000<=entries[0]-VIRT+PHYS<0x905000000 and
            sum(a<=entries[0]<end for a,end,_ in m.exec_segments)==1,'bad physical entry')
    rd=((max(a+s for a,s,o,c in segments)-VIRT+PHYS)+0x3fff)&~0x3fff
    slot=pair.bp.symbol(m,'_loader_stub_slot')
    hits=[off+slot-a for a,vm,off,count in segments if a<=slot and slot+32<=a+count]
    require(len(hits)==1 and b[hits[0]:hits[0]+32]==b'XNULDRST'+bytes(24),'real kernel handoff slot is not empty')
    require(slot-VIRT+PHYS==slot_pa and rd==root_pa and slot_pa<rd and not (slot_pa&7) and
            0x904000000<=rd<=0x908000000,'unexpected final layout')
    return dict(root=rd,dt=rd+(4<<20),ba=rd+(4<<20)+0x10000,top=rd+(4<<20)+0x14000,
                entry=entries[0]-VIRT+PHYS,slot=slot-VIRT+PHYS,slot_file=hits[0])


def carrier(kernel,root,*,aux=None):
    items=[('kernel',kernel),('ramdisk',root),('cmdline',b'cpus=1 bootcpu=0 -v\0'),('checkpoint',b'1\0')]
    if aux is not None:
        from os_aux_loader import disk_bytes
        items.insert(2,('ramdisk1',disk_bytes(aux)))
    out=bytearray(b'XNUP'+bytes(4));locations={}
    for name,data in items:
        out.extend(struct.pack('<16sII',name.encode(),len(data),0));locations[name]=len(out)
        out.extend(data);out.extend(bytes(-len(data)%16))
    out.extend(bytes(24));struct.pack_into('<I',out,4,len(out)-8)
    return bytes(out),locations


def packed_bytes(data):
    return ',\n'.join(','.join(f'0x{x:02x}' for x in data[p:p+24]) for p in range(0,len(data),24))


def headers(d,g,payload,kernel,m):
    digest=pair.sha(payload)
    s=(d/'ram-root-profile.h').read_text()
    s=pair.one(s,'PLQ110_ROOT_CP 20ULL',f'PLQ110_OS_REQUEST 0x{REQUEST:x}ULL').replace('PLQ110_ROOT_CP','PLQ110_OS_REQUEST')
    s=pair.one(s,'24892464ULL',f'{len(payload)}ULL')
    s=s.replace('CP20','OS').replace(pair.mag(pair.ROOT_MAGIC),pair.mag(MAGIC)).replace(pair.mag(pair.DT_MAGIC),pair.mag(DTMAGIC))
    q=s.index('    { 0x',s.index('plq110_root_profile = {')); e=s.index('\n};',q)
    s=s[:q]+'    '+',\n    '.join('{'+packed_bytes(bytes.fromhex(x))+'}' for x in (digest,pair.sha(kernel),pair.bp.ROOT_SHA))+s[e:]
    s=pair.one(s,', 20,',', PLQ110_OS_REQUEST,');s=pair.one(s,'.cp==20','.cp==PLQ110_OS_REQUEST')
    pas=[pair.bp.symbol(m,x)-VIRT+PHYS for x in ('_DTRootNode','_DTEnd','_DTSize','_DTInitialized')]
    fields=(g['root'],g['dt'],g['ba'],g['dt']-PHYS+VIRT,*pas)
    for old,new in zip((pair.root_config.MD0,pair.root_config.DT_PA,pair.root_config.BA_PA,pair.root_config.DT_VA,*pair.root_config.PAS),fields):
        s=s.replace(hex(old)+'ULL',hex(new)+'ULL')
    (d/'ram-root-profile.h').write_text(s)
    p=d/'early-loader-contract.h';s=p.read_text().replace('CP20','OS handoff').replace('PLQ110_ROOT_CP','PLQ110_OS_REQUEST')
    s=s.replace(pair.mag(pair.ROOT_MAGIC),pair.mag(MAGIC))
    s=pair.one(s,'0x3448434E554C3641ULL',pair.mag(ABI)).replace('0x3448434e554c3641ULL',pair.mag(ABI))
    s=pair.one(s,'ACE6_LAUNCH_VERSION 4','ACE6_LAUNCH_VERSION 5')
    s=pair.one(s,'ACE6_LAUNCH_VERSION == 4','ACE6_LAUNCH_VERSION == 5')
    p.write_text(s)
    p=d/'early-loader-entry.h';s=p.read_text()
    s=pair.one(s,'options.checkpoint != 20','options.checkpoint != PLQ110_OS_REQUEST')
    s=s.replace('24892464ULL',f'{len(payload)}ULL').replace('0x28a0985c',hex(zlib.crc32(payload)))
    s=s[:s.index('    print("PLQ110 pinned stage0 carrier')]
    s+='''    print("PLQ110 OS loader verified kernel and APFS root.\\n");
    (void)run_kernel(1,options.checkpoint);
    return invalid;
}
'''
    p.write_text(s)
    stamp=struct.pack('<8s8Q',MAGIC,REQUEST,0xc0000000,64<<20,PHYS,6<<30,4<<20,0x9ccd90aeae8d77fc,len(payload))
    return stamp+bytes.fromhex(digest+pair.sha(kernel)+pair.bp.ROOT_SHA),struct.pack('<8s9Q',DTMAGIC,REQUEST,*fields)


def loader(src,g,kernel,root_off,tree,run_id):
    p=src/'loader.c';s=p.read_text()
    s=pair.one(s,'#include "../devices/ace6/rooted-fw-state.h"',
        '#include "../devices/ace6/rooted-fw-state.h"\n#include "../devices/ace6/os-handoff.h"\n#include "os-inputs.h"')
    s=pair.one(s,'static int screen_quiet_before_run;','')
    s=s.replace('PLQ110_ROOT_CP','PLQ110_OS_REQUEST').replace('CP20 target','OS request')
    s=pair.one(s,'pi.kernel_size != 20697976U',f'pi.kernel_size != {len(kernel)}U')
    s=pair.one(s,'ACE6_PAYLOAD_BASE + 20698040ULL',f'ACE6_PAYLOAD_BASE + {root_off}ULL')
    start='run_kernel(int have_checkpoint, uint64_t checkpoint)\n{\n'
    a=s.index(start); lo=s.index('static uint8_t map_buf[65536];',a)
    end=s.index('struct payload_info pi;',lo)
    s=s[:lo]+'static _Alignas(8) uint8_t map_buf[65536];\n    '+s[end:]
    s=pair.span(s,'\t/* "bootcpu=N" among the kernel', '    /* --- boot_args', '''
    if (kernel_mpidr_dummy) return 0;
    volatile uint64_t *os_slot=(volatile uint64_t *)(uintptr_t)OS_SLOT_PA;
    if (OS_SLOT_PA<kern_lo || OS_SLOT_PA+32>kern_hi || os_slot[0]!=0x545352444c554e58ULL ||
        os_slot[1] || os_slot[2] || os_slot[3] || slide!=0x18fc000000ULL ||
        entry_va+slide!=OS_ENTRY_PA || rd_pa!=OS_ROOT_PA || dt_pa!=OS_TREE_PA ||
        ba_pa!=OS_ARGS_PA || top!=OS_TOP_PA) return 0;
    os_slot[3]=slide;
'''.replace('kernel_mpidr_dummy','READ_SYSREG(MPIDR_EL1)!=0x80000000ULL'))
    s=pair.span(s,'\t/* --- device tree ---------------------------------------------------- */',
        '\n/* ------------------------------------------------------------------------ */\n/* USB command channel:', '''
    uint64_t tv=dt_pa-slide;
    if (dt_max<sizeof(os_hardware_tree) || !rooted_cpu_state("OS handoff") ||
        !plq110_root_copy_equal((const volatile uint8_t *)(uintptr_t)rd_pa,pi.ramdisk,rd_size) ||
        !plq110_sha256_matches((const uint8_t *)(uintptr_t)rd_pa,rd_size,plq110_root_profile.root_sha) ||
        ba->revision!=2 || ba->version!=2 || ba->physBase!=ACE6_KERNEL_BASE ||
        ba->virtBase!=0xfffffff004000000ULL || ba->memSize!=0x180000000ULL ||
        ba->memSizeActual!=ba->memSize || ba->topOfKernelData!=top || ba->bootFlags ||
        !str_eq(ba->commandLine,"debug=0x8 rd=md0 cpus=1 bootcpu=0 -v") ||
        ba->video.v_baseAddr!=0xfc800000ULL || ba->video.v_display || ba->video.v_rowBytes!=5088 ||
        ba->video.v_width!=1272 || ba->video.v_height!=2800 || ba->video.v_depth!=32) return 0;
    memcpy((void *)(uintptr_t)dt_pa,os_hardware_tree,sizeof(os_hardware_tree));
    if (memcmp((const void *)(uintptr_t)dt_pa,os_hardware_tree,sizeof(os_hardware_tree)) ||
        !plq110_dt_root_valid((const uint8_t *)(uintptr_t)dt_pa,sizeof(os_hardware_tree),rd_pa,rd_size)) return 0;
    ba->deviceTreeP=tv;ba->deviceTreeLength=sizeof(os_hardware_tree);
    // This private scratch range belongs to the low 64 MiB payload claim.
    if (PLQ110_ROOT_XNUP_BYTES>0x03f00000ULL || PANIC_LOG_BASE!=0xc3f00000ULL || PANIC_LOG_SIZE!=524288U) return 0;
    memset((void *)PANIC_LOG_BASE,0,PANIC_LOG_SIZE);clean_dcache(PANIC_LOG_BASE,PANIC_LOG_BASE+PANIC_LOG_SIZE);
    if (rooted_psci_features(0x84000009U)!=0 || !rooted_translation((uintptr_t)&plq110_os_enter,0)) return 0;
    print("PLQ110 OS run %s preparing ExitBootServices.\\n",os_public_id);
    flush_dcache(phys_base,top);
    enum plq110_exit_result done=plq110_release_services(BS,IMAGE,map_buf,sizeof(map_buf));
    if (done==PLQ110_STILL_BOOT_SERVICES) {
        print("PLQ110 OS final memory map rejected.\\n");return 0;
    }
    if (done==PLQ110_PARTIAL_SHUTDOWN) {
        // No more calls into the partially shut-down UEFI environment.
        plq110_os_reset();
    }
    plq110_os_enter(OS_ENTRY_PA,OS_ARGS_PA,os_slot);
}
''')
    p.write_text(s)
    out='\n'.join(f'#define OS_{label}_PA {hex(g[k])}ULL' for label,k in
                 (('ENTRY','entry'),('SLOT','slot'),('ROOT','root'),('TREE','dt'),('ARGS','ba'),('TOP','top')))
    (src/'os-inputs.h').write_text(out+'\nstatic const char os_public_id[]="'+run_id.hex()+'";\n'
        +'static const uint8_t os_hardware_tree[]={\n'+packed_bytes(tree)+'\n};\n'
        +'''// PSCI SYSTEM_RESET, checked through PSCI_FEATURES before release.
static __attribute__((naked,noreturn)) void plq110_os_reset(void) {
    __asm__ volatile("msr daifset,#0xf\\n movz w0,#9\\n movk w0,#0x8400,lsl #16\\n mov x1,xzr\\n mov x2,xzr\\n mov x3,xzr\\n smc #0\\n 1: wfi\\n b 1b\\n");
}
''')


def build_linked(prior,inputs,out,*,kernel_path,kernel_sha,root_pa,slot_pa,aux=None):
    require(out.is_dir() and not any(out.iterdir()),'new output directory required')
    pair.checked(prior/'rooted-cp20.efi',BASE_EFI,2<<20)
    k=pair.checked(kernel_path,kernel_sha,32<<20);m=pair.bp.MachO(kernel_path)
    require(m.data==k,'kernel changed between its digest and symbol checks')
    g=geometry(k,m,root_pa=root_pa,slot_pa=slot_pa)
    if aux is not None:
        import os_aux_loader as dual
        g=dual.extended(g)
    r=pair.checked(pair.DISK,pair.bp.ROOT_SHA,4<<20)
    run=read_bounded(inputs/'run-id.bin',8);seed=read_bounded(inputs/'tree-entropy.bin',64)
    tree=make(g['root'],run,seed,md1=g.get('md1'))
    require(tree==read_bounded(inputs/'os-tree.bin',65536),'boot tree or private run inputs changed')
    c,loc=carrier(k,r,aux=aux)
    for name,pin in {**pair.PINS,**PRIOR_SOURCE}.items():pair.checked(prior/'source'/name,pin,1<<20)
    q=out/'source';shutil.copytree(prior/'source',q)
    d=q/'devices/ace6';src=q/'xnuloader'
    shutil.copyfile(pair.ROOT/'devices/ace6/os-handoff.h',d/'os-handoff.h')
    stamp,dt_stamp=headers(d,g,c,k,m)
    loader(src,g,k,loc['ramdisk'],tree,run)
    if aux is not None:
        aux_stamp=dual.install(src,d,g,loc['ramdisk1'],aux)
    raw=pair.compile_efi(src,out,'os-stage0')
    require(raw.count(stamp)==raw.count(dt_stamp)==raw.count(tree)==1,'linked firmware differs from approved inputs')
    if aux is not None:require(raw.count(aux_stamp)==1,'absent auxiliary disk profile')
    en,secs,(rv,code)=section(raw)
    require(rv<=en<rv+len(code) and b'ROOT CP20 saved EFI frame and PAR verified.' not in raw,
            'wrong per-mode firmware entry')
    (out/'os-stage0.xnup').write_bytes(c)
    (out/'os-stage0.tree').write_bytes(tree)
    outp=dict(abi=5,launch_magic=ABI.decode(),selector=REQUEST,kernel_sha256=kernel_sha,root_sha256=pair.bp.ROOT_SHA,
         carrier_bytes=len(c),carrier_sha256=pair.sha(c),efi_sha256=pair.sha(raw),tree_sha256=pair.sha(tree),
         public_run_id=run.hex(),geometry={k:hex(v) for k,v in g.items()},offsets=loc,
         ebs_executed=False,physical_evidence=False)
    if aux is not None:outp['aux_sha256']=pair.sha(aux)
    (out/'profile.json').write_text(json.dumps(outp,indent=2)+'\n')
    return outp


def build(prior,inputs,out):
    return build_linked(prior,inputs,out,kernel_path=KERNEL,kernel_sha=KPIN,
                        root_pa=0x905940000,slot_pa=0x9035457f0)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('prior','inputs','output'):p.add_argument(n,type=Path)
    a=p.parse_args();os.umask(0o077); result=build(a.prior,a.inputs,a.output)
    print(result['efi_sha256'],result['carrier_sha256'])
