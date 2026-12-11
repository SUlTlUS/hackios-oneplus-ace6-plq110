"""Build the fixed 6 GiB + 4 MiB PLQ110 checked kernel/EFI pair."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zlib

import host
from layout import ACE,require
from hardware import read_bounded
import loader
import clock_checkpoint
import root_config

ROOT=host.ROOT
BASE=ROOT/ACE
RAM=ROOT/'tools/ace6/mac/ram'
sys.path.insert(0,str(RAM))
import par_firmware
import boot_progress as bp

OLD=BASE/'xnu26-rootconfig'
KNOWN=BASE/'mac-build/clock-kernel-z9aeb6yj'
CARRIER='f7f8c1abe94328bccd1560d7b2e5ce961e4e564ce48426a768d1009eb354459c'
KERNEL=par_firmware.PIN
OLD_EFI='e0a74620fba27aa0535f1514490db3853061cfc15471bba9c176d2deb5a2bc83'
DISK=BASE/'mac-build/stage0-mac/ace6-stage0.apfs'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def checked(path,pin,limit):
    b=read_bounded(path,limit)
    require(sha(b)==pin,'wrong reviewed input: '+path.name)
    return b


def compile_efi(src,dest,name):
    obj=dest/(name+'.obj');efi=obj.with_suffix('.efi')
    require(not obj.exists() and not efi.exists(),'private build output exists')
    args=['/usr/bin/clang','--target=aarch64-unknown-windows','-DHAKIOS_ACE6_EARLY=1',
          '-DHAKIOS_ACE6_HIGH_RAM=1','-DHAKIOS_ACE6_EXPANDED_RAM=1','-DHAKIOS_ACE6_RAM_ROOT=1',
          '-ffreestanding','-fno-builtin','-fno-stack-protector','-fshort-wchar','-mgeneral-regs-only',
          '-O1','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-Wno-unused-function','-Wno-unused-const-variable']
    with (dest/(name+'-compile.log')).open('xb') as log:
        subprocess.run([*args,'-c',src/'loader.c','-o',obj],check=True,stdout=log,stderr=subprocess.STDOUT)
        subprocess.run([BASE/'mac-tools/bin/lld-link','/subsystem:efi_application','/entry:efi_main','/nodefaultlib',
                   '/base:0','/dynamicbase','/timestamp:0','/map:'+str(dest/(name+'.map')),
                   '/out:'+str(efi),obj],check=True,stdout=log,stderr=subprocess.STDOUT)
    return read_bounded(efi,2<<20)


def baseline(dest):
    previous=BASE/'mac-build/ram-e5_34zwl/ace6-xnu26-candidate.bin'
    checked(previous,root_config.KERNEL_SHA256,40<<20)
    carrier=checked(OLD/'ace6-xnu26.xnup',root_config.XNUP_SHA256,32<<20)
    known=checked(OLD/'ace6-xnu26.efi',OLD_EFI,2<<20)
    checked(DISK,bp.ROOT_SHA,4<<20)
    require(sha(read_bounded(BASE/'private/runtime.dtb',4<<20))==
            '64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3','unexpected board')
    record=json.loads(read_bounded(OLD/'manifest.json',32<<10))['kernel']
    stage=dest/'original';stage.mkdir(mode=0o700)
    src=loader.prepare(stage,BASE/'common',carrier,31,record['bootstrap_mmu'],root_config.KERNEL_SHA256,True)
    clock_checkpoint.build_guards(src,previous,record,BASE/'private/runtime.dtb',31,root_disk=DISK)
    root_config.prepare_loader_headers(stage/'devices/ace6',carrier)
    root_config.prepare_loader_source(src/'loader.c')
    data=compile_efi(src,dest,'reference')
    require(data==known,'rooted CP31 source does not reproduce the returned firmware')
    return src


# The first two members of each stamp change with the target. Other values
# are the same single root and physical/virtual placement as the measured run.
ROOT_MAGIC=b'PLQ1R20A'
DT_MAGIC=b'AC6RDT20'
STAMP=struct.pack('<8s8Q',ROOT_MAGIC,20,0xc0000000,0x04000000,0x900000000,
    0x180000000,4194304,0x9ccd90aeae8d77fc,24892464)+bytes.fromhex(CARRIER+KERNEL+bp.ROOT_SHA)
DT_STAMP=struct.pack('<8s9Q',DT_MAGIC,20,root_config.MD0,root_config.DT_PA,
    root_config.BA_PA,root_config.DT_VA,*root_config.PAS)
PINS={'xnuloader/loader.c':'9499d15b981778ea263f68bb98ede17d3c06b3a7d788ce638792c9a3c1961894',
 'xnuloader/return-path.h':par_firmware.OLD_HEADER,
 'xnuloader/clock-tree.h':'0d9635caf0c3ccca1d9498a9b496293403625d8b50ff5b59f714a7f0fcc82904',
 'devices/ace6/early-loader-entry.h':'93f6f24d67966c20e85f8f777fb0bc16e848ad01ebf0bc3deb7029b9504893c6',
 'devices/ace6/early-loader-contract.h':'e01db41af556a1d2d79dac7df4ecd9596f4eb6a178dfbc6af9574082d8cdf1f0',
 'devices/ace6/ram-root-profile.h':'457f2e371d82346c3f6f597dad3513d8498e2a62426b14bdb2466f544fec399d'}
PINS.update({
    'xnuloader/cpu-topology.h':'2c1197541576f1794c5d2cfbe3b6671ca204a41e1ca6334c033ee99b556e0849',
    'xnuloader/efi.h':'96f870d785173eb98e4d817a7edf2f10e8e61901889999dd72edf25dbd73e791',
    'xnuloader/identity.h':'2fed222c876498d6949d4af9b93ac17881c8d750c8bc02fb4fc52f66a468d2f5',
    'xnuloader/identity_v57.h':'505c6192dfa581062985a6daf96f6d8705e3f2e94597bc1d316a21d3a6492f01',
    'devices/ace6/payload-integrity.h':'293c9310ab470867a77db08287b94aaab1b6f12198b480d82a5dc3e8bb50b055',
    'devices/ace6/smp/Topology.h':'87ad211199150f36238dc199cfef8bb4f35e557daf17cf95fd9fe8eb528f3ea3',
})


def one(s,a,b):
    require(s.count(a)==1,'unexpected source for '+a[:72]); return s.replace(a,b)


def span(s,a,b,replacement):
    require(s.count(a)==s.count(b)==1 and s.index(a)<s.index(b),'unexpected source boundaries')
    return s[:s.index(a)]+replacement+s[s.index(b):]


def mag(b):
    return f'0x{int.from_bytes(b,"little"):016x}ULL'


def changed_headers(d):
    oldroot=mag(root_config.STAMP_MAGIC); olddt=mag(root_config.BIND_MAGIC)
    p=d/'ram-root-profile.h';s=p.read_text().replace('CP31','CP20')
    s=one(s,'PLQ110_ROOT_CP 31ULL','PLQ110_ROOT_CP 20ULL')
    s=one(s,'24892224ULL','24892464ULL');s=one(s,oldroot,mag(ROOT_MAGIC))
    for prev,new in ((root_config.XNUP_SHA256,CARRIER),(root_config.KERNEL_SHA256,KERNEL)):
        def literal(h):
            b=[f'0x{i:02x}' for i in bytes.fromhex(h)]
            return ','.join(b[:16])+',\n      '+','.join(b[16:])
        s=one(s,literal(prev),literal(new))
    require(s.count(olddt)==2,'clock stamp changed')
    p.write_text(one(one(s.replace(olddt,mag(DT_MAGIC)),', 31,',', 20,'),'.cp==31','.cp==20'))
    p=d/'early-loader-contract.h'
    p.write_text(one(p.read_text().replace('CP31','CP20'),oldroot,mag(ROOT_MAGIC)))
    p=d/'early-loader-entry.h';s=p.read_text().replace('CP31','CP20')
    for a,b in (('options.checkpoint != 31','options.checkpoint != 20'),
                ('options.checkpoint!=31','options.checkpoint!=20'),
                ('loader_ctx[CTX_ESR]!=31','loader_ctx[CTX_ESR]!=20'),('24892224ULL','24892464ULL')):
        s=one(s,a,b)
    require(s.count('0xa57e0adf')==2,'CRC consumers changed')
    s=s.replace('0xa57e0adf','0x28a0985c')
    msg='    if (!run_kernel(1, options.checkpoint)) return invalid;'
    s=one(s,msg,msg+'''
    if (((volatile uint64_t *)loader_ctx)[CTX_PAR_VALID]!=1 ||
        READ_SYSREG(PAR_EL1)!=((volatile uint64_t *)loader_ctx)[CTX_PAR] ||
        !rooted_cpu_state("after")) return invalid;''')
    m='        print("PLQ110 bounded C checkpoint returned on the boot CPU.'
    s=one(s,m,'''        if (!rooted_vm_globals()) {
            print("ROOT CP20 kernel VM globals differ.\\n"); return invalid;
        }
        print("ROOT CP20 kernel VM globals and EFI PAR verified.\\n");
'''+m)
    p.write_text(s)


def changed_loader(src):
    p=src/'return-path.h'; p.write_bytes(par_firmware.overlay(read_bounded(p,65536)))
    p=src/'loader.c';s=p.read_text().replace('CP31','CP20')
    s=one(s,'static int\nrun_kernel(', '#include "../devices/ace6/rooted-fw-state.h"\n\nstatic int\nrun_kernel(')
    for a,b in (('pi.kernel_size != 20697736U','pi.kernel_size != 20697976U'),
                ('ACE6_PAYLOAD_BASE + 20697800ULL','ACE6_PAYLOAD_BASE + 20698040ULL'),
                ('((volatile uint64_t *)q)[2] != 31','((volatile uint64_t *)q)[2] != 20'),
                ('if(checkpoint!=31','if(checkpoint!=20')):
        s=one(s,a,b)
    s=span(s,'\t/* where the kernel will show its signs of life','\tunsigned plq110_return_slot = 0;', '')
    # On this path the parent owns the USB transcript. Keep output enabled up
    # to the last EFI witness. No calls to legacy disk log or controller code.
    s=span(s,'\tflush_log();\n\tscreen_quiet_before_run = screen_quiet;', '\t/* --- hand off (UEFI',
           '\tscreen_quiet_before_run = screen_quiet;\n\tif (!rooted_cpu_state("before")) return 0;\n\n')
    m='\t\tif (!EFI_ERROR(BS->get_memory_map(&map_size, map_buf, &map_key, &desc_size, &desc_ver))) {'
    s=one(s,m,'''        if (EFI_ERROR(BS->get_memory_map(&map_size, map_buf, &map_key, &desc_size, &desc_ver)) ||
            !rooted_frame(map_buf,map_size,desc_size,desc_ver)) {
            print("ROOT CP20 saved EFI frame differs.\\n"); return 0;
        }
        print("ROOT CP20 saved EFI frame and PAR verified.\\n");
        screen_quiet=1;
        {''')
    a='\t\tflush_dcache(phys_base, top);\n\t\tif (checkpoint == CHECKPOINT_SELFTEST)'
    b='\n/* ------------------------------------------------------------------------ */\n/* USB command channel:'
    s=span(s,a,b,'''        flush_dcache(phys_base, top);
        jump_to_kernel(entry_va + slide, ba_pa);
    }
    screen_quiet=screen_quiet_before_run;
    if (((volatile uint64_t *)loader_ctx)[CTX_PAR_VALID]!=1 ||
        READ_SYSREG(PAR_EL1)!=((volatile uint64_t *)loader_ctx)[CTX_PAR]) {
        print("ROOT CP20 PAR restore differs.\\n"); return 0;
    }
    if (loader_ctx[CTX_REASON]!=2 || loader_ctx[CTX_ESR]!=20) {
        print("ROOT unexpected return reason=%x esr=%x elr=%x\\n",loader_ctx[CTX_REASON],
            loader_ctx[CTX_ESR],loader_ctx[CTX_ELR]); return 0;
    }
    print("STOPPED AT CHECKPOINT %d\\n",loader_ctx[CTX_ESR]);
    return 1;
}
''')
    p.write_text(s)


def prepare_pair(baseline_dir,dest):
    require(dest.is_dir() and not any(dest.iterdir()),'expected a new empty output directory')
    checked(baseline_dir/'reference.efi',OLD_EFI,2<<20)
    c=checked(KNOWN/'stage0-host.xnup',CARRIER,32<<20)
    k=checked(KNOWN/'mach.plq110.clock.bin',KERNEL,32<<20);r=checked(DISK,bp.ROOT_SHA,4<<20)
    require(len(c)==24892464 and c[32:32+len(k)]==k and len(k)==20697976 and
            c[20698040:20698040+len(r)]==r and zlib.crc32(c)==0x28a0985c,'carrier placement changed')
    base=baseline_dir/'original'
    for name,pin in PINS.items(): checked(base/name,pin,1<<20)
    source=dest/'source'
    shutil.copytree(base,source)
    headers=source/'devices/ace6'
    shutil.copyfile(ROOT/'devices/ace6/rooted-fw-state.h',headers/'rooted-fw-state.h')
    changed_headers(headers); changed_loader(source/'xnuloader')
    data=compile_efi(source/'xnuloader',dest,'rooted-cp20')
    require(data.count(STAMP)==data.count(DT_STAMP)==1 and
            all(a not in data for a in (root_config.STAMP_MAGIC,root_config.BIND_MAGIC,b'CP31')),
            'compiled child profiles differ')
    report=dict(checkpoint=20,efi_sha256=sha(data),bytes=len(data),carrier_sha256=CARRIER,
                kernel_sha256=KERNEL,apfs_sha256=bp.ROOT_SHA,baseline_efi=OLD_EFI)
    (dest/'pair.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    import argparse
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('destination',type=Path)
    p.add_argument('--from-baseline',type=Path)
    o=p.parse_args()
    print(prepare_pair(o.from_baseline.resolve(),o.destination.resolve()) if o.from_baseline
          else baseline(o.destination.resolve()))
