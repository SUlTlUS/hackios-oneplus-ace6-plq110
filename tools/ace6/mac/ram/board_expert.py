"""Build a detached PLQ110 single-CPU platform expert. No firmware tool or device entry."""
import argparse
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

import clock_kernel as ck
import os_console_coverage as coverage
import run as ram
import userspace_evidence as e
import userspace_evidence_os as old
import userspace_evidence_witness as w
from irq_replay import VP, PA, segments
from verify import MachO

PREVIOUS = coverage.KERNEL.parent
LIST = "5c813a180096109d4872b320856951d8d114cf3953fd2d9ee0b241126d05d736"
REL = Path("iokit/Kernel/GenericARMPE.cpp")
SOURCE = "d6d7a36654496301b3378faa61b57ac3ceaa165a3bda9e5985a86510b4b14706"
OBJECT = "160f5c86f0e86564e79f5a84ac2e9a4f118bca9c7b2e5c9c569dc033e098bf25"
INC = e.ROOT / "devices/ace6/xnu26/plq110-board-platform.inc"
PROBE = "__ZN12GenericARMPE5probeEP9IOServicePi"
START = "__ZN12GenericARMPE5startEP9IOService"
GATE = "_plq110_board_profile"
NAME = "mach.plq110.board-os"
EXCLUDE = "('chosen', 'memory', 'options', 'aliases', 'defaults', 'pram', 'cpus', 'arm-io')"

CPU = r"""
void GenericARMCPU::initCPU(bool)
{
    if (getCPUNumber() != 0) { panic("PLQ110: invalid CPU initialization"); }
    setCPUState(kIOCPUStateRunning);
}
void GenericARMCPU::quiesceCPU(void) {}
kern_return_t GenericARMCPU::startCPU(vm_offset_t, vm_offset_t) { return KERN_NOT_SUPPORTED; }
void GenericARMCPU::haltCPU(void) {}
void GenericARMCPU::signalCPU(IOCPU *target)
{
    /* The normal scheduler uses its platform callback. The owned GIC rejects
     * an unsupported IPI without accessing another processor or the hardware. */
    gic_v3_irq_signal(((GenericARMCPU *)target)->physID);
}

"""
TAIL = r"""
bool GenericARMPE::getMachineName(char *name, int maxLength)
{
    return name && maxLength > 0 && IODTPlatformExpert::getMachineName(name, maxLength);
}
int GenericARMPE::haltRestart(unsigned int type)
{
    switch (type) {
    case kPEHaltCPU:
    case kPEUPSDelayHaltCPU:
        plq110_stage0_keep_screen();
        plq110_os_reset_after_display();
    case kPERestartCPU:
        plq110_os_reset_after_display();
    case kPEPanicSync: case kPEPagingOff: case kPEPanicBegin: case kPEPanicEnd:
    case kPEPanicDiagnosticsDone: case kPEPanicDiagnosticsInProgress:
        return 0;
    default:
        return kIOReturnUnsupported;
    }
}
"""

def transform(raw):
    e.require(e.sha(raw) == SOURCE,"different platform expert source")
    s = raw.decode()
    s = old.one(s,'#include "MiniDrivers.h"', '')
    a,b = s.index('/* On the processor itself, with its interrupts off'),s.index('const OSSymbol *\nGenericARMCPU::getCPUName')
    s = s[:a] + CPU + s[b:]
    a,b = s.index('IOService *\nGenericARMPE::probe'),s.index('static long gBootEpoch;')
    s = s[:a] + '#include "plq110-board-platform.inc"\n\n' + s[b:]
    a = s.index('/*\n * hw.machine.')
    s = s[:a] + TAIL
    s = old.one(s,"('chosen', 'memory', 'options', 'aliases', 'defaults', 'pram', 'cpus')", EXCLUDE)
    return s

def layout(m):
    slot = e.sym(m,"_loader_stub_slot")
    root = max(v+n for v,n,_,_ in segments(m))-VP+PA
    stamp = b'XNULDRST'+bytes(24)
    e.require(e.data_at(m,slot,32)==stamp and not (root & 0x3fff) and 0x904000000<=root<0x908000000,
              "bad linker-derived layout")
    _,_,off = next((v,n,f) for v,n,f,sz in segments(m) if v<=slot and slot+32<=v+sz)
    region = next(v for v,n,f,sz in segments(m) if v<=slot and slot+32<=v+sz)
    where = off+slot-region
    e.require(m.data[where:where+32]==stamp and m.data.count(stamp)==1, "not a unique four-word slot")
    probes = ("_loader_stub_slot","_plq110_stage0_first_svc","_plq110_stage0_painted","_plq110_stage0_run_id",
              "_plq110_irq_receipt","_plq110_os_reset_after_display","_halt_all_cpus", GATE)
    return dict(root_pa=hex(root),root_size=4<<20,dt_pa=hex(root+(4<<20)),slot_file_offset=hex(where),
                slot_va=hex(slot),slot_pa=hex(slot-VP+PA),symbols={k:dict(va=hex(e.sym(m,k)),
                pa=hex(e.sym(m,k)-VP+PA)) for k in probes})

def review(m,prev):
    e.require(e.sha(prev.data)==old.FINAL,"unexpected prior kernel")
    bad = ("Mini","publishWifi","publishHaptics","_psci_smp_init","_ml_io_map","_gic_v3_irq_signal","_loader_")
    observed = {k:sorted(m.edges(k)) for k in (PROBE,START,GATE,'__ZN13GenericARMCPU5startEP9IOService',
                '__ZN12GenericARMPE11haltRestartEj')}
    e.require(GATE in observed[PROBE] and GATE in observed[START] and '_ml_set_max_cpus' in observed[START] and
              '_processor_start_from_kext' in observed[START] and not any(y in t for n,v in observed.items() for t in v for y in bad),
              "unexpected exclusive board route")
    for n in ('_PE_create_console','_PE_init_iokit','_mdevadd','_apfs_mountroot','_unix_syscall',
              '_plq110_stage0_observe_first_svc','_plq110_stage0_glyphs'):
        e.require(m.edges(n)==prev.edges(n),"changed normal OS path "+n)
    e.require(m.body('_plq110_os_reset_after_display') == prev.body('_plq110_os_reset_after_display'),
              'changed reviewed single-CPU timed reset or address')
    vfs = e.vfs_table(e.data_at(m,e.sym(m,'_vfstbllist'),768),*(e.sym(m,k) for k in
                ('_apfs_vfsops','_apfs_mountroot','_mockfs_vfsops','_mockfs_mountroot')))
    return dict(calls=observed,root_filesystems=vfs,
                native_console=True,legacy_mini_services_registered_by_new_expert=False,
                root_sha256=e.stage0.ROOT_SHA,first_program_sha256=e.stage0.EXEC_SHA,
                no_physical_boot_observed=True,no_firmware_or_device_access=True)

def build():
    os.umask(0o077)
    prev = MachO(coverage.KERNEL)
    e.require(e.sha(prev.data)==old.FINAL,"previous kernel changed")
    src = w.SOURCE
    listing = e.read(PREVIOUS/'os.filelist',240000)
    e.require(e.sha(listing)==LIST,"previous link inputs changed")
    d = w.DB.parent/'iokit/DEVELOPMENT'
    orig = d/'GenericARMPE.cpo'
    e.require(e.sha(e.read(orig,512<<10))==OBJECT,"previous platform object changed")
    out = Path(tempfile.mkdtemp(dir=e.BUILD,prefix='board-expert-'))
    print("private build "+str(out),file=__import__('sys').stderr,flush=True)
    (out/'tmp').mkdir()
    primary = out/'src'/REL
    primary.parent.mkdir(parents=True)
    primary.write_text(transform(e.read(src/REL,64000)))
    inc = e.read(INC,24000)
    (primary.parent/INC.name).write_bytes(inc)
    env=dict(os.environ,ZERO_AR_DATE='1',TMPDIR=str(out/'tmp'))
    with ram.source_lock(src):
        recipes=ck.named_recipes(w.DB.parent)
        db=json.loads(recipes['compile_commands.json'])
        rows=[r for r in db if r['file']==str(src/REL)]
        e.require(len(rows)==1 and Path(rows[0]['directory'])==d,"unmatched platform compiler entry")
        a=list(rows[0]['arguments']);cc=subprocess.check_output(['/usr/bin/xcrun','--find','clang'],text=True).strip()
        e.require(a[0]==cc and a.count('-c')==a.count('-o')==a.count(str(src/REL))==1 and
                  a[a.index('-o')+1]==orig.name and not any(t.startswith(('-MF','-MJ','-MD','-MMD',
                  '-save-temps','-fprofile','-serialize-diagnostics','@')) for t in a),"unsafe compile recipe")
        a[a.index(str(src/REL))]=str(primary)
        a[a.index('-o')+1]=str(out/orig.name)
        a+=['-fdebug-prefix-map='+str(out/'src')+'=/PLQ110-BOARD']
        ck.run_logged(a,d,env,out/'compile.log')
        lines=listing.decode().splitlines()
        e.require(len(lines)==len(set(lines))==1167 and lines.count(str(orig))==1,"not exactly one board object")
        lines[lines.index(str(orig))]=str(out/orig.name)
        lst=out/'os.filelist';lst.write_text('\n'.join(lines)+'\n')
        flags=shlex.split(recipes['.LDFLAGS'].decode().strip('\0\n'))
        libs=shlex.split(recipes[ck.ARCHIVES].decode())
        e.require(flags[0].endswith('/clang++') and flags[-1]=='-lcc_kext' and '-o' not in flags and libs,"link flags")
        def link(files,tag):
            a=flags[:-1]+['-Wl,-reproducible','-Wl,-oso_prefix,.','-filelist',str(files)]
            a += [str(w.DB.parent/n) for n in ('lastkerneldataconst.o','lastkernelconstructor.o','nonlto.o','version.o')]
            ck.run_logged(a+['-o',tag+'.unstripped']+flags[-1:]+libs,out,env,out/(tag+'.link.log'))
            ck.run_logged(['/usr/bin/xcrun','strip','-S',tag+'.unstripped','-o',tag+'.bin'],out,env,out/(tag+'.strip.log'))
            return e.read(out/(tag+'.bin'),32<<20)
        ck.compare_relink(prev.data,link(PREVIOUS/'os.filelist','baseline'))
        raw=link(lst,NAME)
        e.require(link(lst,NAME)==raw,"unstable board relink")
    m=MachO(out/(NAME+'.bin'))
    jr=dict(kernel_sha256=e.sha(raw),unstripped_sha256=e.sha(e.read(out/(NAME+'.unstripped'),40<<20)),
            old_kernel_sha256=old.FINAL,platform_object_sha256=e.sha(e.read(out/orig.name,1<<20)),
            board_source_sha256=e.sha(inc),only_replaced=orig.name,same_output_on_relink=True,
            **layout(m),**review(m,prev))
    (out/'report.json').write_text(json.dumps(jr,indent=2)+'\n')
    return out,jr

if __name__=='__main__':
    d,r=build();print(json.dumps(dict(directory=str(d),**r),indent=2))
