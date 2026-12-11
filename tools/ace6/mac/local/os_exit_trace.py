"""Build detached, non-deployable Core and child executables for the EFI08-to-XNU interval."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

import os_core_display as base
import os_stage1 as st
import os_progress
import rooted_loader as rl
from hardware import read_bounded
from layout import require

ROOT=st.host.ROOT
BOARD=os_progress.BOARD_PIN.pair
CORE_TAG='oscmxc'
CORE_DIGEST='ff226f37ea9d893fc0a1f1bac0d0feedd36e21aabbced375999478618e81f33e'
CHILD_DIGEST='0e637c566d40bcc79a6147b542dfe2b8ef2c94f15955040691623530e4550ac4'
HEADER=ROOT/'devices/ace6/os-exit-display.h'
def hashb(b):return hashlib.sha256(b).hexdigest()
def textbytes(s):return s.replace('\r\n','\n').replace('\n','\r\n').encode('ascii')
def core_change(s):
    s=st.one(s,'#include "Plq110CoreDisplay.h"','#include "Plq110CoreDisplay.h"\n#include "Plq110ExitDisplay.h"')
    i=s.index('\nCoreExitBootServices (');j=s.index('\n}\n',i)+3;f=s[i:j]
    def before(needle,stage,status='0'):
        nonlocal f
        f=st.one(f,needle,'  PlxMark(mOsCoreDisplayQualified,0x%02x,%s);\n'%(stage,status)+needle)
    def after(needle,stage,status='0'):
        nonlocal f
        f=st.one(f,needle,needle+'\n  PlxMark(mOsCoreDisplayQualified,0x%02x,%s);'%(stage,status))
    before('  /* This image deliberately',0x20)
    before('    return EFI_UNSUPPORTED;',0xe0,'EFI_UNSUPPORTED')
    before('  Status = OsTimerQuiesce (&VTimer);',0x21)
    before('    CoreNotifySignalList (&gEventExitBootServicesFailedGuid);\n    return Status;\n  }\n\n  //\n  // Terminate',0xe1,'Status')
    before('  Status = CoreTerminateMemoryMap (MapKey);',0x22)
    before('    // Notify other drivers that ExitBootServices fail',0xe2,'Status')
    after('  gMemoryMapTerminated = TRUE;',0x23)
    after('  CoreNotifySignalList (&gEfiEventExitBootServicesGuid);',0x24)
    before('    CpuDeadLoop ();',0xef,'EFI_DEVICE_ERROR')
    before('  gDxeCoreST->BootServices        = NULL;',0x25)
    after('  gRuntime->AtRuntime = TRUE;',0x26)
    return s[:i]+f+s[j:]

CLASSIFY=r"""
static unsigned PlxOwnership(const void *map,uint64_t n,uint64_t stride,uint32_t ver)
{
    if(!map||!n||n>65536||stride<40||stride>256||(stride&7)||n%stride||ver!=1)return 1;
    unsigned lo=0,hi=0;
    for(uint64_t i=0;i<n;i+=stride) {
        const efi_memory_descriptor *d=(const void *)((const unsigned char*)map+i);
        if((d->phys_start&4095) || d->pages>(~0ULL-d->phys_start)/4096)return 1;
        uint64_t a=d->phys_start,b=a+4096*d->pages;
        if(a<0xc4000000ULL && b>0xc0000000ULL) {
            if(d->type==EfiLoaderData && !(d->attribute>>63) && a<=0xc0000000ULL && b>=0xc4000000ULL)lo++;else lo=2;
        }
        if(a<0xa80000000ULL && b>0x900000000ULL) {
            if(d->type==EfiLoaderData && !(d->attribute>>63) && a==0x900000000ULL && b==0xa80000000ULL)hi++;else hi=2;
        }
    }
    return (lo!=1&&hi!=1)?4:(lo!=1)?2:(hi!=1)?3:1;
}
"""
def child_headers(src,dev):
    f=dev/'os-handoff.h';s=read_bounded(f,8192).decode()
    s=st.one(s,'static int plq110_os_claims(','''
#include "os-exit-display.h"
static unsigned PlxChildAuthorised;
'''+CLASSIFY+'\nstatic int plq110_os_claims(')
    s=st.one(s,'        efi_status s=bs->get_memory_map','        PlxMark(PlxChildAuthorised,0x11,0);\n        efi_status s=bs->get_memory_map')
    s=st.one(s,'        if (s || n>capacity || !plq110_os_claims(map,n,stride,version))\n            return attempt ? PLQ110_PARTIAL_SHUTDOWN : PLQ110_STILL_BOOT_SERVICES;',
             '''        if (s || n>capacity || !plq110_os_claims(map,n,stride,version)) {
            unsigned why=s?0:n>capacity?1:PlxOwnership(map,n,stride,version);
            PlxHold(PlxMark(PlxChildAuthorised,(attempt?0xb0:0xa0)+why,s));
            return attempt ? PLQ110_PARTIAL_SHUTDOWN : PLQ110_STILL_BOOT_SERVICES;
        }''')
    s=st.one(s,'        s=bs->exit_boot_services(image,key);','        PlxMark(PlxChildAuthorised,0x12,0);\n        s=bs->exit_boot_services(image,key);')
    s=st.one(s,'        if (s==0) return PLQ110_EXITED;','        if (s==0) {PlxMark(PlxChildAuthorised,0x30,0);return PLQ110_EXITED;}')
    s=st.one(s,'        if (s!=PLQ110_EBS_INVALID_PARAMETER) return PLQ110_PARTIAL_SHUTDOWN;',
             '''        if (s!=PLQ110_EBS_INVALID_PARAMETER) {
            PlxHold(PlxMark(PlxChildAuthorised,0xb5,s));return PLQ110_PARTIAL_SHUTDOWN;
        }
        if(attempt==2)PlxHold(PlxMark(PlxChildAuthorised,0xb6,s));''')
    f.write_text(s)
    l=src/'loader.c';s=read_bounded(l,256<<10).decode()
    ep=dev/'early-loader-entry.h';entry=read_bounded(ep,8192).decode()
    entry=st.one(entry,'    SCREEN.base = GOP->mode->fb_base;','''    /* The successful live GOP check above admits this geometry. Copy only scalar state. */
    PlxChildAuthorised=GOP->mode->fb_size==5088ULL*2800 && GOP->mode->info->pixel_format==1;
    SCREEN.base = GOP->mode->fb_base;''')
    ep.write_text(entry)
    s=st.one(s,'    flush_dcache(phys_base,top);\n    enum plq110_exit_result','    PlxMark(PlxChildAuthorised,0x10,0);\n    flush_dcache(phys_base,top);\n    enum plq110_exit_result')
    l.write_text(s)
def build_child(pair,d,*,profile_sha256):
    pair=Path(pair).resolve(strict=True);d=Path(d).resolve(strict=True)
    trusted=st.BASE/'mac-build'
    require(trusted in pair.parents and trusted in d.parents and re.fullmatch('[0-9a-f]{64}',profile_sha256),'detached private directories/profile required')
    raw=read_bounded(pair/'profile.json',8192);require(hashb(raw)==profile_sha256,'wrong original paired profile')
    meta=json.loads(raw);prior=meta['efi_sha256']
    require(meta['abi']==5 and meta['selector']==0x31534f36 and st.sha(pair/'os-stage0.efi')==prior and
            st.sha(pair/'os-stage0.tree')==meta['tree_sha256'],'different original pair')
    source=read_bounded(HEADER,8192)
    private=d/'child-source';src=private/'xnuloader';dev=private/'devices/ace6'
    for folder,names in [('xnuloader',('loader.c','efi.h','clock-tree.h','cpu-topology.h','identity.h','identity_v57.h','os-inputs.h','return-path.h')),
                         ('devices/ace6',('early-loader-contract.h','early-loader-entry.h','os-handoff.h','payload-integrity.h','ram-root-profile.h','rooted-fw-state.h','smp/Topology.h'))]:
        for name in names:st.save(private/folder/name,read_bounded(pair/'source'/folder/name,1<<20))
    baseline=d/'child-baseline';baseline.mkdir(mode=0o700)
    old_bytes=rl.compile_efi(src,baseline,'os-stage0')
    require(hashb(old_bytes)==prior,'actual untouched child did not reproduce')
    st.save(dev/'os-exit-display.h',source);child_headers(src,dev)
    child=rl.compile_efi(src,d,'exit-child')
    compiled=read_bounded(d/'exit-child.map',64<<10)
    require(hashb(child)!=prior and b'PlxMark ' in compiled and b'PlxWritable ' in compiled and b'PlxHold ' in compiled,'trace elided from actual PE')
    return child

def build(tag):
    require(re.fullmatch('oscex[a-z0-9]{1,8}',tag),'isolated exit-trace tag required')
    require(st.sha(BOARD/'os-stage0.efi')==CHILD_DIGEST,'unreviewed child')
    source=read_bounded(HEADER,8192);geometry=base.inputs()
    board,bdir,d,audit=st.stage(tag)
    old=st.BASE/'mac-build'/('os-core-'+CORE_TAG);require(st.sha(old/'DxeCore.efi')==CORE_DIGEST,'unreviewed core')
    meta=json.loads(read_bounded(old/'manifest.json',8192))
    stock=st.MU/'Platforms'/('PLQ110OsCore_'+CORE_TAG)/'ace6Pkg/OsDxe'
    early=read_bounded(stock/'DxeMain/Plq110CoreDisplay.h',32768);main=read_bounded(stock/st.MAIN,128<<10)
    require(hashb(early)==meta['screen_source_sha256'] and hashb(main)==meta['core_c_sha256'],'wrong checked D1/D2 source')
    core=board/'OsDxe'/st.MAIN;core.write_bytes(textbytes(core_change(main.decode('ascii').replace('\r\n','\n'))))
    st.save(core.parent/'Plq110CoreDisplay.h',early);st.save(core.parent/'Plq110ExitDisplay.h',source)
    st.compile_module(board,d,st.MODULE);pe=bdir/'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsDxe/DxeMain/OUTPUT/DxeCore.efi'
    core_bytes=read_bounded(pe,512<<10);st.save(d/'DxeCore.efi',core_bytes)
    child=build_child(BOARD,d,profile_sha256=os_progress.BOARD_PIN.profile_sha256)
    out=dict(core_sha256=hashb(core_bytes),child_sha256=hashb(child),previous_core=CORE_DIGEST,previous_child=CHILD_DIGEST,
             unchanged_child_reproduced=True,screen_sha256=hashb(source),board_qualification=geometry,
             original_core_exit_method=True,physical_submit=False,package_created=False)
    st.save(d/'manifest.json',(json.dumps(dict(output_sha256=hashb(core_bytes),board_qualification=geometry),indent=2)+'\n').encode())
    st.save(d/'exit-build.json',(json.dumps(out,indent=2)+'\n').encode())
    return d
if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('tag');print(build(p.parse_args().tag))
