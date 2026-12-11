"""Pass one optional video grant to the matching native XNU immediately before its physical entry."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import os_large_pair as big
import os_loader
from hardware import read_bounded
from layout import require


def grant(src,dev,profile):
    run=bytes.fromhex(profile['public_run_id'])
    n=int.from_bytes(run,'little')
    require(len(run)==8 and n and n!=0xffffffffffffffff,'invalid single-attempt display grant')
    h=dev/'os-handoff.h';s=read_bounded(h,32<<10).decode()
    one=big.trace.st.one
    s=one(s,'static unsigned PlxChildAuthorised;',
          'static unsigned PlxChildAuthorised;\nstatic unsigned PlqPostExitVisible;')
    s=one(s,'if (s==0) {PlxMark(PlxChildAuthorised,0x30,0);return PLQ110_EXITED;}',
          'if (s==0) {PlqPostExitVisible=PlxMark(PlxChildAuthorised,0x30,0);return PLQ110_EXITED;}')
    s=one(s,'plq110_os_enter(uint64_t entry_pa,uint64_t args_pa,volatile uint64_t *slot)',
          'plq110_os_enter(uint64_t entry_pa,uint64_t args_pa,volatile uint64_t *slot,uint64_t video_grant)')
    s=one(s,'"mov x16,x0\\n mov x0,x1\\n"',
          '"mov x6,x3\\n cmp x3,#0\\n mvn x7,x3\\n csel x7,x7,xzr,ne\\n"\n        "mov x16,x0\\n mov x0,x1\\n"')
    s=one(s,'static __attribute__((naked,noreturn)) void\nplq110_os_enter(',
          'extern const unsigned char plq110_os_bridge_limit[];\nstatic __attribute__((naked,noreturn)) void\nplq110_os_enter(')
    s=one(s,'dsb sy\\n isb\\n br x16\\n");',
          'dsb sy\\n isb\\n br x16\\n .globl plq110_os_bridge_limit\\n plq110_os_bridge_limit:\\n");')
    h.write_text(s)
    p=src/'loader.c';s=read_bounded(p,256<<10).decode()
    s=one(s,'    PlqLargePhase(9,0);\n    flush_dcache(phys_base,top);','''    PlqLargePhase(9,0);
    /* Instruction-cache synchronization in DXE cleaned this PE only to PoU.
       These are precisely the low addresses from which we fetch with the MMU and caches off. */
    const uintptr_t bridge=(uintptr_t)&plq110_os_enter, limit=(uintptr_t)plq110_os_bridge_limit;
    if (limit<=bridge || limit-bridge>256 || !rooted_translation(bridge,0) ||
        !rooted_translation(limit-1,0)) return 0;
    clean_dcache(bridge,limit);
    flush_dcache(phys_base,top);''')
    s=one(s,'plq110_os_enter(OS_ENTRY_PA,OS_ARGS_PA,os_slot);',
           'plq110_os_enter(OS_ENTRY_PA,OS_ARGS_PA,os_slot,\n'+
           '        (PlqPostExitVisible && PlxChildAuthorised)?'+hex(n)+'ULL:0);')
    p.write_text(s)


def geometry_for(k):
    """Derive the RAM disk and slot from this exact unmodified Mach-O."""
    m=os_loader.pair.bp.MachO(k);data=m.data
    count=struct.unpack_from('<I',data,16)[0];at=32;end=0
    for _ in range(count):
        cmd,size=struct.unpack_from('<II',data,at)
        require(size>=8 and at+size<=len(data),'bad Mach-O header')
        if cmd==25:
            va,vm=struct.unpack_from('<QQ',data,at+24)
            if vm:end=max(end,va+vm)
        at+=size
    rd=(end-os_loader.VIRT+os_loader.PHYS+0x3fff)&~0x3fff
    slot=os_loader.pair.bp.symbol(m,'_loader_stub_slot')-os_loader.VIRT+os_loader.PHYS
    return os_loader.geometry(data,m,root_pa=rd,slot_pa=slot)


def build(prior,inputs,base,out,kernel,pin,*,aux=None):
    kernel=Path(kernel).resolve(strict=True)
    require(hashlib.sha256(read_bounded(kernel,32<<20)).hexdigest()==pin,'unexpected native kernel')
    geom=geometry_for(kernel)
    if aux is not None:
        from os_aux_loader import extended
        geom=extended(geom)
    run=read_bounded(inputs/'run-id.bin',8);seed=read_bounded(inputs/'tree-entropy.bin',64)
    with (inputs/'os-tree.bin').open('xb') as fd:fd.write(os_loader.make(geom['root'],run,seed,md1=geom.get('md1')))
    original=os_loader.build_linked(prior,inputs,base,kernel_path=kernel,kernel_sha=pin,
                                    root_pa=geom['root'],slot_pa=geom['slot'],aux=aux)
    pair=big.compile_pair(base,out,big.trace.ROOT/'devices/ace6/os-live-probe.h',
                          kernel_pin=pin,slot_pa=geom['slot'],decorate=grant)
    require(pair['root_sha256']==original['root_sha256'] and pair['tree_sha256']==original['tree_sha256']
            and pair['carrier_sha256']==original['carrier_sha256'],'display grant altered the kernel/root package')
    return dict(efi_sha256=pair['efi_sha256'],kernel_sha256=pin,carrier_sha256=pair['carrier_sha256'],
                tree_sha256=pair['tree_sha256'],profile_sha256=big.trace.st.sha(out/'profile.json'),
                geometry=geom,device_access=False)


def inspect_child(folder):
    """Check the compiled forward branch and register argument contract, without executing it."""
    asmmap=read_bounded(folder/'os-stage0.map',65536).decode()
    found=re.findall(r'\bplq110_os_enter\s+([0-9a-fA-F]{16})\s',asmmap)
    require(len(found)==1,'missing physical handoff function')
    start=int(found[0],16)
    bounds=re.findall(r'\bplq110_os_bridge_limit\s+([0-9a-fA-F]{16})\s',asmmap)
    require(len(bounds)==1 and 0<int(bounds[0],16)-start<=256,'unbounded low handoff code')
    listing=subprocess.check_output(['/usr/bin/xcrun','llvm-objdump','-d','--no-show-raw-insn',
                    '--start-address='+hex(start),'--stop-address='+hex(start+160),str(folder/'os-stage0.efi')],text=True)
    ops=[]
    for line in listing.splitlines():
        ins=re.match(r'\s*[a-f0-9]+:\s+([a-z0-9.]+)(?:\s+(.*))?$',line)
        if not ins:continue
        op=(ins[1]+' '+re.sub(r'\s+','',(ins[2] or '').split('//')[0]).strip().lower()).strip()
        ops.append(op)
        if op=='br x16':break
    expected=('mov x6,x3','cmp x3,#0x0','mvn x7,x3','csel x7,x7,xzr,ne','mov x16,x0','mov x0,x1',
              'stlr x3,[x2]','dc cvac,x2','dsb sy','mrs x3,sctlr_el1','msr sctlr_el1,x3',
              'isb','ic iallu','dsb sy','isb','br x16')
    # llvm-objdump prints aliases and renders ISB with no operand.
    fixed=[x.replace('cmp x3,#0','cmp x3,#0x0') if x=='cmp x3,#0' else x.strip() for x in ops]
    fixed=[x if x!='isb sy' else 'isb' for x in fixed]
    pos=0
    for x in fixed:
        if pos<len(expected) and x==expected[pos]:pos+=1
    require(pos==len(expected) and not any(x.startswith(('bl ','blr ')) for x in fixed),'unexpected final branch or grant transfer')
    require((int(bounds[0],16)-start)==4*len(fixed),'cleaned region and actual forward branch differ')
    return {'handoff_rva':hex(start),'bridge_code_bytes':int(bounds[0],16)-start,'instructions':fixed,'efi_sha256':big.trace.st.sha(folder/'os-stage0.efi'),
            'target_executed':False}


def check_transfer(pin,meta,prior,accepted_kernel):
    gop=big.trace.ROOT/'devices/ace6'
    require(big.trace.st.sha(gop/'os-large-gop.h')=='ba3dfe5af6e57ad72fa9fa74d9a738c63dcb53d259c8803621eb957a36fa773e'
        and big.trace.st.sha(pin.pair/'source/devices/ace6/os-exit-display.h')==
        '964fd9c74c0dc693664aa0c89f289e096814cec30eb84a87e8785cb299bb22a4','changed proven video method')
    require(meta['public_run_id']!=prior['public_run_id'] and meta['tree_sha256']!=prior['tree_sha256']
            and meta['root_sha256']==prior['root_sha256'] and meta['kernel_sha256']==accepted_kernel!=prior['kernel_sha256']
            and int(meta['geometry']['root'],16)+0x400000==int(meta['geometry']['dt'],16),
            'wrong native kernel, root or per-attempt inputs')
    h=read_bounded(pin.pair/'source/devices/ace6/os-handoff.h',32<<10).decode()
    src=read_bounded(pin.pair/'source/xnuloader/loader.c',256<<10).decode()
    required='(PlqPostExitVisible && PlxChildAuthorised)?'+hex(int.from_bytes(bytes.fromhex(meta['public_run_id']),'little'))+'ULL:0'
    require('if (s==0) {PlqPostExitVisible=PlxMark(PlxChildAuthorised,0x30,0);return PLQ110_EXITED;}' in h
            and src.count(required)==1 and src.index(required)>src.index('plq110_release_services(BS,IMAGE,map_buf'),
            'visible OS entry authorised outside successful firmware exit')
    return inspect_child(pin.pair)


def check(pin,meta,prior,accepted_kernel):
    kernel_review=big.trace.st.BASE/'mac-build/physical-entry-nbs4yzrw/review.json'
    raw=read_bounded(kernel_review,16384)
    require(hashlib.sha256(raw).hexdigest()=='26175523e6fa0a821133896551250afcf1f61b891f69923862734787c9f1861f',
            'different native-entry review')
    proof=json.loads(raw)
    require(proof['sha256']==accepted_kernel and proof['prior_sha256']==prior['kernel_sha256']
            and proof['root_sha256']==meta['root_sha256'] and proof['root_and_pid1_path_retained']
            and not proof['simulated_execution'] and not proof['device_observation'],'missing static native entry proof')
    return check_transfer(pin,meta,prior,accepted_kernel)
