"""Compile the big pre-exit indicators for the normal CPU0 OS. No emulation or device access."""
import json
import os
from pathlib import Path
import shutil

import os_exit_pair as prev
import os_exit_trace as trace
from hardware import read_bounded
from layout import require


def add_live_messages(source):
    """Keep all optional drawing before the last GetMemoryMap and never change its input."""
    p=source/'loader.c'
    s=read_bounded(p,256<<10).decode()
    old='    PlxMark(PlxChildAuthorised,0x10,0);\n    flush_dcache(phys_base,top);\n'
    new='''    PlqLargePhase(9,0);
    flush_dcache(phys_base,top);
    PlqLargePhase(10,0);
    unsigned display=PlxLiveProbe(GOP,PlxChildAuthorised);
    PlxChildAuthorised=(display==0);
    uint64_t preview_n=sizeof(map_buf),preview_key=0,preview_stride=0;
    uint32_t preview_ver=0;
    efi_status preview=BS->get_memory_map(&preview_n,map_buf,&preview_key,&preview_stride,&preview_ver);
    unsigned phase=11,detail=0;
    if (preview || preview_n>sizeof(map_buf) || !plq110_os_claims(map_buf,preview_n,preview_stride,preview_ver)) {
        phase=0xa0U+(preview?0U:preview_n>sizeof(map_buf)?1U:PlxOwnership(map_buf,preview_n,preview_stride,preview_ver));
        detail=(unsigned)(preview&65535U);
    } else if (display) {
        phase=0x60U+(((display&255U)>0 && (display&255U)<15)?(display&255U):15U);
        detail=display&65535U;
    }
    PlqLargePhase(phase,detail);
    /* The parent has sealed GOP now. Independently obtain the final map and its current key. */
'''
    s=trace.st.one(s,old,new)
    # Never call back into the parent on a map refusal after the irrevocable seal.
    s=trace.st.one(s,'        print("PLQ110 OS final memory map rejected.\\n");return 0;','        return 0;')
    anchor='static int\nrun_kernel(int have_checkpoint, uint64_t checkpoint)'
    helper='''static __attribute__((noinline)) void PlqLargePhase(unsigned code,unsigned detail)
{
    static const char digits[]="0123456789ABCDEF";
    char label[8];
    label[0]=digits[(code>>4)&15];label[1]=digits[code&15];label[2]=' ';
    for(unsigned i=0;i<4;i++) label[3+i]=digits[(detail>>(12-4*i))&15];
    label[7]=0;
    print("PLQ110 OS run %s phase %s.\\n",os_public_id,label);
}

'''
    s=trace.st.one(s,anchor,helper+anchor)
    p.write_text(s)


def compile_pair(base,out,header,*,kernel_pin=prev.KERNEL_SHA,slot_pa=prev.SLOT_PA,decorate=None):
    base=Path(base).resolve(strict=True);out=Path(out).resolve(strict=True)
    trusted=trace.st.BASE/'mac-build'
    require(trusted in out.parents and trusted in base.parents and not any(out.iterdir()),'fresh private output required')
    data=json.loads(read_bounded(base/'profile.json',8192))
    require(data['abi']==5 and data['selector']==0x31534f36 and data['kernel_sha256']==kernel_pin
            and data['efi_sha256']==trace.st.sha(base/'os-stage0.efi')
            and int(data['geometry']['slot'],16)==slot_pa,'different baseline OS')
    for n,k in [('os-stage0.xnup','carrier_sha256'),('os-stage0.tree','tree_sha256')]:
        require(trace.st.sha(base/n)==data[k],'wrong source '+n)
        os.link(base/n,out/n)
    source=out/'source';shutil.copytree(base/'source',source)
    src,dev=source/'xnuloader',source/'devices/ace6'
    # Old roles are kept separate. Only the normal OS child includes the calibrated writer.
    live=read_bounded(header,32768)
    require(b'PlxLiveProbe' in live and b'PlxMark' in live and b'PlxHold' in live,
            'missing GOP calibration/writer methods')
    trace.st.save(dev/'os-exit-display.h',live)
    trace.child_headers(src,dev)
    add_live_messages(src)
    if decorate is not None:decorate(src,dev,data)
    raw=trace.rl.compile_efi(src,out,'os-stage0')
    syms=read_bounded(out/'os-stage0.map',65536)
    require(all(n in syms for n in (b'PlxLiveProbe',b'PlxMark',b'PlqLargePhase')) and
            raw.count(b'PLQ110 OS run %s phase %s.')==1,'large diagnostic was not linked')
    data['efi_sha256']=trace.hashb(raw)
    (out/'profile.json').write_text(json.dumps(data,indent=2)+'\n')
    return data


def check(pin,meta,last,earlier,gop):
    loc=pin.pair
    require(meta['public_run_id'] not in (last['public_run_id'],earlier['public_run_id']) and
            meta['tree_sha256']=='4917880c850da125c8e0924ed26564b8ba37475f95c8c7d26c1b7efa48b328f9' and
            meta['efi_sha256']=='c9dbfa0a9a948bab80dba82f8ef3d0e4c81091ef6e04b429b27b31fd54c2066e' and
            meta['carrier_sha256']==last['carrier_sha256'] and meta['root_sha256']==last['root_sha256'] and
            meta['geometry']==last['geometry'] and meta['kernel_sha256']==last['kernel_sha256']==prev.KERNEL_SHA,
            'large GOP pair must change only the nonce, tree and diagnostic EFI')
    require(trace.st.sha(loc/'source/devices/ace6/os-exit-display.h')==
            '964fd9c74c0dc693664aa0c89f289e096814cec30eb84a87e8785cb299bb22a4' and
            trace.st.sha(gop.with_name('os-large-gop.h'))==
            'ba3dfe5af6e57ad72fa9fa74d9a738c63dcb53d259c8803621eb957a36fa773e','changed live display or parser')
    src=read_bounded(loc/'source/xnuloader/loader.c',256<<10).decode()
    sequence=('print("PLQ110 OS run %s preparing ExitBootServices.', 'PlqLargePhase(9,0);',
              'flush_dcache(phys_base,top);','PlqLargePhase(10,0);','PlxLiveProbe(GOP,PlxChildAuthorised)',
              'preview=BS->get_memory_map','PlqLargePhase(phase,detail);',
              'plq110_release_services(BS,IMAGE,map_buf,sizeof(map_buf))','plq110_os_enter(OS_ENTRY_PA')
    at=src.index(sequence[0])
    for needle in sequence[1:]: at=src.index(needle,at)+len(needle)
    body=src[src.index('PlqLargePhase(phase,detail);')+len('PlqLargePhase(phase,detail);'):at]
    require(all(s not in body for s in ('->blt','print(','PlqLargePhase(','PlxLiveProbe(','->get_memory_map(')),
            'application made a display or map call after closing its parent callback')
