"""Build a detached diagnostic DXE Core with two checked PLQ110 phase labels."""
import argparse,hashlib,json,os,re,struct
from pathlib import Path
import os_stage1 as st
from hardware import parse_fdt,read_bounded
from layout import require
from os_stage1_replay import run as check_ebs

ROOT=st.host.ROOT
SRC=ROOT/'devices/ace6/os-core-display.h'
B=ROOT/'out/ace6'
def sha(b):return hashlib.sha256(b).hexdigest()
def inputs():
    raw=read_bounded(B/'private/runtime.dtb',2<<20)
    require(sha(raw)=='64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3','changed PLQ110 live FDT')
    nodes,_=parse_fdt(raw);overlap=[]
    for path,props in nodes.items():
        if not path.startswith('/reserved-memory/'):continue
        reg=props.get('reg',b'')
        if len(reg)%16:continue
        for a,n in struct.iter_unpack('>QQ',reg):
            if a<0xff300000 and 0xfc800000<a+n:overlap.append((path,a,n))
    require(overlap==[('/reserved-memory/splash_region',0xfc800000,0x2b00000)],'missing or overlapping display')
    layout=json.loads(read_bounded(st.PARENT/'stage1-layout.json',64<<10))
    rr=[r for r in layout['regions'] if r['address']<0xff300000 and 0xfc800000<r['address']+r['bytes']]
    require(len(rr)==1 and tuple(rr[0][k] for k in ('name','address','bytes','resource_type','attributes','memory_type','cache'))==
            ('Display_Reserved',0xfc800000,0x2b00000,5,0x703c07,0,'WRITE_THROUGH_XN'),'different debug reservation')
    heap=[r for r in layout['regions'] if r['name']=='DXE_Heap'];require(len(heap)==1 and
          (heap[0]['address'],heap[0]['address']+heap[0]['bytes'])==(0xbe360000,0xc8400000),'wrong PHIT bounds')
    dsc=read_bounded(st.PARENT/'ace6.dsc',8192)
    require(all(b'gSiliciumPkgTokenSpaceGuid.PcdFrameBuffer'+s+b'\n' in dsc for s in
            (b'Width|1272',b'Height|2800',b'ColorDepth|32')),'different compiled GOP mode')
    return dict(fdt_sha256=sha(raw),sec_display=rr[0],framebuffer_gop=[1272,2800,1272,32])
def build(tag):
    require(re.fullmatch(r'oscm[a-z0-9]{1,11}',tag) is not None,'dedicated screen-Core tag required')
    board,bdir,receipt,audit=st.stage(tag)
    proof=inputs();main=board/'OsDxe'/st.MAIN
    data=read_bounded(main,128<<10);s=data.decode('ascii').replace('\r\n','\n')
    source=read_bounded(SRC,32768);st.save(board/'OsDxe/DxeMain/Plq110CoreDisplay.h',source)
    s=st.one(s,'#include "Plq110OsEbs.h"','#include "Plq110OsEbs.h"\n#include "Plq110CoreDisplay.h"')
    s=st.one(s,'  VectorInfoList = NULL;','  OsCoreDisplayMark (HobStart, 1);\n  VectorInfoList = NULL;')
    s=st.one(s,'  CoreDispatcher ();','  OsCoreDisplayMark (NULL, 2);\n  CoreDispatcher ();')
    main.write_bytes(s.replace('\n','\r\n').encode('ascii'))
    st.compile_module(board,receipt,st.MODULE)
    out=bdir/'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsDxe/DxeMain/OUTPUT/DxeCore.efi'
    binary=read_bounded(out,2<<20);st.save(receipt/'DxeCore.efi',binary)
    audit.update(output_sha256=sha(binary),bytes=len(binary),module=st.MODULE,
                 unqualified_raw_debug_framebuffer=False,checked_marks=['DXE entry','before standard dispatcher'],
                 core_only=True,android_container=False,stock_mu_source_modified=False,phone_submissions=0,
                 input_core_c_sha256=sha(data),core_c_sha256=st.sha(main),screen_source_sha256=sha(source),board_qualification=proof)
    st.save(receipt/'manifest.json',(json.dumps(audit,indent=2)+'\n').encode())
    e=check_ebs(tag); require(e['core_sha256']==sha(binary) and e['actual_linked_ebs'],'incorrect EBS replay')
    st.save(receipt/'ebs-replay.json',(json.dumps(e,indent=2)+'\n').encode())
    from os_core_display_replay import run as check_display
    display=check_display(tag)
    st.save(receipt/'display-replay.json',(json.dumps(display,indent=2)+'\n').encode())
    return receipt

if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('tag')
    print(build(p.parse_args().tag))
