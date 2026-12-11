"""Execute both fixed display call sites in a real linked ARM64 PI Core, with explicit architectural fixtures."""
import argparse
import functools
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import pefile
from unicorn import UC_HOOK_MEM_WRITE
from unicorn import arm64_const as reg

import os_stage1 as st
from os_stage1_replay import Core, SCR, STACK
from os_core_display import inputs
from hardware import read_bounded
from layout import require

H, TOP = 0xbe360000, 0xc8400000
FB, SIZE, STRIDE = 0xfc800000, 0x2b00000, 5088
P0 = 0x12345000
DISPLAY = (FB,SIZE,5,0x703c07)
def resource(a,n,t,attr):
    return struct.pack('<HHI16sIIQQ',3,48,0,bytes(16),t,attr,a,n)
def allocation(a,n,t):
    return struct.pack('<HHI16sQQII',2,48,0,bytes(16),a,n,t,0)
@functools.lru_cache(None)
def sec_hobs():
    layout=json.loads(read_bounded(st.PARENT/'stage1-layout.json',64<<10))
    body=[]
    for r in layout['regions']:
        a,n,t,at,m=(r[k] for k in ('address','bytes','resource_type','attributes','memory_type'))
        if r['hob'] in ('AddMem','AddDev','HobOnlyNoCacheSetting'):body.append(resource(a,n,t,at))
        if t==0 or m==6:body.append(allocation(a,n,m))
    return tuple(body)
def hobs(case=''):
    body=list(sec_hobs());i=body.index(resource(*DISPLAY))
    if case=='missing-resource':body.pop(i)
    if case=='duplicate-resource':body.append(body[i])
    if case=='overlap-allocation':body.append(allocation(FB+0x1000,4096,4))
    if case=='overlap-resource':body.append(resource(FB-4096,8192,0,0))
    if case=='resource-wrap':body.append(resource(0xfffffffffffff000,8192,0,0))
    if case=='wrong-resource-type':body[i]=resource(FB,SIZE,0,0x703c07)
    if case=='wrong-resource-size':body[i]=resource(FB,SIZE-4096,5,0x703c07)
    if case=='wrong-resource-attributes':body[i]=resource(FB,SIZE,5,0x703c06)
    if case=='extended-descriptor':
        body.append(struct.pack('<HHI',0x0d,8,0))
    if case=='bad-hob-length':body.append(struct.pack('<HHI',4,0,0))
    if case=='unmapped-hob-page':
        # A valid 4-KiB GUID extension allows probing the fixture's second page.
        body.insert(0,struct.pack('<HHI',4,4096,0)+bytes(4088))
    end=H+56+sum(map(len,body))
    phit=struct.pack('<HHIIIQQQQQ',1,56,0,9,0 if case=='wrong-boot-mode' else 4,TOP,H,TOP-0x400000,end+8,
                     H+0xffff8 if case=='unbounded-end' else end)
    last=struct.pack('<HHI',0xffff,8,1 if case=='bad-hob-end' else 0)
    return phit+b''.join(body)+last
def rect(stage):
    sx=(1104,1184)[stage-1]
    return tuple(FB+(48+y)*STRIDE+4*(sx+x) for y in range(48) for x in range(64))
def expected(stage,row,col):
    ds=(6,5,5,5,6);num=((2,6,2,2,7),(7,1,7,4,7))[stage-1]
    if 4<=row<44:
        for left,bits in ((4,ds),(36,num)):
            if left<=col<left+24 and bits[(row-4)//8]&(4>>((col-left)//8)):return 0xffffff
    return 0x101010
def target(pc,w):
    return pc+4*((w&0x03ffffff)-(1<<26 if w&0x02000000 else 0)) if w>>26==37 else None
@functools.lru_cache(None)
def instructions(path,a,b):
    t=subprocess.check_output(['/usr/bin/xcrun','llvm-objdump','-d','--no-show-raw-insn',
                              f'--start-address={a}',f'--stop-address={b}',str(path)],text=True)
    result={}
    for l in t.splitlines():
        if m:=re.match(r'^\s*([0-9a-f]+):\s+(mrs|msr|at)\s+([^/]+)',l):
            result[int(m[1],16)]=m[2],m[3].strip().split(', ')
    return result
class Screen(Core):
    def __init__(self,path,map_path,case=''):
        self.arch={};self.until=None
        super().__init__(path,map_path)
        self.case=case
        self.pe=pefile.PE(data=read_bounded(path,512<<10))
        self.sys.update(MIDR_EL1=0x514f0014,MPIDR_EL1=0x80000000,CURRENTEL=4,SCTLR_EL1=0x3454593d)
        for mode,key,val in [('other-part','MIDR_EL1',0x514f0015),('other-cpu','MPIDR_EL1',0x80000001),
                             ('el2','CURRENTEL',8),('mmu-off','SCTLR_EL1',0)]:
            if mode==case:self.sys[key]=val
        for n in ('OsCoreDisplayMark','OsCoreTranslate','OsCorePixelsReady','OsCoreWriteDigits'):
            a=self.sym[n];b=min(v for v in self.sym.values() if v>a)
            self.arch.update(instructions(path,a,b))
        require({r[1][0].upper() for r in self.arch.values() if r[0]=='msr'}=={'PAR_EL1'},'extra system write in screen code')
        self.entry=self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        a=self.sym['DxeMain'];b=min(v for v in self.sym.values() if v>a)
        calls=[]
        for pc in range(a,b,4):
            if (to:=target(pc,int.from_bytes(self.pe.get_data(pc,4),'little'))) is not None:calls.append((pc,to))
        marker=self.sym['OsCoreDisplayMark']
        self.sites=[pc for pc,to in calls if to==marker]
        require(len(self.sites)==2 and calls[:2]==[(self.sites[0],marker),(calls[1][0],self.sym['GetNextGuidHob'])]
                and (self.sites[1]+4,self.sym['CoreDispatcher']) in calls,'wrong marker boundaries')
        require(self.pe.get_data(self.sites[1]-8,8)==bytes.fromhex('e0031f2a41008052') or
                self.pe.get_data(self.sites[1]-8,8)==bytes.fromhex('e0031faa41008052'),'D2 argument setup changed')
        self.uc.mem_map(H,0x10000);self.uc.mem_write(H,hobs(case))
        self.pages=sorted({a&~4095 for stage in (1,2) for a in rect(stage)})
        for p in self.pages:self.uc.mem_map(p,4096);self.uc.mem_write(p,b'\xa5'*4096)
        self.uc.hook_add(UC_HOOK_MEM_WRITE,self.pixel,begin=FB,end=FB+SIZE-1)
        self.gcd(FB,FB+SIZE-1,1)
        self.stores=[];self.transforms=[];self.parwrites=[];self.bad_readback=False
    def relocate(self,file,base):
        relocated=pefile.PE(data=read_bounded(file,512<<10))
        size=self.pe.OPTIONAL_HEADER.SizeOfImage
        require(relocated.OPTIONAL_HEADER.ImageBase==base and relocated.OPTIONAL_HEADER.SizeOfImage==size and
                relocated.OPTIONAL_HEADER.AddressOfEntryPoint==self.entry and H+0x10000<=base<base+size<=TOP,
                'unexpected PE load geometry')
        u=self.uc;u.mem_unmap(0x1000,size-0x1000);u.mem_map(base+0x1000,size-0x1000)
        for section in relocated.sections:u.mem_write(base+section.VirtualAddress,section.get_data())
        self.arch={pc+base:op for pc,op in self.arch.items()};self.ops={pc+base:op for pc,op in self.ops.items()}
        self.sym={name:pc+base for name,pc in self.sym.items()};self.guids={pc+base:v for pc,v in self.guids.items()}
        self.entry+=base;self.sites=[p+base for p in self.sites];self.prefill();self.gcd(FB,FB+SIZE-1,1)
    def gcd(self,a,last,t):
        self.q(SCR+0x7118,a);self.q(SCR+0x7120,last);self.w(SCR+0x7138,t)
    def pixel(self,uc,access,addr,n,val,_):self.stores.append((addr,n,val&0xffffffff))
    def step(self,u,pc,size,user):
        if pc==self.until:u.emu_stop();return
        if pc not in self.arch:return super().step(u,pc,size,user)
        op,args=self.arch[pc]
        def x(s):return getattr(reg,'UC_ARM64_REG_'+s.upper())
        if op=='mrs':
            k=args[1].upper();val=self.sys[k]
            if k=='PAR_EL1' and self.bad_readback:val^=0x1000;self.bad_readback=False
            u.reg_write(x(args[0]),val)
        elif op=='msr':
            require(args[0].upper()=='PAR_EL1','unexpected register write')
            val=u.reg_read(x(args[1]));self.sys['PAR_EL1']=val;self.parwrites.append(val);self.bad_readback=self.case=='par-readback'
        else:
            req=args[0].lower();addr=u.reg_read(x(args[1]));page=addr&~4095
            write=req=='s1e1w'
            require((write and page in self.pages) or (req=='s1e1r' and H<=page<H+0x10000),'AT outside admitted windows')
            self.transforms.append((req,page))
            attr=0xbb if write else 0xff
            if self.case=='bad-memory-type' and write:attr=0x00
            val=page|(attr<<56)
            if self.case=='remapped-page' and write:val+=4096
            if self.case=='unmapped-last-pixel' and page==(rect(1)[-1]&~4095) and write:val=1
            if self.case=='unmapped-d2-pixel' and page==(rect(2)[-1]&~4095) and write:val=1
            if self.case=='unmapped-hob-page' and page==H+4096:val=1
            self.sys['PAR_EL1']=val
        u.reg_write(reg.UC_ARM64_REG_PC,pc+4)
    def fragment(self,start,end):
        self.until=end;u=self.uc
        u.reg_write(reg.UC_ARM64_REG_SP,STACK);u.emu_start(start,end+4,count=300000)
        require(u.reg_read(reg.UC_ARM64_REG_PC)==end,'original DXE continuation not reached');self.until=None
    def early(self):
        self.uc.reg_write(reg.UC_ARM64_REG_X0,H+(8 if self.case=='wrong-hob-pointer' else 0))
        self.fragment(self.entry,self.sym['GetNextGuidHob'])
    def dispatch(self):
        self.fragment(self.sites[1]-8,self.sym['CoreDispatcher'])
    def check(self,stage):
        coords=rect(stage);entries=[(a,4,expected(stage,i//64,i%64)) for i,a in enumerate(coords)]
        require(self.stores==entries,'incorrect framebuffer write or glyph')
        require(all(self.r(a,4)==val for a,_,val in entries),'incorrect pixel readback')
        require(self.sys['PAR_EL1']==P0 and self.parwrites[-1:]==[P0],'PAR not restored')
        self.stores.clear();return len(entries)
def run(tag):
    board=inputs()
    dst=st.BASE/'mac-build'/('os-core-'+tag);path=dst/'DxeCore.efi'
    native=st.MU/'Build'/('PLQ110OsCore_'+tag)/'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsDxe/DxeMain/OUTPUT'
    manifest=json.loads(read_bounded(dst/'manifest.json',16<<10));sha=st.sha(path)
    require(sha==st.sha(native/'DxeCore.efi')==manifest['output_sha256'] and manifest['board_qualification']==board,'source/board link changed')
    new=lambda case='':Screen(path,native/'DxeCore.map',case)
    s=new();s.early();c1=s.check(1);s.dispatch();c2=s.check(2)
    require(s.visits['CoreGetMemorySpaceDescriptor']==1 and s.visits['CoreSearchGcdMapEntry']==1,'D2 did not consult linked GCD')
    rows=set(rect(1)+rect(2))
    for p in s.pages:
        content=s.uc.mem_read(p,4096)
        require(all(content[a-p:a-p+4]==b'\xa5'*4 for a in range(p,p+4096,4) if a not in rows),'screen guard word changed')
    pre=('wrong-hob-pointer','wrong-boot-mode','missing-resource','duplicate-resource','overlap-allocation','overlap-resource','resource-wrap',
         'wrong-resource-type','wrong-resource-size','wrong-resource-attributes','extended-descriptor','bad-hob-length',
         'unbounded-end','bad-hob-end','unmapped-hob-page','unmapped-last-pixel','remapped-page','bad-memory-type',
         'other-part','other-cpu','el2','mmu-off','par-readback')
    for case in pre:
        x=new(case);x.early();x.dispatch()
        require(not x.stores and x.sys['PAR_EL1']==P0 and x.r(x.sym['mOsCoreDisplayQualified'],1)==0,
                'failed to suppress diagnostic pixels: '+case)
    post=('no-early-qualification','wrong-gcd-type','short-gcd-extent','no-gcd-entry','unmapped-d2-pixel')
    for case in post:
        x=new()
        if case!='no-early-qualification':x.early();x.check(1)
        if case=='wrong-gcd-type':x.gcd(FB,FB+SIZE-1,3)
        if case=='short-gcd-extent':x.gcd(FB,FB+SIZE-4097,1)
        if case=='no-gcd-entry':x.gcd(FB+0x1000,FB+SIZE-1,1)
        x.case=case;x.dispatch()
        require(not x.stores and x.sys['PAR_EL1']==P0,'incorrect D2 fallback: '+case)
    base=0xc4700000
    with tempfile.TemporaryDirectory() as td:
        rebased=Path(td)/'DxeCore.efi'
        subprocess.run([str(st.host.SOURCE/'bin/GenFw'),'--rebase',hex(base),'-o',str(rebased),str(path)],
                       check=True,capture_output=True)
        moved=new();moved.relocate(rebased,base);moved.early();moved.check(1);moved.dispatch();moved.check(2)
        refused=new('unmapped-last-pixel');refused.relocate(rebased,base);refused.early();refused.dispatch()
        require(not refused.stores and refused.sys['PAR_EL1']==P0,'relocated failure continued with pixels')
    return dict(core_sha256=sha,linked_arm64_pe=True,private_board_fdt_sha256=board['fdt_sha256'],pe_entry_rva=hex(s.entry),
                representative_dxe_load_base=hex(base),rebased_pe_two_markers_and_fail_closed=True,
                dxe_main_rva=hex(s.sym['DxeMain']),display_call_rvas=list(map(hex,s.sites)),
                before_dispatch_rva=hex(s.sym['CoreDispatcher']),writes=[c1,c2],pixels='D1 and D2',
                same_par_after_each=True,normal_continuations_on_refusal=True,
                early_refusals=list(pre),dispatch_refusals=list(post),
                phase1='actual PE entry through first native GetNextGuidHob call',
                phase2='actual three-instruction argument/call site through native CoreDispatcher entry',
                modeled_inputs=['SEC layout-derived HOBs including PHIT and descriptor bounds','boot CPU and AT/PAR results',
                                'writable mapped framebuffer pages','one EDK2 GCD entry before dispatch'],
                full_dxe_initialization=False,on_device=False)
def same_program(first,second,tag1,tag2):
    """Allow only each build's exact PDB name and its CodeView GUID to differ."""
    if first==second:
        return dict(identical_pe_bytes=True,changed_bytes=0)
    require(len(first)==len(second),'different PE lengths')
    records=[]
    for raw,tag in ((first,tag1),(second,tag2)):
        pe=pefile.PE(data=raw)
        require(pe.FILE_HEADER.Machine==0xaa64 and len(pe.DIRECTORY_ENTRY_DEBUG)==1,'unreviewed debug directory')
        d=pe.DIRECTORY_ENTRY_DEBUG[0].struct;off=d.PointerToRawData;size=d.SizeOfData
        require(d.Type==2 and pe.get_offset_from_rva(d.AddressOfRawData)==off and raw[off:off+4]==b'RSDS',
                'unreviewed CodeView locator')
        data=bytearray(raw);cv=data[off:off+size]
        require(int.from_bytes(cv[20:24],'little')==1 and cv[24:].endswith(bytes(1)),'unexpected CodeView age or path')
        name=st.MU/'Build'/('PLQ110OsCore_'+tag)/'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsDxe/DxeMain/DEBUG/DxeCore.pdb'
        encoded=str(name).encode('utf8')
        require(bytes(cv[24:])==encoded+bytes(1),'unreviewed PDB path')
        cv[4:20]=bytes(16);cv[24:]=encoded.replace(('PLQ110OsCore_'+tag).encode(),b'PLQ110OsCore_'+b'v'*len(tag))+bytes(1)
        data[off:off+size]=cv
        secs=[dict(name=x.Name.rstrip(bytes(1)).decode('ascii'),sha256=hashlib.sha256(x.get_data()).hexdigest())
              for x in pe.sections if x.Characteristics&0x20000000]
        records.append((bytes(data),off,size,secs))
    require(records[0]==records[1],'difference outside CodeView GUID and exact source directory')
    return dict(identical_pe_bytes=False,changed_bytes=sum(a!=b for a,b in zip(first,second)),debug_file_offset=hex(records[0][1]),
                debug_bytes=records[0][2],executable_sections=records[0][3],
                only_differences='PDB GUID and exact build-tag text in the PDB path')

def compare(tag1,tag2):
    paths=[st.BASE/'mac-build'/('os-core-'+tag) for tag in (tag1,tag2)]
    raw=[read_bounded(p/'DxeCore.efi',512<<10) for p in paths]
    out=same_program(*raw,tag1,tag2)
    evidence=[]
    for p,b in zip(paths,raw):
        digest=hashlib.sha256(b).hexdigest()
        e=json.loads(read_bounded(p/'ebs-replay.json',16<<10));d=json.loads(read_bounded(p/'display-replay.json',16<<10))
        require(e['core_sha256']==d['core_sha256']==digest and e['actual_linked_ebs'] and e['bad_map_key_then_good_retry']
                and len(e['negative_cases'])==5 and d['writes']==[3072,3072] and len(d['early_refusals'])==23
                and len(d['dispatch_refusals'])==5,'missing per-PE proof')
        evidence.append(digest)
    return dict(**out,pe_sha256=evidence,host_only=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('tag');p.add_argument('--compare',metavar='OTHER_TAG');a=p.parse_args()
    os.umask(0o077);print(json.dumps(compare(a.tag,a.compare) if a.compare else run(a.tag),indent=2))
