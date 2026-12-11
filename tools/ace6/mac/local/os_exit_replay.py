"""Run the real child's final map and exit calls against the real linked Core and CPU shadow methods."""
import argparse,functools,hashlib,json,os,re,struct,subprocess,tempfile
from pathlib import Path
import pefile
from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as rg
from os_stage1_replay import Core,SCR,STOP,STACK,SGI,ERROR,ST
from os_core_display_replay import instructions,FB
import os_exit_trace as build
import os_package as pkg
from hardware import read_bounded
from layout import require

CBASE=0x1200000
PBASE=0x1800000
TILES=tuple(FB+(48+y)*5088+4*(944+x) for y in range(40) for x in range(128))
PAGES={p&~4095 for p in TILES}
ROWS=((6,0xa7601000,0xa7602000),(6,0xa7605000,0xa760d000),(2,0xc0000000,0xc4000000),(2,0x900000000,0xa80000000))
def sha(raw):return hashlib.sha256(raw).hexdigest()
def x(register):return getattr(rg,'UC_ARM64_REG_'+register.upper())
def core_symbols(path):
    return {m[2]:int(m[1],16) for l in read_bounded(path,1<<20).decode().splitlines()
            if (m:=re.fullmatch(r'([a-fA-F0-9]{8}) +0{8} +0 +([A-Za-z_][A-Za-z_.0-9$]*)',l))}
def child_symbols(path):
    return {v[1]:int(v[2],16) for l in read_bounded(path,128<<10).decode().splitlines()
            if (v:=l.split()) and len(v)>=4 and re.match(r'^[0-9a-f]{4}:[0-9a-f]{8}$',v[0]) and re.fullmatch('[0-9a-fA-F]{16}',v[2])}
@functools.lru_cache(None)
def cpu_image():
    v,_,_,_=pkg.dispatch()
    fd=read_bounded(build.st.BASE/'os-image-osgopd/stage1-os.fd',4<<20)
    _,members=pkg.cp.unpack(v,fd[:pkg.cp.package.MAILBOX]);raw=v.only_section(members[v.CPU][1],16)
    require(sha(raw)=='8fa6d6cb6b825b8a006c368dc6185d76b54f2242ab1a229fa14441c5e146e202','different CPU driver in tested FD')
    d=build.st.MU/'Build/ace6UsbLog_rooted20b/DEBUG_CLANGPDB/AARCH64/ArmPkg/Drivers/CpuDxe/CpuDxe/OUTPUT'
    target=pefile.PE(data=raw);reference=pefile.PE(data=read_bounded(d/'ArmCpuDxe.efi',512<<10));sym=core_symbols(d/'ArmCpuDxe.map')
    for s,r in zip(target.sections,reference.sections):
        if s.Name.strip(bytes(1)) in (b'.text',b'.data',b'.reloc'):
            require(s.get_data()==r.get_data() and s.VirtualAddress==r.VirtualAddress,'CPU map does not describe real PE code/data')
    return raw,sym
def load_pe(u,raw,where):
    pe=pefile.PE(data=raw);pe.relocate_image(where)
    u.mem_map(where,pe.OPTIONAL_HEADER.SizeOfImage)
    u.mem_write(where,pe.get_memory_mapped_image());return pe
def ops(raw,path,sym,n,base=0):
    begin=sym[n];end=min([v for v in sym.values() if v>begin]+[begin+512])
    # Some CLANGPDB map symbol groups omit the next function. Pin to the PE's returned disassembly range.
    return {a+base:v for a,v in instructions(path,begin,end).items()}
class Pair(Core):
    def __init__(self,tag,child,case,paint):
        self.extra={};self.watch={};self.exited=False;self.return_site=None;self.edge=[];self.pixels=[];self.step_mode='init'
        self.case=case;self.paint=paint;self.ticks=0;self.methods=[];self.monitor=[];self.hit=[];self.parent_seen=0
        d=build.st.BASE/'mac-build'/('os-core-'+tag)
        n=build.st.MU/'Build'/('PLQ110OsCore_'+tag)/'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsDxe/DxeMain/OUTPUT'
        super().__init__(d/'DxeCore.efi',n/'DxeCore.map')
        self.syms=self.sym.copy();raw=read_bounded(child/'exit-child.efi',256<<10)
        self.c=child_symbols(child/'exit-child.map');load_pe(self.uc,raw,CBASE)
        cpu,ps=cpu_image();load_pe(self.uc,cpu,PBASE);self.ps=ps
        self.cpu= PBASE+ps['mCpu'];self.q(self.sym['gCpu'],self.cpu)
        require(self.r(self.cpu+16)==PBASE+ps['CpuShadowDisableInterrupt'],'unbound live CPU shadow')
        self.sys.update(MIDR_EL1=0x514f0014,SCTLR_EL1=0x3454593d)
        for prg,ss,base,names in [(d/'DxeCore.efi',self.sym,0,('PlxMark','PlxWritable')),
                                    (child/'exit-child.efi',self.c,CBASE,('PlxMark','PlxWritable','PlxHold'))]:
            for name in names:self.extra.update(ops(raw,prg,ss,name,base))
            self.watch[ss['PlxMark']+base]='child' if base else 'core'
        for page in PAGES:self.uc.mem_map(page,4096)
        self.uc.hook_add(UC_HOOK_MEM_WRITE,self.pixel,begin=FB,end=FB+0x2b00000-1)
        for a,size in [(ST,0x78),(self.sym['mBootServices'],0x178),(0xbe360000,65536)]:
            self.uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.protect,begin=a,end=a+size-1)
        self.w(CBASE+self.c['PlxChildAuthorised'],int(paint));self.uc.mem_write(self.sym['mOsCoreDisplayQualified'],bytes([int(paint)]))
        self.rows(ROWS)
        if case in ('low','both'):self.rows([r for r in ROWS if r[1]!=0xc0000000 and not(case=='both' and r[1]==0x900000000)])
        if case=='high':self.rows(ROWS[:-1])
        if case=='ppi':self.w(SGI+0x300,1<<27)
        if case=='core-guard':self.q(self.sym['gTimer'],SCR+0x8400)
        if case=='bad-runtime':self.rows(((6,0xa7601000,0xa7601ff0),)+ROWS[1:])
        self.event=SCR+0xd000;h=self.sym['gEventSignalQueue'];e=self.event
        self.q(h,e+16);self.q(h+8,e+16);self.q(e,0x746e7665);self.w(e+8,0x200);self.q(e+16,h);self.q(e+24,h)
        self.q(e+32,16);self.q(e+40,0);self.uc.mem_write(e+56,bytes.fromhex('4c298d3cc35f5144bb31c4c032295e6c'))
        self.idle_reads=0
        self.uc.hook_add(UC_HOOK_MEM_READ,self.event_read,begin=e+56,end=e+71)
        self.map_calls=self.exit_calls=0;self.stage=0
        self.bs=self.sym['mBootServices']
        require(self.r(self.bs+0x38)==self.sym['CoreGetMemoryMap'] and self.r(self.bs+0xe8)==self.sym['CoreExitBootServices'],'real table is missing native services')
        self.step_mode='run'
    def rows(self,rows):
        h=self.sym['gMemoryMap'];obj=[SCR+0xb000+0x80*i for i in range(len(rows))]
        self.q(h,obj[0]+8);self.q(h+8,obj[-1]+8)
        for i,(t,a,b) in enumerate(rows):
            o=obj[i];self.q(o,0x70616d6d);self.q(o+8,obj[i+1]+8 if i+1<len(obj) else h)
            self.q(o+16,obj[i-1]+8 if i else h);self.w(o+0x1c,t);self.q(o+0x20,a);self.q(o+0x28,b-1)
    def event_read(self,*_):self.idle_reads+=1
    def protect(self,u,access,a,n,val,_):
        if self.exited:self.monitor.append(hex(a))
    def pixel(self,u,access,a,n,val,_):
        require(n==4 and a in RECT_SET,'screen write escaped admitted tile')
        self.pixels.append((a,val&0xffffffff))
    def step(self,u,pc,n,_):
        if self.step_mode!='run':return super().step(u,pc,n,_)
        if pc in self.watch:
            stage=u.reg_read(x('x1'));code=u.reg_read(x('x2'));self.edge.append((self.watch[pc],stage,code))
        if pc==self.sym['CoreGetMemoryMap']:
            require(not self.exited,'map after exit');self.map_calls+=1
        if pc==self.sym['CoreExitBootServices']:
            require(not self.exited,'EBS after exit');self.exit_calls+=1;self.return_site=u.reg_read(x('lr'))
            if self.case=='stale-all' or (self.exit_calls==1 and self.case in ('stale-once','stale-high')):
                self.q(self.sym['mMemoryMapKey'],self.r(self.sym['mMemoryMapKey'])+1)
        if pc==self.return_site:
            if u.reg_read(x('x0'))==0:self.exited=True
            elif self.case=='stale-high':self.rows(ROWS[:-1])
        if pc==self.sym['CpuDeadLoop'] and self.case=='post-mask':self.hit.append('core-fatal');u.emu_stop();return
        for meth in ('CpuShadowDisableInterrupt','CpuShadowEnableInterrupt','CpuShadowGetInterruptState'):
            if pc==PBASE+self.ps[meth]:self.methods.append(meth)
        if pc==self.sym['CoreNotifySignalList']:self.parent_seen+=1
        if pc not in self.extra:return super().step(u,pc,n,_)
        op,args=self.extra[pc]
        if op=='mrs':
            k=args[1].upper();v=self.sys[k]
            if k=='CNTVCT_EL0':v+=self.ticks*12*19200000;self.ticks+=1
            u.reg_write(x(args[0]),v)
        elif op=='msr':
            require(args[0].upper()=='PAR_EL1','screen register write outside PAR')
            self.sys['PAR_EL1']=u.reg_read(x(args[1]))
        else:
            a=u.reg_read(x(args[1]))&~4095;require(args[0].lower()=='s1e1w' and a in PAGES,'screen AT outside tile')
            self.sys['PAR_EL1']=1 if self.case=='bad-screen' and a==TILES[-1]&~4095 else a|(0xbb<<56)
        u.reg_write(x('pc'),pc+4)
    def execute(self):
        u=self.uc
        if self.case=='post-mask':self.q(self.cpu+16,SCR+0xe000);u.mem_write(SCR+0xe000,bytes.fromhex('e00080d20000f0f2c0035fd6'))
        u.reg_write(x('x0'),self.bs);u.reg_write(x('x1'),1);u.reg_write(x('sp'),STACK);u.reg_write(x('lr'),STOP)
        u.emu_start(CBASE+self.c['plq110_release_services'],STOP+4,count=5000000)
        if self.case=='post-mask':
            require(self.hit==['core-fatal'] and not self.exited,'failed IRQ mask fell through committed map');return 3
        require(u.reg_read(x('pc'))==STOP and not self.monitor and self.sys['PAR_EL1']==0x12345000,'child did not return cleanly')
        return u.reg_read(x('x0'))
RECT_SET=set(TILES)
def run(tag,child,expected):
    child=Path(child)
    require(sha(read_bounded(child/'exit-child.efi',256<<10))==expected,'different reviewed child')
    scenarios=[('ok',1,[0x11,0x12,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x30]),
               ('low',0,[0xa2]),('high',0,[0xa3]),('both',0,[0xa4]),('core-guard',2,[0xe0,0xb5]),
               ('ppi',2,[0xe1,0xb5]),('stale-once',1,[0xe2,0x30]),('stale-all',2,[0xe2,0xb6]),
               ('stale-high',2,[0xe2,0xb3]),('bad-runtime',2,[0xe2,0xb6]),('post-mask',3,[0x24,0xef]),
               ('bad-screen',1,[0x26,0x30])]
    ret={}
    for name,want,marks in scenarios:
        v=Pair(tag,child,name,name in ('ok','low','bad-screen'));rv=v.execute();stages=[n for _,n,_ in v.edge]
        require(rv==want and all(n in stages for n in marks) and stages[-1]==marks[-1],'incorrect case '+name+str((rv,stages)))
        if name=='ok':
            require(stages==marks and v.idle_reads and v.exited and not v.monitor and 'CpuShadowDisableInterrupt' in v.methods,
                    'missing real event/CPU/return')
        if name in ('ok','low'):
            require(len(v.pixels)==len(stages)*len(TILES),'draw incomplete')
            for i in range(len(stages)):require(tuple(a for a,_ in v.pixels[i*len(TILES):(i+1)*len(TILES)])==TILES,'partial phase paint')
        else:require(not v.pixels,'unqualified paint')
        ret[name]=dict(child_result=rv,stages=[('%02X'%n,hex(c)) for _,n,c in v.edge],native_map_calls=v.map_calls,
                       native_ebs_calls=v.exit_calls,observed_cpu_shadow_methods=sorted(set(v.methods)),
                       pixels=len(v.pixels),nonmatching_idle_queue_reads=v.idle_reads,postexit_efi_accesses=v.monitor)
    return dict(core_sha256=build.st.sha(build.st.BASE/'mac-build'/('os-core-'+tag)/'DxeCore.efi'),
                child_sha256=expected,cpu_driver_sha256=sha(cpu_image()[0]),cases=ret,
                actual_firmware_service_pointers=True,unknown_real_listener_queue=True,complete_child_boot=False,
                two_runtime_hob_ranges_4k_qualified=True,physical_device_access=False)
if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('tag');p.add_argument('child',type=Path)
    p.add_argument('sha256');a=p.parse_args();print(json.dumps(run(a.tag,a.child,a.sha256),indent=2))
