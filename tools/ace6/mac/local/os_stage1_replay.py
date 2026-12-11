"""Run the isolated linked DXE core's EFI exit path with a synthetic board and memory map."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import zlib
from collections import deque

import pefile
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as reg
import os_stage1 as st
from layout import require
from hardware import read_bounded

SCR=0x300000
ST=SCR+0x1000
CP=SCR+0x2100
CB=SCR+0x3000
STOP=SCR+0x4000
STACK=SCR+0x17000
MMIO=0x16080000
SGI=MMIO+0x10000
ERROR=1<<63

class Core:
    def __init__(self,path,symbol_map):
        raw=read_bounded(path,512<<10);m=read_bounded(symbol_map,1<<20).decode()
        self.sym={x[2]:int(x[1],16) for l in m.splitlines() if (x:=re.fullmatch(r"([a-fA-F0-9]{8}) +0{8} +0 +([A-Za-z_][A-Za-z_.0-9$]*)",l))}
        self.ops={}
        a=self.sym["CoreExitBootServices"];b=self.sym["OsMappedIo"]
        b=min(v for v in self.sym.values() if v>b)
        out=subprocess.check_output(["/usr/bin/xcrun","llvm-objdump","-d","--no-show-raw-insn",
                                    f"--start-address={a}",f"--stop-address={b}",str(path)],text=True)
        for l in out.splitlines():
            if x:=re.match(r"^\s*([0-9a-f]+):\s+(mrs|msr|at)\s+([^/]+)",l):
                self.ops[int(x[1],16)]=(x[2],x[3].strip().split(", "))
        writes=[args[0].upper() for op,args in self.ops.values() if op=="msr"]
        require(sorted(writes)==sorted(["CNTV_CTL_EL0","CNTV_CTL_EL0","DAIFSET","PAR_EL1"]),
                "unexpected core system register write")
        pe=pefile.PE(data=raw)
        require(pe.OPTIONAL_HEADER.ImageBase==0 and pe.FILE_HEADER.Machine==0xaa64,"unexpected PE base or machine")
        self.uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        u=self.uc;u.mem_map(0x1000,pe.OPTIONAL_HEADER.SizeOfImage-0x1000)
        for sect in pe.sections:
            r=sect.get_data();u.mem_write(sect.VirtualAddress,r)
        u.mem_map(SCR,0x18000);u.mem_map(MMIO,0x20000)
        self.sys={"CURRENTEL":4,"MPIDR_EL1":0x80000000,"DAIF":0x2c0,"ICC_SRE_EL1":7,"CNTFRQ_EL0":19200000,
                  "ICC_IGRPEN1_EL1":0,"ICC_RPR_EL1":255,"ICC_AP1R0_EL1":0,"CNTV_CTL_EL0":5,
                  "CNTV_CVAL_EL0":0x102030405060,"CNTVCT_EL0":0x102030405260,"PAR_EL1":0x12345000}
        self.trace=deque(maxlen=8);self.events=[];self.writes=[];self.cval=self.sys["CNTV_CVAL_EL0"]
        self.visits={};self.prefill()
        self.guids={self.sym[g]:t for g,t in (("gEfiEventBeforeExitBootServicesGuid","before"),
                   ("gEventExitBootServicesFailedGuid","failed"),("gEfiEventExitBootServicesGuid","exit"))}
        u.hook_add(UC_HOOK_CODE,self.step)
        u.hook_add(UC_HOOK_MEM_WRITE,self.deny_mmio,begin=MMIO,end=MMIO+0x1ffff)

    def q(self,a,n): self.uc.mem_write(a,struct.pack("<Q",n))
    def w(self,a,n): self.uc.mem_write(a,struct.pack("<I",n))
    def r(self,a,sz=8):return int.from_bytes(self.uc.mem_read(a,sz),"little")
    def prefill(self):
        u=self.uc
        self.q(MMIO+8,1);self.w(MMIO+0x14,6);self.w(SGI+0x80,1<<27);self.w(SGI+0x200,1<<27)
        self.q(self.sym["gCpu"],CP);self.q(self.sym["gDxeCoreST"],ST);self.q(self.sym["gBS"],self.sym["mBootServices"])
        require(self.r(self.sym["gRuntime"])==self.sym["gRuntimeTemplate"],"unexpected runtime template relocation")
        require(self.r(self.sym["mBootServices"]+0x158)==self.sym["OsBootCalculateCrc32"],"no real initial CRC method")
        for idx in (1,2):self.q(CP+idx*8,CB+0x10*idx)
        u.mem_write(CB+0x10,bytes.fromhex("000080d2c0035fd6"))
        u.mem_write(CB+0x20,bytes.fromhex("000080d2c0035fd6"))
        self.q(ST,0x5453595320494249);self.w(ST+8,0x20064);self.w(ST+12,0x78);self.q(ST+0x60,self.sym["mBootServices"])
        for x in range(0x28,0x58,8):self.q(ST+x,x+0x100000)
        self.q(self.sym["mMemoryMapKey"],412)
        # Core's original linked-list traversal accesses an actual MMIO GCD descriptor
        # and checks the bounds and alignment of an EFI runtime-data memory descriptor.
        for sym,obj,sig in (("mGcdMemorySpaceMap",SCR+0x7100,0x6d646367),("gMemoryMap",SCR+0x7200,0x70616d6d)):
            lst=self.sym[sym];self.q(lst,obj+8);self.q(lst+8,obj+8);self.q(obj,sig);self.q(obj+8,lst);self.q(obj+16,lst)
        g=SCR+0x7100;self.q(g+0x18,0x16000000);self.q(g+0x20,0x1bffffff);self.w(g+0x38,3)
        e=SCR+0x7200;self.w(e+0x1c,6);self.q(e+0x20,0x900000000);self.q(e+0x28,0x90000ffff)

    def deny_mmio(self,*_):
        raise ValueError("linked DXE core wrote a GIC register")
    def step(self,u,pc,size,_):
        self.trace.append(hex(pc))
        if pc==STOP:u.emu_stop();return
        if pc==self.sym["CoreNotifySignalList"]:self.events.append(self.guids[u.reg_read(reg.UC_ARM64_REG_X0)])
        if pc==self.sym["CpuDeadLoop"]:raise ValueError("post-commit fatal guard")
        for n in ("CoreGetMemorySpaceDescriptor","CoreSearchGcdMapEntry","CoreAcquireMemoryLock",
                  "CoreReleaseMemoryLock","OsBootCalculateCrc32","CalculateEfiHdrCrc"):
            if pc==self.sym.get(n):self.visits[n]=self.visits.get(n,0)+1
        if pc not in self.ops:return
        op,args=self.ops[pc]
        def x(v):return getattr(reg,"UC_ARM64_REG_"+v.upper())
        if op=="mrs":
            u.reg_write(x(args[0]),self.sys[args[1].upper()])
        elif op=="at":
            require(args[0].lower()=="s1e1r","unexpected translation");self.sys["PAR_EL1"]=u.reg_read(x(args[1]))
        else:
            k=args[0].upper()
            if k=="DAIFSET":
                require(args[1] in ("#0x3","#3"),"unsupported interrupt mask");self.sys["DAIF"]|=0xc0
            else:
                v=u.reg_read(x(args[1]))
                if k=="CNTV_CTL_EL0": v=(v&3)|(4 if v&1 else 0);self.writes.append(v&3)
                self.sys[k]=v
        u.reg_write(reg.UC_ARM64_REG_PC,pc+4)

    def call(self,name,*args):
        u=self.uc
        for i,v in enumerate(args):u.reg_write(getattr(reg,"UC_ARM64_REG_X"+str(i)),v)
        u.reg_write(reg.UC_ARM64_REG_SP,STACK);u.reg_write(reg.UC_ARM64_REG_LR,STOP)
        try:u.emu_start(self.sym[name],STOP+4,count=300000)
        except (UcError,ValueError,KeyError) as exc:raise ValueError(f"PE replay {name} at {list(self.trace)}: {exc}") from exc
        require(u.reg_read(reg.UC_ARM64_REG_PC)==STOP,"linked core did not return")
        return u.reg_read(reg.UC_ARM64_REG_X0)

def run(tag):
    require(re.fullmatch(r"osc[a-z0-9]{1,12}",tag) is not None,"wrong isolated OS core tag")
    out=st.BASE/"mac-build"/("os-core-"+tag)
    binary=out/"DxeCore.efi"
    native=st.MU/"Build"/("PLQ110OsCore_"+tag)/"DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsDxe/DxeMain/OUTPUT"
    require(st.sha(binary)==st.sha(native/"DxeCore.efi")==json.loads(read_bounded(out/"manifest.json",8192))["output_sha256"],
            "wrong linked core artifact")
    base=lambda:Core(binary,native/"DxeCore.map")
    v=base();src=SCR+0x6000;dst=src+128
    v.uc.mem_write(src,b"123456789");require(v.call("OsBootCalculateCrc32",src,9,dst)==0 and v.r(dst,4)==0xcbf43926,"CRC mismatch")
    require(v.call("OsBootCalculateCrc32",0,9,dst)==ERROR+2 and v.call("OsBootCalculateCrc32",src,0,dst)==ERROR+2,"CRC negative failure")
    require(v.call("CoreExitBootServices",1,411)==ERROR+2 and v.events==["before","failed"] and v.writes==[2,1]
            and v.sys["CNTV_CTL_EL0"]==5 and v.r(v.sym["gBS"])!=0 and v.r(v.sym["gMemoryMapTerminated"],1)==0,
            "bad key did not restore original timer and firmware")
    require(v.call("CoreExitBootServices",1,412)==0 and v.events==["before","failed","exit"] and v.writes==[2,1,2],
            "good-key retry did not return real success")
    require(v.sys["CNTV_CTL_EL0"]==2 and v.sys["CNTV_CVAL_EL0"]==v.cval and v.sys["PAR_EL1"]==0x12345000 and
            v.sys["DAIF"]&0xc0==0xc0 and v.r(v.sym["gMemoryMapTerminated"],1)==1 and
            v.r(v.sym["gRuntimeTemplate"]+0x49,1)==1 and v.r(v.sym["gBS"])==0 and
            bytes(v.uc.mem_read(v.sym["mBootServices"],0x178))==bytes(0x178),"real core exit state mismatch")
    header=bytearray(v.uc.mem_read(ST,0x78));crc=v.r(ST+16,4)
    header[16:20]=bytes(4);require(crc==zlib.crc32(header) and all(v.r(ST+x)==0 for x in (0x28,0x30,0x38,0x40,0x48,0x50,0x60)),
                                  "real system table/CRC mismatch")
    for n in ("CoreGetMemorySpaceDescriptor","CoreSearchGcdMapEntry","CoreAcquireMemoryLock","CoreReleaseMemoryLock",
              "OsBootCalculateCrc32","CalculateEfiHdrCrc"):
        require(v.visits.get(n,0)>0,"expected real core function "+n)
    for case in ("ppi-active","gcd-type","runtime-alignment","bad-cpu","live-deadline"):
        x=base()
        if case=="ppi-active":x.w(SGI+0x300,1<<27)
        elif case=="gcd-type":x.w(SCR+0x7100+0x38,2)
        elif case=="runtime-alignment":x.q(SCR+0x7200+0x20,0x900000010)
        elif case=="bad-cpu":x.sys["MPIDR_EL1"]|=1
        elif case=="live-deadline":x.sys["CNTV_CVAL_EL0"]=x.sys["CNTVCT_EL0"]+1
        res=x.call("CoreExitBootServices",1,412)
        require(res==ERROR+(2 if case=="runtime-alignment" else 3) and x.events==["before","failed"] and
                x.sys["CNTV_CTL_EL0"]==5 and x.r(x.sym["gBS"])!=0 and x.r(x.sym["gMemoryMapTerminated"],1)==0,
                "unexpected rejection "+case)
    return dict(core_sha256=st.sha(binary),hardware_access=False,actual_linked_ebs=True,
                emulated_inputs=["boot-CPU architectural registers and translations","redistributor MMIO reads",
                                 "CPU protocol methods","one GCD MMIO descriptor","one EFI runtime-data descriptor",
                                 "empty DXE event listener queue"],linked_calls=v.visits,
                real_core_event_groups=v.events,virtual_control_writable_bits=v.writes,deadline_unchanged=True,
                original_par_restored=True,gic_writes=0,system_table_crc32=f"{crc:08x}",known_crc32="cbf43926",
                bad_map_key_then_good_retry=True,negative_cases=["active PPI27","wrong GCD type","unaligned runtime entry","other CPU","unexpired owned-elsewhere timer"],
                full_dxe_dispatch_emulated=False,device_submission=False)

if __name__=="__main__":
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--tag",required=True)
    args=p.parse_args();r=run(args.tag);print(json.dumps(r,indent=2))
