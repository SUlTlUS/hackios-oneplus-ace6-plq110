"""Run the packaged OS parent from its actual PE entry through EFI StartImage."""
import argparse
import hashlib
import json
import os
import re
import struct
from uuid import UUID
from unicorn import UC_HOOK_CODE
from unicorn import arm64_const as ar
import os_progress as g
from os_progress_replay import Frame,GOP,ST,BS,RET,STACK
from hardware import read_bounded
from layout import require

def run(tag,case="normal"):
    require(case in ("normal","bad-child","load-error","occupied-high-window"),"unknown replay case")
    p=g.package(tag);m=p.inspect(tag);v,_,_,_=p.dispatch()
    _,modules=p.cp.unpack(v,read_bounded(p.ids(tag)[3]/p.FD,4<<20)[:p.cp.package.MAILBOX])
    pe=v.only_section(modules[v.DIAG][1],16);child=v.only_section(modules[v.EARLY_LOADER][1],25)
    out=p.launcher_output(tag)
    require(pe==read_bounded(out/"OsLauncher.efi",256<<10),"wrong packaged parent in PE entry check")
    mp=read_bounded(out/"OsLauncher.map",256<<10).decode()
    sy={x[2]:int(x[1],16) for l in mp.splitlines() if (x:=re.fullmatch(r"([a-fA-F0-9]{8}) +0{8} +0 +([A-Za-z_][A-Za-z_.0-9$]*)",l))}
    ops=p.cp.driver_ops(out/"OsLauncher.efi")
    f=Frame(pe,sy,ops);u=f.u
    ds,rt,cfg,fh,paren,fv,pl,cl,loaded=0x210000,0x211000,0x212000,0x213000,0x214000,0x215000,0x216000,0x217000,0x218000
    candidates,low,raw,box=0x400000,0xc0000000,0xa9000000,0xa73ff000;base=0x21b000
    u.mem_map(candidates,0x10000);u.mem_write(candidates,child)
    if case=="bad-child":u.mem_write(candidates+511,bytes([child[511]^1]))
    carrier=read_bounded(p.PAIR/"os-stage0.xnup",26<<20);size=(len(carrier)+4095)&~4095
    u.mem_map(low,size);u.mem_map(raw,size);u.mem_write(raw,carrier)
    u.mem_map(box,4096);u.mem_write(box,struct.pack("<8sQQ",b"AC6TAIL1",raw,len(carrier)))
    f.q(ST+0x58,rt);f.q(ST+0x68,1);f.q(ST+0x70,cfg)
    u.mem_write(cfg,UUID("05ad34ba-6f02-4214-952e-4da0398e2bb9").bytes_le);f.q(cfg+16,ds);f.q(pl+24,fh)
    services=[]; marks=[]; claims=[];started=[]
    def mark(mu,pc,sz,_):marks.append(mu.reg_read(ar.UC_ARM64_REG_X0))
    u.hook_add(UC_HOOK_CODE,mark,begin=sy["OsMark"],end=sy["OsMark"])
    for a,op,arg in ops:
        if op=="mrs" and a<sy["OsGopGeometry"]:
            dest,k=arg.split(", ");r={"MIDR_EL1":0x514f0014,"MPIDR_EL1":0x80000000,"CurrentEL":4}
            require(k in r,"unexpected launcher register")
            def simulate(mu,pc,sz,_,dest=dest,vv=r[k]):
                mu.reg_write(getattr(ar,"UC_ARM64_REG_"+dest.upper()),vv);mu.reg_write(ar.UC_ARM64_REG_PC,pc+4)
            u.hook_add(UC_HOOK_CODE,simulate,begin=a,end=a)
    pointers=[(BS,0x140,'LocateProtocol'),(BS,0x98,'HandleProtocol'),(BS,0x38,'GetMemoryMap'),(BS,0x28,'AllocatePages'),
              (BS,0xc8,'LoadImage'),(BS,0x48,'FreePool'),(BS,0xd0,'StartImage'),(ds,0x38,'GetGcdDescriptor'),
              (ds,0x18,'AddGcdMemory'),(fv,0x18,'ReadSection')]
    for i,(table,off,kind) in enumerate(pointers):
        fun=base+i*16;f.q(table+off,fun)
        def call(mu,pc,sz,_,kind=kind):
            x=[mu.reg_read(getattr(ar,"UC_ARM64_REG_X"+str(i))) for i in range(8)]
            services.append(kind);res=0
            if kind=='LocateProtocol':
                require(x[0]==sy["gEfiGraphicsOutputProtocolGuid"],"unexpected located protocol");f.q(x[2],GOP)
            elif kind=='HandleProtocol':
                matches={(paren,sy['gEfiLoadedImageProtocolGuid']):pl,(fh,sy['gEfiFirmwareVolume2ProtocolGuid']):fv,
                         (cl,sy['gEfiLoadedImageProtocolGuid']):loaded}
                require(tuple(x[:2]) in matches,"unexpected protocol/handle");f.q(x[2],matches[tuple(x[:2])])
            elif kind=='ReadSection':
                require(x[0]==fv and bytes(mu.mem_read(x[1],16))==v.EARLY_LOADER.bytes_le and x[2:4]==[25,0],"wrong child from FV")
                f.q(x[4],candidates);f.q(x[5],len(child));f.w(x[6],0)
            elif kind=='GetMemoryMap':
                require(f.val(x[0])>=48,"EFI map buffer too short");f.q(x[0],48)
                mu.mem_write(x[1],struct.pack('<IIQQQQQ',0,0,raw,0,size//4096,0,0));f.q(x[2],100);f.q(x[3],48);f.w(x[4],1)
            elif kind=='AllocatePages':
                target=f.val(x[3]);require(x[0]==2 and x[1]==2 and (target,x[2]) in ((low,0x4000),(0x900000000,0x180000)),"wrong allocation");claims.append((target,x[2]))
            elif kind=='LoadImage':
                require(x[:5]==[0,paren,0,candidates,len(child)] and bytes(mu.mem_read(x[3],x[4]))==child,"wrong staged child load");f.q(x[5],cl)
                if case=="load-error":res=(1<<63)|9
            elif kind=='FreePool':
                require(x[0]==candidates,"wrong freed buffer")
            elif kind=='GetGcdDescriptor':
                require(x[0]==0x900000000,"unexpected GCD query");mu.mem_write(x[1],struct.pack("<QQQQI4xQQ",0x900000000,6<<30,0,0,2 if case=="occupied-high-window" else 0,0,0))
            elif kind=='AddGcdMemory':
                require(x[:4]==[2,0x900000000,6<<30,15],"unreviewed GCD claim")
            elif kind=='StartImage':
                require(x[:3]==[cl,0,0] and f.val(loaded+48,4)==64 and marks==list(range(1,8)),"incomplete parent path")
                opts=bytes(mu.mem_read(f.val(loaded+56),64));gmagic,ver,sizeopt,pa,n,reservation,selector,console,resv=struct.unpack('<QII6Q',opts)
                require((gmagic,ver,sizeopt,pa,n,reservation,selector,console,resv)==
                        (0x3530444c534f3641,5,64,low,len(carrier),64<<20,p.SELECT,sy['OsNote'],0) and len(claims)==2,"wrong passed options")
                require(hashlib.sha256(mu.mem_read(low,len(carrier))).hexdigest()==p.CARRIER,"allocated low copy differs")
                started.append(1);mu.emu_stop();return
            mu.reg_write(ar.UC_ARM64_REG_X0,res);mu.reg_write(ar.UC_ARM64_REG_PC,mu.reg_read(ar.UC_ARM64_REG_LR))
        u.hook_add(UC_HOOK_CODE,call,begin=fun,end=fun)
    u.reg_write(ar.UC_ARM64_REG_X0,paren);u.reg_write(ar.UC_ARM64_REG_X1,ST);u.reg_write(ar.UC_ARM64_REG_SP,STACK);u.reg_write(ar.UC_ARM64_REG_LR,RET)
    # No firmware hashing or carrier parsing function is hooked. Limit the
    # duration of the roughly 75 MiB of SHA/copy work in case of a bad target.
    u.emu_start(sy['_ModuleEntryPoint'],RET,timeout=90000000)
    if case!="normal":
        stage,status,marks_want={"bad-child":(2,(1<<63)|33,[1]),"load-error":(6,(1<<63)|9,[1,2,3,4]),
                                 "occupied-high-window":(10,(1<<63)|3,[1,2,3,4,5])}[case]
        require(not started and f.resets==[(stage,status)] and marks==marks_want,"wrong diagnostic rejection "+case)
        err=bytes((20,90,250,0));f.line("ERR "+f"{stage:02X}",0,err);hexstatus=f"{status:016X}"
        f.line(hexstatus[:8],1,err);f.line(hexstatus[8:],2,err)
        return dict(image_sha256=m["sha256"]["image"],case=case,actual_parent_from_pe_entry=True,pre_ebs_stage=stage,
                    rendered_efi_status=hexstatus,stages_before_failure=marks,sole_action_after_hold="PSCI_SYSTEM_RESET",startimage_called=False)
    require(started==[1] and not f.resets,"unreached StartImage, last calls "+str(services[-4:])+" stages "+str(marks))
    return dict(image_sha256=m["sha256"]["image"],actual_parent_from_pe_entry_to_startimage=True,
                emulated_uefi_services=services,real_software_hashes_and_memory_copies=True,
                real_abi5_load_options=True,real_stage_order=marks,actual_gop_calls=len(f.calls),
                two_expected_efi_loader_data_claims=True,entered_child=False,physical_userland_proof=False)

if __name__=="__main__":
    os.umask(0o077);os.environ["PATH"]=str(g.old.D/"mac-tools/bin")+os.pathsep+os.environ["PATH"]
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("--tag",required=True);a.add_argument("--negative",action="store_true")
    args=a.parse_args();print(json.dumps([run(args.tag,c) for c in ("bad-child","load-error","occupied-high-window")] if args.negative else run(args.tag),indent=2))
