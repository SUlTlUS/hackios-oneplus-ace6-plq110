"""Run the final launcher's GOP code against an instrumented UEFI graphics protocol."""
import argparse
import json
import os
import re
import struct

import pefile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as ar
import os_progress as g
from hardware import read_bounded
from layout import require

GOP=0x202000;MODE=0x203000;INFO=0x204000;BLT=0x205000;RET=0x206000
ST=0x207000;BS=0x208000;STACK=0x23f000
# The glyph rows used by the independent screenshot reader.
FONT=("0e11131519110e","040c040404040e","0e11010204081f","1e01010e01011e","02060a121f0202",
      "1f10101e01011e","0e10101e11110e","1f010204080808","0e11110e11110e","0e11110f01010e",
      "0e11111f111111","1e11111e11111e","0e11101010110e","1e11111111111e","1f10101e10101f",
      "1f10101e101010","0e04040404040e","1e11111e141211","00000000000000")
ALI="0123456789ABCDEFIR "

class Frame:
    def __init__(self,drv,sy,ops):
        self.u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u=self.u;self.s=sy
        pe=pefile.PE(data=drv);require(pe.OPTIONAL_HEADER.ImageBase==0,"unexpected image base")
        u.mem_map(0x1000,pe.OPTIONAL_HEADER.SizeOfImage-0x1000)
        for sec in pe.sections:u.mem_write(sec.VirtualAddress,sec.get_data())
        u.mem_map(0x200000,0x40000)
        self.q(GOP+16,BLT);self.q(GOP+24,MODE);self.q(MODE+8,INFO);self.q(MODE+24,0xfc800000);self.q(MODE+32,5088*2800)
        self.w(INFO+4,1272);self.w(INFO+8,2800);self.w(INFO+32,1272)
        self.q(self.s['OsGop'],GOP);self.q(self.s['gST'],ST);self.q(self.s['gBS'],BS);self.q(ST+0x60,BS)
        self.calls=[];self.rects=[];self.counter=0;self.resets=[];self.bad_blt=False
        u.hook_add(UC_HOOK_CODE,self.blt,begin=BLT,end=BLT)
        a=sy["OsNormalReset"];end=min(v for v in sy.values() if v>a)
        for loc,op,args in ops:
            if loc<a or loc>=end:continue
            if op=="smc":
                u.hook_add(UC_HOOK_CODE,self.smc,begin=loc,end=loc)
            elif op=="mrs":
                dest,what=args.split(", ");require(what in ("CNTVCT_EL0","CNTFRQ_EL0"),"unreviewed error hold register")
                def time_read(mu,addr,_sz,_arg,dest=dest,what=what):
                    if what=="CNTVCT_EL0":self.counter+=19200000*5
                    mu.reg_write(getattr(ar,"UC_ARM64_REG_"+dest.upper()),19200000 if what=="CNTFRQ_EL0" else self.counter)
                    mu.reg_write(ar.UC_ARM64_REG_PC,addr+4)
                u.hook_add(UC_HOOK_CODE,time_read,begin=loc,end=loc)
    def w(self,a,v):self.u.mem_write(a,struct.pack("<I",v))
    def q(self,a,v):self.u.mem_write(a,struct.pack("<Q",v))
    def val(self,a,n=8):return int.from_bytes(self.u.mem_read(a,n),"little")
    def pixel(self,x,y):
        for xx,yy,w,h,col in reversed(self.rects):
            if xx<=x<xx+w and yy<=y<yy+h:return col
        return None
    def smc(self,u,a,z,_):
        require(u.reg_read(ar.UC_ARM64_REG_X0)==0x84000009,"incorrect platform reset FID")
        self.resets.append((self.val(self.s['LastStage']),self.val(self.s['LastStatus'])));u.emu_stop()
    def blt(self,u,a,z,_):
        xs=[u.reg_read(getattr(ar,"UC_ARM64_REG_X"+str(i))) for i in range(8)]
        gp,buf,op,sx,sy,dx,dy,w=xs;sp=u.reg_read(ar.UC_ARM64_REG_SP);h=self.val(sp);delta=self.val(sp+8)
        require(gp==GOP and not self.val(self.s['OsGopSealed'],1),"invalid GOP instance or post-EBS call")
        require(op in (0,1),"unsupported Blt operation");self.calls.append(op)
        if op==0:
            require(sx==sy==delta==0 and w and h and dx+w<=1272 and dy+h<=2800,"out-of-bounds GOP fill")
            self.rects.append((dx,dy,w,h,bytes(u.mem_read(buf,4))))
        else:
            require(w==h==1 and dx==dy==0 and sx<1272 and sy<2800 and delta==4,"out-of-bounds GOP read")
            rgba=self.pixel(sx,sy);require(rgba is not None,"read out of drawn area");u.mem_write(buf,rgba)
        u.reg_write(ar.UC_ARM64_REG_X0,(1<<63)|7 if self.bad_blt else 0);u.reg_write(ar.UC_ARM64_REG_PC,u.reg_read(ar.UC_ARM64_REG_LR))
    def call(self,name,*args,reset=False):
        u=self.u;u.reg_write(ar.UC_ARM64_REG_SP,STACK);u.reg_write(ar.UC_ARM64_REG_LR,RET)
        for i,v in enumerate(args):u.reg_write(getattr(ar,"UC_ARM64_REG_X"+str(i)),v)
        u.emu_start(self.s[name],RET,count=2500000)
        require(bool(self.resets) if reset else u.reg_read(ar.UC_ARM64_REG_PC)==RET,"linked function did not return normally")
        return u.reg_read(ar.UC_ARM64_REG_X0)
    def line(self,text,row,ink):
        for i,c in enumerate(text):
            bits=bytes.fromhex(FONT[ALI.index(c)])
            for y,b in enumerate(bits):
                for x in range(5):
                    rgb=self.pixel(132+(6*i+x)*18+9,650+(row*9+y)*18+9)
                    require(rgb==(ink if b&(1<<(4-x)) else bytes((18,14,12,0))),"rendered glyph differs from independent raster")
    def chars(self,text):
        for ch in text:self.call("OsNote",ord(ch))

def audit(tag):
    proof=g.run(tag);p=g.package(tag);v,_,_,_=p.dispatch()
    _,mods=p.cp.unpack(v,read_bounded(p.ids(tag)[3]/p.FD,4<<20)[:p.cp.package.MAILBOX])
    raw=v.only_section(mods[v.DIAG][1],16);q=p.launcher_output(tag)
    require(raw==read_bounded(q/"OsLauncher.efi",256<<10),"packed GOP launcher differs")
    smap=read_bounded(q/"OsLauncher.map",128<<10).decode()
    sy={x[2]:int(x[1],16) for l in smap.splitlines() if (x:=re.fullmatch(r"([a-fA-F0-9]{8}) +0{8} +0 +([A-Za-z_][A-Za-z_.0-9$]*)",l))}
    ops=p.cp.driver_ops(q/"OsLauncher.efi")
    at=[op[0] for i,op in enumerate(ops) if i and op[1:]==("blr","x8") and ops[i-1][1:]==("ldr","x8, [x8, #0xd0]")]
    require(len(at)==1,"wrong count of StartImage instructions")
    basic=lambda:Frame(raw,sy,ops);m=basic()
    normal=bytes((210,230,100,0));error=bytes((20,90,250,0))
    count={}
    for n in range(1,8):
        old=len(m.calls);m.call("OsMark",n);m.line("EFI "+f"{n:02X}",0,normal)
        require(m.calls[old:].count(1)==2,"missing ink/background readback");count[str(n)]=len(m.calls)-old
    ready="PLQ110 OS run "+g.fresh_profile(tag)["public_run_id"]+" preparing ExitBootServices."
    old=len(m.calls)
    m.chars("X"+ready+"\n"+ready[:-1]+"\n")
    require(len(m.calls)==old and not m.val(sy["OsGopSealed"],1),"false preparation marker accepted")
    m.chars(ready+"\r\n")
    require(m.val(sy["OsGopSealed"],1)==1 and m.val(sy["OsGop"])==0,"GOP access did not close before final GetMemoryMap")
    m.line("EFI 08",0,normal);old=len(m.calls);m.chars(ready+"\n");m.call("OsMark",8)
    m.call("OsNormalReset",11,(1<<63)|2,reset=True)
    require(len(m.calls)==old and m.resets==[(11,(1<<63)|2)],"sealed fallback accessed EFI")
    m=basic();m.w(INFO+4,1271);m.call("OsMark",1);require(not m.calls,"unexpected unsupported panel output")
    m=basic();m.bad_blt=True;m.call("OsMark",1);require(len(m.calls)==1,"failed GOP fill was incorrectly accepted")
    samples=[]
    for n in range(12):
        m=basic();m.q(sy["OsStage"],7)
        s=(1<<63)|2 if n==11 else 0x80000000ab00cd0f+n
        m.call("OsNormalReset",n,s,reset=True)
        require(m.resets==[(n,s)] and m.counter>=19200000*20 and m.calls.count(1)==2,"incomplete bounded reset proof")
        m.line("ERR "+f"{n:02X}",0,error);t=f"{s:016X}";m.line(t[:8],1,error);m.line(t[8:],2,error);samples.append(n)
    m=basic();m.q(sy["OsStage"],7);m.call("OsNormalReset",11,0,reset=True)
    require(not m.calls and m.resets==[(11,0)],"unexpected child success used EFI")
    return dict(image_sha256=proof["sha256"]["image"],driver_sha256=proof["sha256"]["driver"],child_sha256=proof["sha256"]["child"],
                actual_packaged_driver=True,observed_stages=list(range(1,9)),pre_exit_error_stages=samples,
                display_geometry=[1272,2800,1272],gop_readback_pixels_per_draw=2,wrong_geometry_or_blt_failure_refused=True,
                glyphs_checked_against_independent_reader=True,complete_status_width_bits=64,early_error_hold_seconds=20,
                forged_and_truncated_child_lines_rejected=True,sealed_before_final_map=True,after_seal_gop_calls=0,
                unchecked_child_success_gop_calls=0,only_fallback_fid="PSCI_SYSTEM_RESET",userland_proven=False,device_submissions=0)

if __name__=="__main__":
    os.umask(0o077);os.environ["PATH"]=str(g.old.D/"mac-tools/bin")+os.pathsep+os.environ["PATH"]
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument("--tag",required=True)
    print(json.dumps(audit(cli.parse_args().tag),indent=2))
