"""Compare the timer observer actually packed into the FD with its symbolized build."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import struct
import subprocess
import sys

TOOLS=Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:
    sys.path.insert(0,str(TOOLS))
from board import REFERENCE,load_module
from hardware import read_bounded
from package import FD_SIZE,MAILBOX,verify_fd
from profiles import names
from sources import tool

WRITES={
    "VtimerProbe":["CNTV_CTL_EL0","CNTV_CVAL_EL0","CNTV_CTL_EL0","CNTV_CTL_EL0","CNTV_CVAL_EL0","CNTV_CTL_EL0"],
    "VtimerWait":[], "VtimerSample":[], "GicObserve":[], "GicIdentityMapped":["PAR_EL1"],
    "CpuCacheObserve":["CSSELR_EL1"]*3,
}
CALLS={"VtimerProbe":{"VtimerSample","VtimerWait","Line"},"GicObserve":{"GicIdentityMapped","Line"},
       "CpuCacheObserve":{"Line"}}

def require(v,msg):
    if not v: raise ValueError(msg)

def text_section(raw):
    off=struct.unpack_from("<I",raw,60)[0]
    require(raw[:2]==b"MZ" and raw[off:off+6]==b"PE\0\0\x64\xaa","invalid ARM64 PE")
    count=struct.unpack_from("<H",raw,off+6)[0]
    start=off+24+struct.unpack_from("<H",raw,off+20)[0]
    text=[struct.unpack_from("<4I",raw,p+8) for p in range(start,start+40*count,40)
          if raw[p:p+8]==b".text\0\0\0"]
    require(len(text)==1,"missing executable section")
    size,rva,length,at=text[0]
    require(0<size<=length and at+size<=len(raw),"invalid executable range")
    return rva,raw[at:at+size]

def review(base,tag,checkpoint):
    _,build=names(True,True,True,tag)
    path=base/"mu"/"Build"/build/"DEBUG_CLANGPDB"
    sym=path/"AARCH64/ace6Pkg/Diagnostic/Diagnostic/DEBUG"
    dll=sym/"Ace6Diagnostic.dll"
    fd=read_bounded(path/"FV/SILICIUM_UEFI.fd",FD_SIZE)
    efi=read_bounded(base/("xnu26-"+tag)/"ace6-xnu26.efi",2<<20)
    proof=json.loads(read_bounded(base/("usb-log-"+tag)/"manifest.json",65536))
    verify_fd(fd,efi,True,usb_id=proof["usb_log"]["id"],checkpoint=checkpoint,irq_observe=True,virtual_timer=True)
    v=load_module(REFERENCE/"verify-stage1-dispatch.py")
    outer=v.files(fd[:MAILBOX])
    container,=[s for typ,s in outer.values() if typ==0x0b]
    wrap,=[s for typ,_,s in v.sections(container) if typ==2]
    decoder=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=64<<20)
    data=decoder.decompress(wrap[struct.unpack_from("<H",wrap,20)[0]:],max_length=FD_SIZE+1)
    require(decoder.eof and not decoder.unused_data and len(data)<=FD_SIZE,"invalid inner firmware")
    inner=v.files(v.only_section(data,0x17))
    actual=v.only_section(inner[v.DIAG][1],0x10)
    rva,code=text_section(read_bounded(dll,4<<20))
    require(text_section(actual)==(rva,code),"linked code differs from the executing driver")
    syms={}
    for l in read_bounded(sym/"Ace6Diagnostic.map",1<<20).decode().splitlines():
        m=re.fullmatch(r"([0-9a-fA-F]{8}) +0{8} +0 +([A-Za-z_][A-Za-z0-9_.$]*)",l)
        if m and rva<=int(m[1],16)<rva+len(code):
            syms[m[2]]=int(m[1],16)
    records={};disassembly={};byaddr={v:k for k,v in syms.items()}
    for n,expect in WRITES.items():
        a=syms[n];b=min(x for x in [rva+len(code),*syms.values()] if x>a)
        out=subprocess.check_output([tool("llvm-objdump"),"-d","--no-show-raw-insn",
              f"--start-address={a}",f"--stop-address={b}",str(dll)],text=True)
        ops=[(int(m[1],16),m[2],(m[3] or "").split("//")[0].strip()) for l in out.splitlines()
             if (m:=re.match(r"^\s*([0-9a-f]+):\s+([a-z][a-z.0-9]*)\s*(.*)$",l))]
        require([i for i,_,_ in ops]==list(range(a,b,4)),n+" not fully disassembled")
        writes=[arg.split(",")[0] for _,op,arg in ops if op=="msr"]
        calls={byaddr.get(int(arg.split()[0],16)) for _,op,arg in ops if op=="bl"}
        require(writes==expect and calls==CALLS.get(n,set()),n+" changed register writes or call graph")
        require(not any(op in ("blr","br","svc","hvc","smc","dc","ic","tlbi","sys","wfe","sev","sevl")
                        for _,op,_ in ops),n+" contains an unexpected system operation")
        for pc,op,arg in ops:
            if op=="b" or op.startswith("b."):
                require(a<=int(arg.split()[0],16)<b,n+" branches beyond the reviewed function")
        if n=="VtimerProbe":
            sample=syms["VtimerSample"]
            sites=[i for i,(_,op,arg) in enumerate(ops) if op=="bl" and int(arg.split()[0],16)==sample]
            require(len(sites)==5,"not exactly five sample destinations")
            offsets=(0,40,80,120,160)
            for i,offset in zip(sites,offsets):
                # First argument is the base of a local 200-byte sample array.
                # The first call retains x0 across pure reads. Later calls set it
                # immediately after VtimerWait using a callee-saved stack base.
                j=next(j for j in range(i-1,-1,-1) if ops[j][2].split(",")[0] in ("w0","x0"))
                op,arg=ops[j][1:]
                if not offset:
                    require((op,arg)==("add","x0, sp, #0x10") and
                            not any(t=="bl" for _,t,_ in ops[j+1:i]),"initial sample is not local")
                else:
                    m=re.fullmatch(r"x0, (x(?:19|2[0-8])), #(0x[0-9a-f]+)",arg)
                    require(i==j+1 and op=="add" and m and int(m[2],16)==offset,"wrong local sample offset")
                    k=next(k for k in range(j-1,-1,-1) if ops[k][2].split(",")[0] in (m[1],"w"+m[1][1:]))
                    require(ops[k][1:]==("add",m[1]+", sp, #0x10"),"sample base lost its stack origin")
            require(any(op=="sub" and arg=="sp, sp, #0xe0" for _,op,arg in ops),
                    "stack frame too small for the five samples")
        stores=[arg for _,op,arg in ops if op.startswith("st") and "[sp" not in arg and "[x29" not in arg]
        if n=="VtimerSample":
            require(len(stores)==6 and all("[x0" in arg for arg in stores),"sample writes outside destination")
        elif n=="CpuCacheObserve":
            require(stores==["x15, [x10, #-0x8]","x14, [x10]"] and
                    [arg for _,op,arg in ops if op=="add" and arg.startswith("x10,")]==
                    ["x10, sp, #0x10","x10, x10, #0x8","x10, x10, #0x10"],
                    "selector scratch stores are not in the local cache array")
        else:
            require(not stores,n+" writes outside the stack")
        disassembly[n]=[f"{i:08x} {op} {arg}".rstrip() for i,op,arg in ops]
        records[n]=dict(instructions=len(ops),sys_writes=writes,calls=sorted(calls),non_sp_stores=stores)
    return dict(diagnostic_text_matches_fd=True,text_sha256=hashlib.sha256(code).hexdigest(),
                image_sha256=proof["sha256"]["image"],functions=records),disassembly


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base",type=Path,required=True);p.add_argument("--tag",choices=("clockcpu","clockconfig"),required=True)
    a=p.parse_args()
    result,assembly=review(a.base,a.tag,31 if a.tag=="clockconfig" else 10)
    d=a.base/("usb-log-"+a.tag)
    for n,obj in (("observer-code.json",result),("observer-disassembly.json",assembly)):
        with (d/n).open("x") as f: json.dump(obj,f,indent=2);f.write("\n")
    print("Embedded clock observer verified.")
