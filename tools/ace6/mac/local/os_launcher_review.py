"""Audit the final firmware volume and execute the linked OS launcher's integrity and reset paths."""
import argparse
import hashlib
import json
import os
import re
import struct

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as ar
import pefile
import os_package as p
from hardware import read_bounded
from layout import require

def audit(tag):
    out=p.ids(tag)[3];products=p.launcher_output(tag)
    m=json.loads(read_bounded(out/"manifest.json",8192));require(p.inspect(tag)==m,"packaged manifest not reproduced")
    v,_,_,_=p.dispatch(); _,mods=p.cp.unpack(v,read_bounded(out/p.FD,4<<20)[:p.cp.package.MAILBOX])
    blob=v.only_section(mods[v.DIAG][1],16);require(blob==read_bounded(products/"OsLauncher.efi",256<<10),"wrong packed launcher")
    depex=read_bounded(products/"OsLauncher.depex",1024)
    require(depex==v.only_section(mods[v.DIAG][1],0x13),"wrong linked launcher dependency")
    maps=read_bounded(products/"OsLauncher.map",128<<10).decode()
    sym={x[2]:int(x[1],16) for l in maps.splitlines() if (x:=re.fullmatch(r"([a-fA-F0-9]{8}) +0{8} +0 +([A-Za-z_][A-Za-z_.0-9$]*)",l))}
    ops=p.cp.driver_ops(products/"OsLauncher.efi")
    checkpoint=struct.pack("<Q",p.SELECT)
    def slot(off):
        text=f"x8, [x8, #{hex(off)}]"
        return [ops[i][0] for i in range(1,len(ops)) if ops[i][1:] == ("blr","x8") and ops[i-1][1:]==("ldr",text)]
    load,=slot(0xc8);start,=slot(0xd0)
    require(load<start and len(slot(0x28))==2,"missing low/high claims or fixed LoadImage/StartImage")
    reset=sym["OsNormalReset"]
    end=min(x for x in sym.values() if x>reset)
    body=[(a,op,arg) for a,op,arg in ops if reset<=a<end]
    smc,=[a for a,op,arg in body if (op,arg)==("smc","#0")]
    require(ops[0] and all(op not in ("ret","blr","bl") for _,op,_ in body) and
            any(op=="wfe" for _,op,_ in body),"unbounded firmware fallback")
    entry=[(a,op,arg) for a,op,arg in ops if sym["_ModuleEntryPoint"]<=a<sym["DebugPrint"]]
    require(not any(op in ("msr","smc","hvc","at") for _,op,_ in entry),"unexpected launcher hardware write")
    require(p.cp.digest(blob)==m["sha256"]["driver"],"wrong launcher hash")
    pe=pefile.PE(data=blob);require(pe.OPTIONAL_HEADER.ImageBase==0 and pe.FILE_HEADER.Machine==0xaa64,"wrong OS launcher base")
    def machine():
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        u.mem_map(0x1000,pe.OPTIONAL_HEADER.SizeOfImage-0x1000)
        for s in pe.sections:u.mem_write(s.VirtualAddress,s.get_data())
        u.mem_map(0x200000,0x40000);u.reg_write(ar.UC_ARM64_REG_SP,0x23f000);return u
    def r64(u,addr):return int.from_bytes(u.mem_read(addr,8),"little")
    def q(u,addr,num):u.mem_write(addr,struct.pack("<Q",num))
    retaddr=0x201000
    sha_returns=[]
    for correct in (True,False):
        u=machine();src=0x202000;want=0x203000;data=b"PLQ110 OS stage1 digest algorithm"
        digest=bytearray(hashlib.sha256(data).digest());digest[-1]^=not correct
        u.mem_write(src,data);u.mem_write(want,bytes(digest))
        u.reg_write(ar.UC_ARM64_REG_X0,src);u.reg_write(ar.UC_ARM64_REG_X1,len(data));u.reg_write(ar.UC_ARM64_REG_X2,want)
        u.reg_write(ar.UC_ARM64_REG_LR,retaddr);u.emu_start(sym["plq110_sha256_matches"],retaddr,count=200000)
        value=u.reg_read(ar.UC_ARM64_REG_X0)
        require(u.reg_read(ar.UC_ARM64_REG_PC)==retaddr and value==correct,"live launcher SHA mismatch")
        sha_returns.append(value)
    samples=[]
    for status in (0,0x8000000000000003,0x8000000000000015):
        u=machine();bs=0x210000;cb=0x220000;q(u,bs+0xd0,cb)
        u.reg_write(ar.UC_ARM64_REG_X8,bs)
        # These two instructions model only StartImage returning the requested status.
        u.mem_write(cb,bytes.fromhex("c0035fd6"));record=[]
        def callback(uc,addr,size,_):
            if addr==cb:uc.reg_write(ar.UC_ARM64_REG_X0,status);record.append("StartImage return")
            if addr==smc:
                require(uc.reg_read(ar.UC_ARM64_REG_X0)==0x84000009,"nonstandard reset FID")
                record.append("PSCI SYSTEM_RESET");uc.emu_stop()
        u.hook_add(UC_HOOK_CODE,callback);u.emu_start(start-4,retaddr,count=1000)
        require(record==["StartImage return","PSCI SYSTEM_RESET"] and r64(u,sym["LastStage"])==11 and
                r64(u,sym["LastStatus"])==status,"child return was mistaken for success or used boot services")
        samples.append(f"{status:016x}")
    return {"image_sha256":m["sha256"]["image"],"driver_sha256":p.cp.digest(blob),"source":"actual PE extracted from final FD",
            "loadimage_rva":hex(load),"startimage_rva":hex(start),"live_two_allocation_calls":True,
            "sha256_positive_and_one_bit_negative":sha_returns,"child_return_statuses":samples,
            "all_child_returns_only_psci_system_reset":True,"firmware_usb_result_protocol":False,
            "kernel_execution_or_userspace_proven":False,"phone_submissions":0}

if __name__=="__main__":
    os.umask(0o077);cli=argparse.ArgumentParser(description=__doc__);cli.add_argument("--tag",required=True)
    print(json.dumps(audit(cli.parse_args().tag),indent=2))
