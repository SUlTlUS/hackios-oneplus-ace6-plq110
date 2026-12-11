"""Exercise the compiled CRC input check from the packaged PLQ110 driver."""
import argparse
import json
import struct
import zlib

import fw_survey as fw
from hardware import read_bounded
from layout import require


def replay(tag):
    # The device stage uses these same raw EFI bytes and this very driver.
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                    UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC)
    board,fv,out=fw.init(tag)
    saved=json.loads(read_bounded(out/'review.json',16384))
    verifier=fw.load_module(fw.REFERENCE/'verify-stage1-dispatch.py')
    _,inner=fw.unpack(verifier,read_bounded(out/fw.PACKED,4<<20))
    pe=verifier.only_section(inner[verifier.DIAG][1],0x10)
    src=verifier.only_section(inner[verifier.EARLY_LOADER][1],0x19)
    require(fw.sha(pe)==saved['driver_sha256'] and fw.sha(src)==fw.SUBJECT and len(src)==94208,
            'wrong survey or EFI input')
    linked=fv.parent/'AARCH64/ace6Pkg/Diagnostic/Diagnostic/OUTPUT'
    require(read_bounded(linked/'Ace6Diagnostic.efi',256<<10)==pe,'final driver and link map do not pair')
    rows=read_bounded(linked/'Ace6Diagnostic.map',256<<10).decode().splitlines()
    def symbol(name):
        match=[line.split()[0] for line in rows if line.strip().split()[-1:]==[name]]
        require(len(match)==1,'missing unique compiled symbol');return int(match[0],16)
    check,crcfn=symbol('CheckSubjectBuffer'),symbol('CalculateCrc32')
    h,=struct.unpack_from('<I',pe,60);n=struct.unpack_from('<H',pe,h+6)[0]
    first=h+24+struct.unpack_from('<H',pe,h+20)[0];mem=struct.unpack_from('<I',pe,h+80)[0]
    require(pe[h:h+6]==b'PE\0\0\x64\xaa' and mem<512<<10,'bad survey PE header')
    base,buf,stack,outp,end=0x1000000,0x1200000,0x1400000,0x1500000,0x1600000
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(base,mem,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(end,4096,UC_PROT_READ|UC_PROT_EXEC)
    for i in range(n):
        name,vs,va,rs,off=struct.unpack_from('<8s4I',pe,first+i*40)
        require(off+rs<=len(pe) and va+min(rs,vs)<=mem,'bad survey section extent')
        if min(rs,vs):u.mem_write(base+va,pe[off:off+min(rs,vs)])
    # The checksum must branch directly to the linked BaseLib implementation.
    words=struct.unpack('<24I',u.mem_read(base+check,96))
    direct=[check+4*i+((w&0x03ffffff)-((1<<26) if w&(1<<25) else 0))*4
            for i,w in enumerate(words) if w>>26==0x25]
    require(direct==[crcfn],'checksum does not call the linked library')
    u.mem_map(buf,len(src),UC_PROT_READ);u.mem_map(stack,65536,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(outp,4096,UC_PROT_READ|UC_PROT_WRITE)
    mutated=bytearray(src);mutated[49152]^=1
    tests=(('packaged EFI',src,buf,len(src),1,zlib.crc32(src)),
           ('one changed bit',bytes(mutated),buf,len(src),0,zlib.crc32(mutated)),
           ('short EFI',src,buf,len(src)-1,0,0),('null input',src,0,len(src),0,0))
    checked=[]
    for name,data,p,size,expected,computed in tests:
        u.mem_write(buf,data);u.mem_write(outp,b'\xdd'*16)
        for reg,val in ((UC_ARM64_REG_X0,p),(UC_ARM64_REG_X1,size),(UC_ARM64_REG_X2,outp),
                        (UC_ARM64_REG_SP,stack+65520),(UC_ARM64_REG_LR,end)):
            u.reg_write(reg,val)
        u.emu_start(base+check,end,timeout=3_000_000,count=2_000_000)
        actual=u.reg_read(UC_ARM64_REG_X0);seen,=struct.unpack('<I',u.mem_read(outp,4))
        require(u.reg_read(UC_ARM64_REG_PC)==end and actual==expected and seen==computed and
                bytes(u.mem_read(outp+4,12))==b'\xdd'*12,'compiled checksum result differs from reference')
        checked.append(dict(test=name,accepted=bool(actual),crc32=f'{seen:08x}'))
    return dict(driver_sha256=fw.sha(pe),subject_sha256=fw.sha(src),tests=checked)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--tag',required=True)
    print(json.dumps(replay(p.parse_args().tag),indent=2))
