"""Bind one historical firmware-owned panic RAM range to its finite host replay."""
import hashlib
import struct
from pathlib import Path

import boot_progress as bp

BASE=0xc3f00000
SIZE=0x80000
LOW=0xc0000000
LOW_END=0xc4000000
ATTRS=0x60000000000607
EFI_SHA="e0a74620fba27aa0535f1514490db3853061cfc15471bba9c176d2deb5a2bc83"
LOG_SHA="f3ea3579ae7098340ea176c5153aeaa5e0cc8d5c363b41ab00af7d9add982adf"


def need(ok,msg):
    if not ok:raise bp.Guard(msg)


def properties(raw):
    offset=0;result={}
    def node(parent,depth):
        nonlocal offset
        need(depth<=16 and offset+8<=len(raw),"invalid Apple tree node")
        count,children=struct.unpack_from("<II",raw,offset);offset+=8
        need(count<=192 and children<=128,"too many Apple tree children/properties")
        props={}
        for _ in range(count):
            need(offset+36<=len(raw),"overflow in Apple tree")
            k,n=struct.unpack_from("<32sI",raw,offset);offset+=36
            k=k.split(b"\0")[0].decode("ascii");n&=0x7fffffff
            need(k not in props and n<=len(raw)-offset,"duplicate or truncated property")
            props[k]=raw[offset:offset+n];offset+=(n+3)&~3
        if depth==0:path=""
        else:
            name=props.get("name",b"").split(b"\0")[0].decode("ascii")
            need(name and "/" not in name,"invalid Apple tree name");path=parent+"/"+name
        need(path not in result,"duplicate Apple tree node")
        result[path]=props
        for _ in range(children):node(path,depth+1)
    node("",0);need(offset==len(raw),"trailing Apple tree data")
    return result


def loader_scratch(tree,efi,log,xnup_bytes):
    import unicorn as u
    from unicorn import arm64_const as a
    need(hashlib.sha256(tree).hexdigest()==bp.ROOT_TREES[False][1],"wrong Apple tree")
    p=properties(tree)
    need(p["/pram"]["reg"]==struct.pack("<QQ",BASE,SIZE) and
         p["/chosen"]["embedded-panic-log-size"]==struct.pack("<I",SIZE),"PRAM ranges disagree")
    need(xnup_bytes==24892464 and LOW+xnup_bytes<=BASE and BASE+SIZE<=LOW_END,"overlapping payload/PRAM")
    log=bp.read_bounded(log,8192)
    need(hashlib.sha256(log).hexdigest()==LOG_SHA and
         log.count(b"RESERVE payload=C0000000 status=Success")==1 and
         log.count(b"Payload owned at c0000000; kernel claims restricted to 900000000..a80000000")==1,
         "missing prior low RAM ownership proof")
    ef=bp.read_bounded(efi,200000)
    need(hashlib.sha256(ef).hexdigest()==EFI_SHA,"different historical EFI")
    pe=struct.unpack_from("<I",ef,60)[0]
    n=struct.unpack_from("<H",ef,pe+6)[0];opts=struct.unpack_from("<H",ef,pe+20)[0]
    regions=[]
    for i in range(n):
        at=pe+24+opts+i*40;name,size,va,file_size,file_at=struct.unpack_from("<8sIIII",ef,at)
        if name.rstrip(b"\0")==b".text" and va<=0x4bf8<0x4c38<=va+min(size,file_size):
            regions.append(ef[file_at+0x4bf8-va:file_at+0x4c38-va])
    code=struct.pack("<16I",0xb94203e9,0x52a0010b,0x2a1f03e8,0x5100052a,0x52b87e09,0xb90203ea,
        0x2a0b03ea,0x2a0903eb,0xa90f2beb,0xaa1f03ea,0x9100054b,0x2a0903ec,0xf142017f,0x382c6948,0xaa0b03ea,0x54ffff61)
    need(regions==[code],"compiled EFI scratch writer changed")
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    c.mem_map(0x4000,4096,u.UC_PROT_READ|u.UC_PROT_EXEC);c.mem_write(0x4bf8,code)
    c.mem_map(0x20000,4096);c.reg_write(a.UC_ARM64_REG_SP,0x20000);c.mem_write(0x20200,(2).to_bytes(4,"little"))
    c.mem_map(BASE,SIZE,u.UC_PROT_READ|u.UC_PROT_WRITE);c.mem_write(BASE,b"\xa5"*SIZE)
    steps=0
    def mem(uc,k,where,n,value,_):
        nonlocal steps
        if k==u.UC_MEM_WRITE and n==1 and where==BASE+steps and value==0:
            steps+=1;return
        need((where,n) in ((0x20200,4),(0x200f0,8),(0x200f8,8)), "prior loader accessed unowned RAM")
    c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    c.emu_start(0x4bf8,0x4c38,count=4_000_000,timeout=10_000_000)
    data=bytes(c.mem_read(BASE,SIZE))
    need(c.reg_read(a.UC_ARM64_REG_PC)==0x4c38 and steps==SIZE and data==bytes(SIZE)
         and bytes(c.mem_read(0x200f0,16))==struct.pack("<QQ",BASE,SIZE),"incomplete prior loader scratch zero")
    return data,dict(physical=hex(BASE),bytes=SIZE,physical_end=hex(BASE+SIZE),
        low_window=[hex(LOW),hex(LOW_END)],paired_xnup_end=hex(LOW+xnup_bytes),apple_tree_pram_verified=True,
        previous_efi_sha256=EFI_SHA,previous_log_sha256=LOG_SHA,paired_efi_tested=False,
        compiled_byte_writes=steps,before_poison=0xa5,zero_sha256=hashlib.sha256(data).hexdigest())
