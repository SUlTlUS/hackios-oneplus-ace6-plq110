"""Build an offline ARM64 EFI to exercise the same-CPU PAR_EL1 return contract.

The PE entry point only returns EFI_UNSUPPORTED. No firmware volume, XNUP,
boot image, device command, or board admission record is created or modified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
TOOLS=HERE.parents[1]
sys.path.insert(0,str(TOOLS))
from board import ROOT
from hardware import read_bounded
from sources import replace_once
from irq_replay import require

OLD_HEADER="08d4ddc652d50f0d958d20d9fabc3874b93d8c4e9f3752fda6a644573706640d"
OLD_FIRMWARE="41df42e743d968448ca8ec0f17ad77a467aff13a33077b35fb4313cb9bfa5a50"
PIN="2ee8225a21a24b5f3a4cbd485c8a70480d1db560f7697c030f4fc330af73ae91"
PAR_SLOT,VALID_SLOT=376,384
UNSUPPORTED=(1<<63)|3
sha=lambda b:hashlib.sha256(b).hexdigest()


def one(s,a,b):
    require(s.count(a)==1,"unexpected input: "+a)
    return s.replace(a,b)


def overlay(header):
    require(sha(header)==OLD_HEADER,"unreviewed or modified firmware context")
    s=header.decode()
    s=one(s,"CTX_ICC_BPR1, CTX_TTBR1, CTX_COUNT","CTX_ICC_BPR1, CTX_TTBR1, CTX_PAR, CTX_PAR_VALID, CTX_COUNT")
    a='uint64_t loader_ctx[CTX_COUNT] __attribute__((aligned(64)));'
    s=one(s,a,a+'''
_Static_assert(CTX_PAR * 8 == 376 && CTX_PAR_VALID * 8 == 384 &&
    sizeof(loader_ctx) == 392 && __alignof__(loader_ctx) >= 64, "PAR context ABI");''')
    a='        "  mrs x9, spsel\\n"'
    s=one(s,a,'''        "  mrs x9, par_el1\\n  str x9, [x10, #376]\\n"
        "  str xzr, [x10, #384]\\n"
'''+a)
    a='        "  ldr x9, [x10, #64]\\n  msr daif, x9\\n"'
    s=one(s,a,'''        "  ldr x9, [x10, #376]\\n  msr par_el1, x9\\n  isb\\n"
        "  mrs x11, par_el1\\n  cmp x11, x9\\n  cset x11, eq\\n  str x11, [x10, #384]\\n"
'''+a)
    return s.encode()


def private_apply(src):
    f=src/"return-path.h"
    f.write_bytes(overlay(read_bounded(f,65536)))
    h=src.parent/"devices/ace6/early-loader-entry.h"
    hook="    if (!run_kernel(1, options.checkpoint)) return invalid;"
    replace_once(h,hook,hook+'''
    if (((volatile uint64_t *)loader_ctx)[CTX_PAR_VALID] != 1 ||
        READ_SYSREG(PAR_EL1) != ((volatile uint64_t *)loader_ctx)[CTX_PAR]) return invalid;
''')
    # Keep the real compiled C/assembly code, but do not register any physical boot entry.
    with (src/"loader.c").open("a") as fd:
        fd.write("\nuint64_t plq_host_only_entry(void) {return (1ULL << 63) | 3;}\n")


def section(data):
    pe=struct.unpack_from("<I",data,60)[0]
    require(data[:2]==b"MZ" and data[pe:pe+6]==b"PE\0\0\x64\xaa","not ARM64 PE")
    n=struct.unpack_from("<H",data,pe+6)[0]
    h=pe+24;start=h+struct.unpack_from("<H",data,pe+20)[0]
    entry=struct.unpack_from("<I",data,h+16)[0];secs=[]
    for i in range(n):
        p=start+40*i;name=data[p:p+8].split(b"\0")[0].decode()
        size,va,raw,off=struct.unpack_from("<4I",data,p+8)
        flags=struct.unpack_from("<I",data,p+36)[0]
        require(off+raw<=len(data),"section overflow")
        secs.append((name,va,size,flags,data[off:off+min(size,raw)]))
    code=next((v,b) for n,v,s,p,b in secs if n==".text")
    return entry,secs,code


def locations(data,amended):
    entry,secs,(rva,body)=section(data)
    seq=lambda *w:b"".join(struct.pack("<I",i) for i in w)
    anchor=seq(0xd5382009,0xf9000149,0xd5382029)
    require(body.count(anchor)==1,"ambiguous save function")
    a=body.index(anchor)-8;z=body.index(seq(0xd65f03c0),a)+4
    b=(z+63)&~63;end=body.index(seq(0xd65f03c0),b)+4
    require(body[b:b+16]==seq(0xd5034fdf,0xd500409f,0xd500407f,0xd5381009),"unreviewed return entry")
    ctx=[];code=[]
    for p,q,loc in [(a,z,a),(b,end,b+0x24)]:
        w,v=struct.unpack_from("<II",body,loc)
        require(w&0x9f00001f==0x9000000a and v&0xffc003ff==0x9100014a,"context PC reference")
        imm=((w>>5&0x7ffff)<<2)|(w>>29&3)
        rel=imm-(1<<21 if imm>>20 else 0)
        ctx.append(((rva+loc)&~4095)+rel*4096+((v>>10)&4095))
        part=bytearray(body[p:q]);part[loc-p:loc-p+8]=bytes(8);code.append(bytes(part))
    size=392 if amended else 376
    require(ctx[0]==ctx[1] and ctx[0]%64==0 and any(v<=ctx[0]<=v+n-size and fl&0x80000000 for _,v,n,fl,_ in secs),
            "save/return context is not within one writable section")
    ranges=dict(save=rva+a,ret=rva+b,context=ctx[0],entry=entry,ctx_bytes=size)
    if amended:
        # Verify the actual opcodes, the zeroed valid field, predicate and store before unmasking.
        s=seq(0xd5387409,0xf900bd49,0xf900c15f)
        r=seq(0xf940bd49,0xd5187409,0xd5033fdf,0xd538740b,0xeb09017f,0x9a9f17eb,0xf900c14b)
        require(code[0].count(s)==code[1].count(r)==1 and
                code[1].index(r)+len(r)==code[1].index(seq(0xf9402149,0xd51b4229)),"PAR slots or restore ordering")
        # Reject device entry even if deliberately loaded as a standalone EFI application.
        require(body[entry-rva:entry-rva+12] in (seq(0xd2800060,0xf2f00000,0xd65f03c0),) or
                body[entry-rva:entry-rva+8]==seq(0xb2410be0,0xd65f03c0),"host-only entry unexpectedly changed")
        reads=[i*4 for i,(w,) in enumerate(struct.iter_unpack("<I",body)) if w&~31==0xd5387400]
        c_sites=[i for i in reads if i>=end]
        require(len(reads)==3 and len(c_sites)==1,"unexpected number of PAR consumers")
        i=c_sites[0]
        words=struct.unpack_from("<10I",body,i-20)
        def page_load(adr,ldr,pc):
            require(adr&0x9f00001f==0x90000008 and ldr&0xffc003ff==0xf9400108,
                    "invalid C context load")
            off=(adr>>5&0x7ffff)<<2|(adr>>29&3)
            off-=int(bool(off&1<<20))<<21
            return ((rva+pc)&~4095)+(off<<12)+((ldr>>10)&4095)*8
        def failure_target(op,pc):
            require(op&0xff00001f==0x54000001,"missing B.NE rejection")
            off=op>>5&0x7ffff
            return pc+4*(off-((1<<19) if off>>18 else 0))
        require(words[2]==0xf100051f and words[5]==0xd5387409 and words[7]==0xeb08013f and
                page_load(words[0],words[1],i-20)==ctx[0]+VALID_SLOT and
                page_load(words[4],words[6],i-4)==ctx[0]+PAR_SLOT and
                failure_target(words[3],i-8)==failure_target(words[8],i+12),
                "C did not require both valid==1 and live PAR==saved PAR")
        ranges["c_readback"]=rva+i
        ranges["save_par"]=rva+a+code[0].index(s)
        ranges["restore_par"]=rva+b+code[1].index(r)
        code=[code[0].replace(s,b""),code[1].replace(r,b"")]
    return ranges,code


def compile_efi(src,dest,tools,private):
    cc,ln=tools
    with (dest/"compile.log").open("ab") as log:
        opts=["--target=aarch64-unknown-windows","-DHAKIOS_ACE6_EARLY=1","-DHAKIOS_ACE6_HIGH_RAM=1",
              "-ffreestanding","-fno-builtin","-fno-stack-protector","-fshort-wchar","-mgeneral-regs-only",
              "-O1","-Wall","-Wextra","-Werror","-Wno-unused-parameter","-Wno-unused-function","-Wno-unused-const-variable"]
        obj=dest/("private.obj" if private else "base.obj");efi=obj.with_suffix(".efi")
        subprocess.run([cc,*opts,"-c",str(src/"loader.c"),"-o",str(obj)],stdout=log,stderr=log,check=True)
        entry="plq_host_only_entry" if private else "efi_main"
        subprocess.run([ln,"/subsystem:efi_application","/entry:"+entry,"/include:efi_main","/nodefaultlib",
                        "/base:0","/dynamicbase","/timestamp:0","/out:"+str(efi),str(obj)],stdout=log,stderr=log,check=True)
    return efi


def build(folder):
    import cache_checkpoint as cache
    import loader
    base=ROOT/"out/ace6";srcbase=base/"xnu26-cacheguard";previous=srcbase/"ace6-xnu26.efi"
    canonical=read_bounded(previous,2<<20);require(sha(canonical)==OLD_FIRMWARE,"reference EFI does not match")
    srcdata=json.loads(read_bounded(srcbase/"manifest.json",65536));rec=srcdata["kernel"];cache.validate(rec)
    actual=base/"mac-build/clock-kernel-z9aeb6yj/mach.plq110.clock.bin"
    require(sha(read_bounded(actual,48_000_000))==PIN,"reference kernel does not match")
    target=Path(folder).resolve(strict=True);require(target==(base/"mac-build").resolve(),"only private host-build directory allowed")
    d=Path(tempfile.mkdtemp(prefix="par-firmware-",dir=target))
    tools=(shutil.which("clang"),str(base/"mac-tools/bin/lld-link"))
    require(tools[0] and Path(tools[1]).is_file(),"missing local ARM64 EFI tools")
    tmp=d/"stage";tmp.mkdir()
    src=loader.prepare(tmp,base/"common",read_bounded(srcbase/"ace6-xnu26.xnup",25<<20),16,
                       rec["bootstrap_mmu"],PIN,False)
    cache.build_guards(src,actual,rec,base/"private/runtime.dtb")
    old=compile_efi(src,d,tools,False);olddata=read_bounded(old,2<<20)
    require(olddata==canonical,"baseline EFI was not reproduced; no amended image qualified")
    private_apply(src);efi=compile_efi(src,d,tools,True);raw=read_bounded(efi,2<<20)
    before,oldcode=locations(canonical,False);now,newcode=locations(raw,True)
    require(oldcode==newcode,"existing loader save/return changed beyond reviewed PAR handling")
    from par_replay import test_paths
    proof=dict(baseline=sha(canonical),host_efi=sha(raw),base_context=before,context=now,
               normal_and_exception=test_paths(raw,now),not_bootable_as_loader=True,device_boot_authorized=False,
               scope="single CPU returns which reach the common resident EFI stub",header_sha256=OLD_HEADER)
    (d/"par-proof.json").write_text(json.dumps(proof,indent=2)+"\n")
    return d,proof


if __name__=="__main__":
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output-parent",type=Path,required=True)
    args=p.parse_args()
    d,proof=build(args.output_parent)
    print(json.dumps(dict(directory=str(d),sha256=proof["host_efi"],device_boot_authorized=False)))
