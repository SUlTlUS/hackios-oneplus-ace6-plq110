#!/usr/bin/env python3
"""Read executable instructions in selected, previously built PLQ110 Mu FDs.

Reports direct evidence only. No device operations, emulator, event-state
changes, instrumentation or deployment. A scan cannot certify event ownership.
"""
import argparse
import bisect
import hashlib
import json
import lzma
from pathlib import Path
import re
import struct
import sys
import zlib

HERE=Path(__file__).resolve()
sys.path.insert(0,str(HERE.parents[2]))
from board import ROOT, REFERENCE, load_module

TAGS=("clockcpu","rootdisk","platformc")
PE_PATHS={"Core":("DxeCore","MdeModulePkg/Core/Dxe/DxeMain"),
          "CPU":("ArmCpuDxe","ArmPkg/Drivers/CpuDxe/CpuDxe"),
          "Diagnostic":("Ace6Diagnostic","ace6Pkg/Diagnostic/Diagnostic"),
          "PCD":("PcdDxe","MdeModulePkg/Universal/PCD/Dxe/Pcd"),
          "FB":("SimpleFbDxe","SiliciumPkg/Drivers/SimpleFbDxe/SimpleFbDxe"),
          "SEC":("Sec","SiliciumPkg/Sec/Sec")}
FD_SIZE=4<<20
WORDS={0xd503205f:"WFE",0xd503207f:"WFI",0xd503209f:"SEV",0xd50320bf:"SEVL"}
def need(cond,msg):
    if not cond: raise ValueError(msg)
def small(path,limit):
    p=Path(path)
    with p.open("rb") as f:
        sz=p.stat().st_size;need(0<sz<=limit,"unexpected input size for "+p.name);data=f.read(sz+1)
    need(len(data)==sz,"input changed");return data
def digest(blob):
    return hashlib.sha256(blob).hexdigest()
def opcode(word):
    return WORDS.get(word) or ("WFET" if word&~31==0xd5031000 else "WFIT" if word&~31==0xd5031020 else None)
def signed(n,bits):
    sign=1<<(bits-1);return (n^sign)-sign
def direct(pc,op):
    if op&0x7c000000==0x14000000: return pc+4*signed(op&0x3ffffff,26)
    if op&0xff000010==0x54000000 or op&0x7e000000==0x34000000:return pc+4*signed((op>>5)&0x7ffff,19)
    if op&0x7e000000==0x36000000:return pc+4*signed((op>>5)&0x3fff,14)
    return None


def text_sections(data):
    if data[:2]==b"VZ":     # PI TE fields and section offsets retain PE RVAs
        need(len(data)>=40 and struct.unpack_from("<H",data,2)[0]==0xaa64,"not AArch64 TE")
        ns,at,delta=data[4],40,40-struct.unpack_from("<H",data,6)[0]
    else:
        need(len(data)>=64 and data[:2]==b"MZ","missing PE")
        off=struct.unpack_from("<I",data,60)[0]
        need(off+24<=len(data) and data[off:off+6]==b"PE\0\0\x64\xaa","not AArch64 PE")
        ns=struct.unpack_from("<H",data,off+6)[0];at=off+24+struct.unpack_from("<H",data,off+20)[0];delta=0
    found=[]
    for j in range(ns):
        a=at+40*j;need(a+40<=len(data),"truncated section")
        name,vs,va,rs,fo=struct.unpack_from("<8s4I",data,a);flags=struct.unpack_from("<I",data,a+36)[0]
        if not flags&0x20000000:continue
        length=min(vs,rs);fo+=delta
        need(name.rstrip(b"\0") in (b".text",b".text.Se",b".text.Ex") and length%4==0 and 0<=fo<=len(data)-length,"unexpected executable section")
        found.append((name.rstrip(b"\0").decode(),va,data[fo:fo+length]))
    need(found and len({k for k,_,_ in found})==len(found),"unexpected executable section inventory")
    return found


def analyze_sections(sections,syms=None):
    syms=syms or {}; keys=sorted(syms)
    def near(pc):
        i=bisect.bisect_right(keys,pc)-1
        return None if i<0 else syms[keys[i]]+(f"+{pc-keys[i]:#x}" if pc!=keys[i] else "")
    code={va+4*i:op for _,va,data in sections for i,(op,) in enumerate(struct.iter_unpack("<I",data))}
    sites={pc:dict(op=opcode(op),rva=hex(pc),symbol=near(pc),direct_branches=[]) for pc,op in code.items() if opcode(op)}
    cntkctl={"reads":[],"writes":[]}
    for pc,op in code.items():
        dest=direct(pc,op)
        if dest in sites: sites[dest]["direct_branches"].append(dict(rva=hex(pc),source=near(pc)))
        if op&~31 in (0xd538e100,0xd518e100):
            key="reads" if op&~31==0xd538e100 else "writes"
            cntkctl[key].append(dict(rva=hex(pc),symbol=near(pc)))
    ops=(0xd538e109,0xf9003549,0xf9403549,0xd518e109)
    sequence=lambda words:[hex(va+i) for _,va,data in sections for i in range(0,len(data)-4*len(words)+1,4)
                      if data[i:i+4*len(words)]==struct.pack("<"+"I"*len(words),*words)]
    reset=sequence((0x52800120,0x72b08000,0xd4000003))
    dispatch=[]
    for pc,op in code.items():
        if op & 0xfffffc1f != 0xd63f0000: continue
        reg=(op>>5)&31
        for back in range(1,8):
            earlier=code.get(pc-back*4,0)
            if earlier&0xffc00000==0xf9400000 and earlier&31==reg:
                offset=((earlier>>10)&0xfff)*8
                if offset in (0x48,0x50):
                    dispatch.append({"call":hex(pc),"load":hex(pc-back*4),"table_offset":hex(offset),"function":near(pc)})
                break
            # Stop across a direct branch. Absence here is not a complete
            # register/use analysis; these are patterns, not resolved callbacks.
            if direct(pc-back*4,earlier) is not None:break
    return dict(psci_reset_immediate_triples=reset,callback_slot_examples=dispatch[:12],executable_sections=[dict(name=k,rva=hex(v),bytes=len(b),sha256=digest(b)) for k,v,b in sections],events=list(sites.values()),cntkctl=cntkctl,
                loader_save_cntkctl_at=sequence(ops[:2]),loader_restore_cntkctl_at=sequence(ops[2:]))


def symbols(mapfile):
    out={}
    for line in small(mapfile,1<<20).decode().splitlines():
        m=re.fullmatch(r"([a-fA-F0-9]{8})\s+[a-fA-F0-9]+\s+\d+\s+(\w+)\s*",line)
        if m:out[int(m[1],16)]=m[2]
    return out


def packed(tag):
    need(tag in TAGS,"unreviewed package tag")
    base=ROOT/"out/ace6"; location=base/("usb-log-"+tag)
    mf=json.loads(small(location/"manifest.json",32768))
    imagefile=location/("ace6-xnu26-checkpoint%d.img"%mf["checkpoint"])
    image=small(imagefile,48<<20)
    need(image[:8]==b"ANDROID!" and digest(image)==mf["sha256"]["image"],"unmatched Android carrier")
    size=struct.unpack_from("<I",image,8)[0];need(size+4096<=len(image),"truncated gzip")
    z=zlib.decompressobj(31)
    prefix=z.decompress(memoryview(image)[4096:4096+size],FD_SIZE+4096)
    offsets=[o for o in range(64,4097,16) if prefix[o+40:o+44]==b"_FVH" and digest(prefix[:o])==mf["sha256"]["shim"]]
    need(len(offsets)==1,"missing unique shim boundary")
    fd=prefix[offsets[0]:offsets[0]+FD_SIZE];need(len(fd)==FD_SIZE and digest(fd)==mf["sha256"]["firmware"],"wrong actual compressed FD")
    fw=load_module(REFERENCE/"verify-stage1-dispatch.py")
    outer=fw.files(fd[:-4096]);need(fw.SEC in outer and len(outer)==2,"unexpected outer firmware")
    w,=[raw for kind,section in outer.values() if kind==0xb for typ,_,raw in fw.sections(section) if typ==2]
    off,attr=struct.unpack_from("<HH",w,20);need(attr==1 and 24<=off<len(w) and fw.guid(w[4:20])==fw.LZMA,"unexpected FV compression")
    decoder=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=64<<20)
    enc=decoder.decompress(w[off:],max_length=FD_SIZE+1);need(len(enc)<=FD_SIZE and decoder.eof and not decoder.unused_data,"bad decoded FV")
    inner=fw.files(fw.only_section(enc,0x17))
    need(set(inner)=={fw.CORE,fw.CPU,fw.PCD,fw.FB,fw.DIAG,fw.EARLY_LOADER,fw.APRIORI},"unknown inner firmware inventory")
    images={"SEC":fw.only_section(outer[fw.SEC][1],0x12),"loader":fw.only_section(inner[fw.EARLY_LOADER][1],0x19)}
    for k,g in (("Core",fw.CORE),("CPU",fw.CPU),("FB",fw.FB),("PCD",fw.PCD),("Diagnostic",fw.DIAG)):
        images[k]=fw.only_section(inner[g][1],0x10)
    # Map RVAs to names only when each separate linked PE has the same actual
    # executable bytes. GenFv may have relocated absolute image data.
    build=base/"mu/Build"/("ace6UsbLog_"+tag)/"DEBUG_CLANGPDB/AARCH64"
    parts={}
    for name,blob in images.items():
        sections=text_sections(blob)
        syms={}
        if name in PE_PATHS:
            filename,mp=PE_PATHS[name]
            linked=text_sections(small(build/(filename+".efi"),2<<20))
            if sections==linked:
                syms=symbols(build/mp/"OUTPUT"/(filename+".map"))
            # SEC has a relocated literal in its executable section. Scan
            # packaged opcodes, omit symbol attribution on any mismatch.
        info=analyze_sections(sections,syms)
        info["linked_text_equal"]=bool(syms) if name in PE_PATHS else None
        info["image_sha256"]=digest(blob)
        if name=="Diagnostic":
            wanted=("Ace6DiagnosticEntry","LogUsbServe","MicroSecondDelay","GetPerformanceCounter",
                    "Dwc3EventHandler","Dwc3Transfer","CoreStartImage")
            info["named_rvas"]={n:hex(v) for v,n in syms.items() if n in wanted}
        parts[name]=info
    return dict(tag=tag,firmware_sha256=digest(fd),android_sha256=digest(image),images=parts,
                directly_scanned=True,includes_all_fd_executable_images=True,
                indirect_targets_closed=False,entry_local_event_register_observable=False,
                preserves_unowned_incoming_pending_event=False,qualified_for_event_normalization=False,
                assumptions_and_limits=[
                    "A direct instruction reference inventory does not close indirect calls or exception handlers.",
                    "PSCI enters higher-level firmware outside this Android carrier.",
                    "Restoring CNTKCTL_EL1 does not restore the PE event register.",
                    "With an uninterrupted SEVL/WFE pair the local event is cleared for either incoming value; a pending incoming event is lost.",
                    "An interrupted pair is not proven to avoid a wait if an intervening consumer clears the local event."
                ])


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("tag",choices=TAGS);args=ap.parse_args()
    print(json.dumps(packed(args.tag),indent=2))
