"""Independent fixed-image PLQ110 CP14 RAM root carrier and SecureDT readback.

The same sealed XNUP is used by CP10 and CP14. Executable EFI applications
and DXE drivers for the two profiles must never be mixed. All derivations
use only disposable copies. No device access from Python.
"""
import hashlib
import json
import re
from pathlib import Path
import struct
import tempfile

import ram_root_contract as base


CHECKPOINT=14
FALLBACK=base.FALLBACK
ROOT_SHA256=base.ROOT_SHA256
KERNEL_SHA256=base.KERNEL_SHA256
XNUP_SHA256=base.XNUP_SHA256
FINAL_CMDLINE=base.FINAL_CMDLINE
WINDOW_STAMP=base.WINDOW_STAMP
STAMP_MAGIC=b"PLQ1R14A"
STAMP=struct.pack("<8sQ",STAMP_MAGIC,CHECKPOINT)+base.STAMP[16:]
BIND_MAGIC=b"AC6RDT14"
VIRT=0xfffffff004000000
MD0=0x90593c000
DT_PA=0x905d3c000
BA_PA=0x905d4c000
DT_VA=DT_PA-base.HIGH_BASE+VIRT
# Order matches pexpert/gen/device_tree.c: root, end, size, initialized.
SYMBOLS=(("_DTRootNode",0xfffffff00728e648,8),("_DTEnd",0xfffffff00728e658,8),
         ("_DTSize",0xfffffff00728e650,8),("_DTInitialized",0xfffffff00728e660,4))
PAS=tuple(base.HIGH_BASE+va-VIRT for _,va,_ in SYMBOLS)
BIND_STAMP=struct.pack("<8s9Q",BIND_MAGIC,14,MD0,DT_PA,BA_PA,DT_VA,*PAS)
ENTRY_MARKER=base.ENTRY_MARKER.replace("CP10","CP14")
RUNTIME_MARKER=base.RUNTIME_MARKER.replace("CP10","CP14")
SINGLE_CORE_MARKER=base.SINGLE_CORE_MARKER.replace("CP10","CP14")
RETURN_MARKER="PLQ110 CP14 SecureDT globals match the EFI Apple DT after return."
READBACK_MARKER=RETURN_MARKER
HEADER=Path(__file__).resolve().parents[2]/"devices/ace6/ram-root-clock.h"


def _symbol_review(kernel):
    """Read the actual defined nlist entries and section/segment mappings."""
    if len(kernel)!=base.KERNEL_BYTES or hashlib.sha256(kernel).hexdigest()!=KERNEL_SHA256:
        raise ValueError("CP14 requires the fixed RAM-only kernel")
    n,commands=struct.unpack_from("<II",kernel,16)
    at=32;sections=[];symbols=None
    for _ in range(n):
        cmd,length=struct.unpack_from("<II",kernel,at)
        if length<8 or at+length>32+commands:
            raise ValueError("invalid kernel load commands")
        if cmd==0x19:
            seg=bytes(kernel[at+8:at+24]).rstrip(b"\0")
            vm,vmbytes,off,fs,maxprot,prot,ns=struct.unpack_from("<4Q3I",kernel,at+24)
            if 72+80*ns!=length: raise ValueError("invalid Mach-O segment sections")
            for i in range(ns):
                a=at+72+80*i
                sect=bytes(kernel[a:a+16]).rstrip(b"\0")
                sv,sl=struct.unpack_from("<QQ",kernel,a+32)
                sections.append((seg,sect,sv,sl,vm,vmbytes,off,fs,maxprot,prot))
        elif cmd==2:
            if symbols is not None or length!=24: raise ValueError("invalid symbol table")
            symbols=struct.unpack_from("<4I",kernel,at+8)
        at+=length
    if at!=32+commands or symbols is None: raise ValueError("missing Mach-O tables")
    o,count,strings,ss=symbols
    if o+count*16>len(kernel) or strings+ss>len(kernel): raise ValueError("invalid Mach-O table bounds")
    wanted={name.encode():(va,width) for name,va,width in SYMBOLS}
    wanted_va={va for _,va,_ in SYMBOLS}
    hits={}
    for ix,flags,num,_,va in struct.iter_unpack("<IBBHQ",memoryview(kernel)[o:o+count*16]):
        # The sealed addresses identify four candidates. Read their actual
        # names and sections independently rather than retaining the string table.
        if va not in wanted_va or flags&0xe0 or flags&0xe!=0xe: continue
        if ix>=ss or not 1<=num<=len(sections): raise ValueError("invalid SecureDT symbol")
        q=strings+ix
        name=bytes(kernel[q:min(q+40,strings+ss)]).split(b"\0",1)[0]
        if name not in wanted: continue
        expected,width=wanted[name]
        seg,sect,sv,sl,vm,vmbytes,off,fs,maxprot,prot=sections[num-1]
        k=off+va-vm
        if (name in hits or va!=expected or va%width or (seg,sect,maxprot,prot)!=(b"__DATA_CONST",b"__const",1,1)
                or not sv<=va<=sv+sl-width or not vm<=va<=vm+min(vmbytes,fs)-width
                or k<0 or k+width>len(kernel) or any(kernel[k:k+width])):
            raise ValueError("SecureDT symbol mapping or initial value differs")
        hits[name]=base.HIGH_BASE+va-VIRT
    if set(hits)!=set(wanted): raise ValueError("missing fixed-kernel SecureDT symbol")
    return {name:{"va":hex(va),"pa":hex(hits[name.encode()]),"bytes":width} for name,va,width in SYMBOLS}


def inspect_payload(path_or_bytes):
    raw=base._blob(path_or_bytes,base.XNUP_BYTES,base.XNUP_BYTES)
    result=base.inspect_payload(raw)
    result.update(launch_checkpoint=14,secure_dt_symbols=_symbol_review(memoryview(raw)[32:32+base.KERNEL_BYTES]),
                  expected_device_tree_pa=hex(DT_PA),expected_device_tree_va=hex(DT_VA),
                  xnu_secure_dt_observed=False)
    return result


def _copy_inputs(board, tmp, names):
    for n in names:
        p=base._file(board,n)
        if p.exists(): (tmp/n).write_text(p.read_text(),encoding="utf-8")


def _normalize_contract(tmp):
    p=tmp/"early-loader-contract.h"; ref=base._pinned(p.name); cur=p.read_text()
    anchor="o->checkpoint == 21 || o->checkpoint == 11"
    allowed=[ref]
    for nums in ((10,),(14,),(14,10),(10,14)):
        allowed.append(base._replace(ref,anchor,"".join(f"o->checkpoint == {n} || " for n in nums)+anchor))
    if cur not in allowed: raise ValueError("unknown generic CP14 contract overlay")
    p.write_text(ref)


def _clock_policy(tmp):
    hp=tmp/"ram-root-profile.h"; cp=tmp/"early-loader-contract.h"
    h=base._replace(hp.read_text(),"#define PLQ110_ROOT_CP 10ULL","#define PLQ110_ROOT_CP 14ULL")
    h=base._replace(h,"0x4130315231514c50ULL","0x4134315231514c50ULL")
    h=base._replace(h," * PLQ110 stage0 carrier, inspected as bytes before a CP10-only XNU entry.",
                    " * PLQ110 stage0 carrier, inspected as bytes before a CP14-only XNU entry.")
    tail=HEADER.read_text()
    if not h.endswith("\n#endif\n"): raise ValueError("unexpected profile end")
    hp.write_text(h[:-len("\n#endif\n")]+tail+"\n#endif\n")
    c=cp.read_text().replace("CP10","CP14")
    c=base._replace(c,"plq110_root_profile.magic == 0x4130315231514c50ULL","plq110_root_profile.magic == 0x4134315231514c50ULL")
    c=base._replace(c,"return checkpoint == PLQ110_ROOT_CP &&","return plq110_clock_stamp_valid() && checkpoint == PLQ110_ROOT_CP &&")
    cp.write_text(c)


def _publish(board,tmp,names):
    updates={base._file(board,n):(tmp/n).read_text() for n in names}
    for p,body in updates.items(): base._atomic(p,body)


def prepare_loader_headers(board,payload):
    inspect_payload(payload)
    board=base._private_board(board)
    names=("early-loader-entry.h","early-loader-contract.h","ram-root-profile.h")
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)/"board";tmp.mkdir()
        _copy_inputs(board,tmp,names)
        _normalize_contract(tmp)
        base.prepare_loader_headers(tmp)
        _clock_policy(tmp)
        p=tmp/"early-loader-entry.h";s=p.read_text().replace(base.ENTRY_MARKER,ENTRY_MARKER)
        guard="(options.checkpoint != 14 && options.checkpoint != 999)"
        if guard in s: s=base._replace(s,guard,"options.checkpoint != PLQ110_ROOT_CP")
        if re.search(r"options\.checkpoint != [0-9]+ && options\.checkpoint != 999",s):
            raise ValueError("wrong generic checkpoint in private CP14 entry")
        # This is inside the return branch, after run_kernel and its EFI
        # context restore, and before any generic success marker or PASS.
        mark="    if (options.checkpoint == PLQ110_ROOT_CP && loader_ctx[CTX_REASON] == 2 && loader_ctx[CTX_ESR] == PLQ110_ROOT_CP) {"
        guard=r"""
        if ((READ_SYSREG(CurrentEL) & 12) != 4 || !(loader_ctx[CTX_SCTLR] & 1) ||
            READ_SYSREG(SCTLR_EL1) != loader_ctx[CTX_SCTLR] || READ_SYSREG(TTBR0_EL1) != loader_ctx[CTX_TTBR0] ||
            READ_SYSREG(TTBR1_EL1) != loader_ctx[CTX_TTBR1] || READ_SYSREG(TCR_EL1) != loader_ctx[CTX_TCR] ||
            READ_SYSREG(MAIR_EL1) != loader_ctx[CTX_MAIR] || win_base != ACE6_KERNEL_BASE ||
            win_size != ACE6_KERNEL_END-ACE6_KERNEL_BASE || !plq110_clock_stamp_valid() ||
            plq110_clock_dt_va != plq110_clock_profile.dt_va || !plq110_clock_dt_len || plq110_clock_dt_len > 0x10000ULL) {
            print("PLQ110 CP14 EFI return mapping or saved ADT differs.\n"); return invalid;
        }
        __asm__ volatile ("dsb sy; isb" ::: "memory");
        uint64_t dt_root = *(const volatile uint64_t *)(uintptr_t)plq110_clock_profile.root;
        uint64_t dt_end = *(const volatile uint64_t *)(uintptr_t)plq110_clock_profile.end;
        uint64_t dt_size = *(const volatile uint64_t *)(uintptr_t)plq110_clock_profile.size;
        uint32_t dt_init = *(const volatile uint32_t *)(uintptr_t)plq110_clock_profile.initialized;
        if (!plq110_clock_readback_valid(plq110_clock_dt_va, plq110_clock_dt_len, dt_root, dt_end, dt_size, dt_init)) {
            print("PLQ110 CP14 returned SecureDT globals differ.\n"); return invalid;
        }
        print("PLQ110 CP14 SecureDT root=%x end=%x bytes=%x initialized=%d\n", dt_root, dt_end, dt_size, (uint64_t)dt_init);
"""
        s=base._replace(s,mark,mark+guard+'        print("'+RETURN_MARKER+'\\n");\n')
        p.write_text(s); _publish(board,tmp,names)


def prepare_loader_source(loader_source):
    path=Path(loader_source); board=base._private_board(path.parent)
    if path.name!="loader.c": raise ValueError("expected private loader.c")
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)/"src";tmp.mkdir()
        _copy_inputs(board,tmp,(path.name,))
        base.prepare_loader_source(tmp/path.name)
        s=(tmp/path.name).read_text().replace("CP10","CP14")
        marker='    print("'+SINGLE_CORE_MARKER+'\\n");'
        guard=r"""
    if (!plq110_clock_stamp_valid() || rd_pa != plq110_clock_profile.md0 ||
        dt_pa != plq110_clock_profile.dt_pa || ba_pa != plq110_clock_profile.ba_pa ||
        ba->deviceTreeP != plq110_clock_profile.dt_va || !dt_len || dt_len > 0x10000ULL ||
        *(const volatile uint64_t *)(uintptr_t)plq110_clock_profile.root ||
        *(const volatile uint64_t *)(uintptr_t)plq110_clock_profile.end ||
        *(const volatile uint64_t *)(uintptr_t)plq110_clock_profile.size ||
        *(const volatile uint32_t *)(uintptr_t)plq110_clock_profile.initialized) {
        print("PLQ110 CP14 SecureDT initial globals or EFI ADT geometry differ.\n"); return 0;
    }
    plq110_clock_dt_va = ba->deviceTreeP;
    plq110_clock_dt_len = ba->deviceTreeLength;
"""
        s=base._replace(s,marker,guard+marker)
        if "plq110_return_slot" in s and not (s.count("((volatile uint64_t *)q)[2] != 14 ||")==1
                and s.count("PLQ110 missing C return slot.")==1):
            raise ValueError("wrong or missing return-slot guard in generic CP14 loader")
        (tmp/path.name).write_text(s); _publish(board,tmp,(path.name,))


def prepare_stage_files(board):
    board=base._private_board(board)
    names=("stage-uefi.py","early-loader-contract.h","ram-root-profile.h","validate-early-payload.py","ram-root-profile.json")
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)/"board";tmp.mkdir()
        _copy_inputs(board,tmp,names)
        _normalize_contract(tmp)
        p=tmp/"stage-uefi.py";s=p.read_text()
        ref=next(line for line in base._pinned(p.name).splitlines() if "ap.add_argument('--checkpoint'" in line)
        args=next((line for line in s.splitlines() if "ap.add_argument('--checkpoint'" in line),"")
        accepted=(ref,ref.replace("choices=(0,999,1,2,3,4,5,11,","choices=(14,"),
                  ref.replace("choices=(0,999,1,2,3,4,5,11,","choices=(10,"),
                  "    ap.add_argument('--checkpoint',type=int,choices=(14,),required=True)")
        if args not in accepted: raise ValueError("unknown generic CP14 stage argument policy")
        p.write_text(base._replace(s,args,ref))
        base.prepare_stage_files(tmp)
        _clock_policy(tmp)
        s=p.read_text().replace("CP10","CP14").replace("cp10","cp14")
        s=base._replace(s,"choices=(10,),required=True","choices=(14,),required=True")
        s=base._replace(s,"args.checkpoint == 10 and args.early_loader","args.checkpoint == 14 and args.early_loader")
        s=base._replace(s,base.STAMP.hex(),STAMP.hex())
        anchor="        check=HERE/'validate-early-payload.py'"
        s=base._replace(s,anchor,"        clock_stamp=bytes.fromhex('"+BIND_STAMP.hex()+"')\n"
                          "        if loader.count(clock_stamp[:8])!=1 or loader.count(clock_stamp)!=1:\n"
                          "            raise ValueError('Loader lacks fixed CP14 SecureDT symbols')\n"+anchor)
        p.write_text(s)
        v=tmp/"validate-early-payload.py"
        v.write_text(base._replace(v.read_text().replace("CP10","CP14"),"a.launch_checkpoint!=10","a.launch_checkpoint!=14"))
        j=tmp/"ram-root-profile.json"; prof=json.loads(j.read_text());prof["launch_checkpoint"]=14
        prof["xnu_secure_dt_observed"]=False;j.write_text(json.dumps(prof,indent=2)+"\n")
        _publish(board,tmp,names)


def verify_component(image):
    raw=base._blob(image,32<<20)
    for k in (WINDOW_STAMP,STAMP,BIND_STAMP):
        if raw.count(k[:8])!=1 or raw.count(k)!=1: raise ValueError("missing, duplicated or stale CP14 root or SecureDT stamp")
    if base.STAMP_MAGIC in raw: raise ValueError("CP10 root stamp in CP14 profile")
    return True


def verify_pair(efi,driver):
    a=base._blob(efi,32<<20); d=base._blob(driver,32<<20)
    for raw,subsys in ((a,10),(d,11)):
        verify_component(raw)
        if len(raw)<64 or raw[:2]!=b"MZ": raise ValueError("invalid CP14 EFI image")
        off=struct.unpack_from("<I",raw,60)[0]
        if (off+94>len(raw) or raw[off:off+6]!=b"PE\0\0\x64\xaa" or struct.unpack_from("<H",raw,off+24)[0]!=0x20b
                or struct.unpack_from("<H",raw,off+92)[0]!=subsys): raise ValueError("wrong CP14 PE role")
    tag=struct.pack("<2Q",0x3154475436454341,14)
    if d.count(tag[:8])!=1 or d.count(tag)!=1 or any(x.encode()+bytes(1) not in a for x in (FINAL_CMDLINE,)):
        raise ValueError("compiled CP14 DXE target or EFI arguments differ")
    if any(x.encode() not in a for x in (ENTRY_MARKER,RUNTIME_MARKER,SINGLE_CORE_MARKER,RETURN_MARKER)):
        raise ValueError("CP14 proof paths missing in the EFI executable")
    return True
