"""Only CP31, on the pinned PLQ110 APFS carrier, before WFE event-stream enable.

Reuse the independent SecureDT readback and fixed root validation in a
disposable source copy. CP10 and CP14 implementations and artifacts remain
unchanged. No device operations.
"""
from pathlib import Path
import json
import re
import struct
import tempfile

import ram_root_contract as root
import root_clock as previous

CHECKPOINT=31
ROOT_SHA256=root.ROOT_SHA256
XNUP_SHA256=root.XNUP_SHA256
KERNEL_SHA256=root.KERNEL_SHA256
FINAL_CMDLINE=root.FINAL_CMDLINE
MD0,DT_PA,BA_PA,DT_VA=previous.MD0,previous.DT_PA,previous.BA_PA,previous.DT_VA
SYMBOLS,PAS=previous.SYMBOLS,previous.PAS
WINDOW_STAMP=root.WINDOW_STAMP
STAMP_MAGIC=b"PLQ1R31A"
STAMP=struct.pack("<8sQ",STAMP_MAGIC,CHECKPOINT)+previous.STAMP[16:]
BIND_MAGIC=b"AC6RDT31"
BIND_STAMP=struct.pack("<8s9Q",BIND_MAGIC,CHECKPOINT,MD0,DT_PA,BA_PA,DT_VA,*PAS)
ENTRY_MARKER=previous.ENTRY_MARKER.replace("CP14","CP31")
SINGLE_CORE_MARKER=previous.SINGLE_CORE_MARKER.replace("CP14","CP31")
RUNTIME_MARKER=previous.RUNTIME_MARKER.replace("CP14","CP31")
RETURN_MARKER=previous.RETURN_MARKER.replace("CP14","CP31")
READBACK_MARKER=RETURN_MARKER
DT_SIZES=(0x4028,0x4054)
# Frozen independently by the host/tree reviewer. In-firmware validation of
# dynamic seed/RTC ranges comes from clock_checkpoint.build_guards.
ROOT_TREE_HASHES=("9da3d4702fa95dc0d234144bb52127ced131a8d5258a4b5cd75a1b69b1990bec",
                  "6be2d3a5a66d6171056f32a80f011a63fd662054325c0fae69368920241c9737")
def need(ok,message):
    if not ok: raise ValueError(message)
def literal(text):
    return 'print("'+text+'\\n");'


def inspect_payload(path_or_bytes):
    report=previous.inspect_payload(path_or_bytes)
    report.update(launch_checkpoint=31,device_tree_bytes=list(DT_SIZES),event_stream_enabled=False,
                  qualified_only_before_wfe_timeout_init=True)
    return report


def _rebind_generated(tmp):
    """Switch only the two explicitly defined C profile records."""
    cp=tmp/"early-loader-contract.h";p=tmp/"ram-root-profile.h"
    a=cp.read_text().replace("CP14","CP31")
    magic=lambda b:"0x"+format(int.from_bytes(b,"little"),"016x")+"ULL"
    a=root._replace(a,magic(previous.STAMP_MAGIC),magic(STAMP_MAGIC))
    h=p.read_text().replace("CP14","CP31")
    h=root._replace(h,"#define PLQ110_ROOT_CP 14ULL","#define PLQ110_ROOT_CP 31ULL")
    h=root._replace(h,magic(previous.STAMP_MAGIC),magic(STAMP_MAGIC))
    old=magic(previous.BIND_MAGIC);new=magic(BIND_MAGIC)
    need(h.count(old)==2,"unknown SecureDT stamp")
    h=h.replace(old,new)
    h=root._replace(h,new+", 14, ",new+", 31, ")
    h=root._replace(h,"plq110_clock_profile.cp==14","plq110_clock_profile.cp==31")
    h=root._replace(h,"&& n && n<=0x10000 && root==va","&& (n==0x4028 || n==0x4054) && root==va")
    cp.write_text(a);p.write_text(h)


def _workspace(board,tmp,names):
    previous._copy_inputs(board,tmp,names)
    p=tmp/"early-loader-contract.h"; cur=p.read_text();ref=root._pinned(p.name)
    anchor="o->checkpoint == 21 || o->checkpoint == 11"
    accepted=[ref]
    for seq in ((31,), (31,10),(10,31),(31,14),(14,31)):
        accepted.append(root._replace(ref,anchor,"".join(f"o->checkpoint == {n} || " for n in seq)+anchor))
    need(cur in accepted,"expected the generic CP31 root contract input")
    p.write_text(ref)


def prepare_loader_headers(board,payload):
    from clock_checkpoint import CP31_RETURN,GENERIC
    board=root._private_board(board)
    names=("early-loader-entry.h","early-loader-contract.h","ram-root-profile.h")
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)/"b";tmp.mkdir()
        _workspace(board,tmp,names)
        p=tmp/"early-loader-entry.h";s=p.read_text()
        need(s.count(literal(CP31_RETURN))==1 and s.count(literal(GENERIC))==1 and
             s.index(literal(CP31_RETURN))<s.index(literal(GENERIC)),"prepare CP31 clock return guards before root headers")
        guard="(options.checkpoint != 31 && options.checkpoint != 999)"
        if guard in s:s=root._replace(s,guard,guard.replace("!= 31","!= 14"))
        p.write_text(s)
        previous.prepare_loader_headers(tmp,payload)
        _rebind_generated(tmp)
        s=p.read_text().replace("CP14","CP31")
        # Insert SecureDT checks only after the independent timer postcondition,
        # but before the generic return proof or any EFI success.
        first="        if ((READ_SYSREG(CurrentEL) & 12) != 4"
        last=literal(RETURN_MARKER)
        need(s.count(first)==s.count(last)==s.count(literal(GENERIC))==1,"unknown root return proof layout")
        start,end=s.index(first),s.index(last)+len(last)
        proof=s[start:end]
        proof=root._replace(proof,"|| !(loader_ctx[CTX_SCTLR] & 1) ||",
                           "|| !(loader_ctx[CTX_SCTLR] & 1) || loader_ctx[CTX_CNTKCTL] != 0 || READ_SYSREG(CNTKCTL_EL1) != loader_ctx[CTX_CNTKCTL] ||")
        s=s[:start]+s[end:]
        s=root._replace(s,literal(GENERIC),proof.strip()+"\n        "+literal(GENERIC))
        need(s.index(literal(CP31_RETURN))<s.index(last)<s.index(literal(GENERIC)),"inverted CP31 return proof")
        p.write_text(s);previous._publish(board,tmp,names)


def prepare_loader_source(loader_source):
    from clock_checkpoint import CP31_ENTRY
    path=Path(loader_source);d=root._private_board(path.parent)
    need(path.name=="loader.c","expected private loader.c")
    with tempfile.TemporaryDirectory() as t:
        tmp=Path(t)/"src";tmp.mkdir()
        previous._copy_inputs(d,tmp,(path.name,));f=tmp/path.name;s=f.read_text()
        need(s.count(literal(CP31_ENTRY))==1,"prepare frozen CP31 root tree and timer guard first")
        # Reject the sibling no-root CP31 guard. The CP31 root guard must
        # cover this exact DT and command line before any kernel handoff.
        for signature in ("0x905d3c000ULL","0x905d4c000ULL","0xfffffff009d3c000ULL",FINAL_CMDLINE,
                          "plq110_clock_tree(", "READ_SYSREG(CNTKCTL_EL1)!=0"):
            need(signature in s,"missing expanded-root CP31 timer guard: "+signature)
        slot="((volatile uint64_t *)q)[2] != 31 ||"
        need(s.count(slot)==1,"missing generic CP31 return-slot guard")
        f.write_text(root._replace(s,slot,slot.replace("!= 31","!= 14")))
        previous.prepare_loader_source(f)
        s=f.read_text().replace("CP14","CP31")
        s=root._replace(s,slot.replace("!= 31","!= 14"),slot)
        s=root._replace(s,"ba->deviceTreeP != plq110_clock_profile.dt_va || !dt_len || dt_len > 0x10000ULL ||",
                        "ba->deviceTreeP != plq110_clock_profile.dt_va || (dt_len != 0x4028 && dt_len != 0x4054) || READ_SYSREG(CNTKCTL_EL1) != 0 ||")
        # The root-specific fixed cmdline must not be lost while deriving the
        # generic source. Both independent runtime gates must still exist.
        need(s.count(literal(CP31_ENTRY))==1 and s.count(literal(RUNTIME_MARKER))==1,
             "missing independent root or clock entry proof")
        f.write_text(s);previous._publish(d,tmp,(path.name,))


def prepare_stage_files(board):
    board=root._private_board(board)
    names=("stage-uefi.py","early-loader-contract.h","ram-root-profile.h","validate-early-payload.py","ram-root-profile.json")
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)/"b";tmp.mkdir(); _workspace(board,tmp,names)
        p=tmp/"stage-uefi.py";s=p.read_text()
        arg=next(x for x in s.splitlines() if "ap.add_argument('--checkpoint'" in x)
        ref=next(x for x in root._pinned(p.name).splitlines() if "ap.add_argument('--checkpoint'" in x)
        args=(ref,ref.replace("choices=(0,999,1,2,3,4,5,11,","choices=(31,"),
              "    ap.add_argument('--checkpoint',type=int,choices=(31,),required=True)")
        need(arg in args,"unknown fixed CP31 stage argument")
        p.write_text(root._replace(s,arg,ref))
        previous.prepare_stage_files(tmp)
        _rebind_generated(tmp)
        s=p.read_text().replace("CP14","CP31")
        for old,new in (("choices=(14,),required=True","choices=(31,),required=True"),
                        ("args.checkpoint == 14 and args.early_loader","args.checkpoint == 31 and args.early_loader"),
                        (previous.STAMP.hex(),STAMP.hex()),(previous.BIND_STAMP.hex(),BIND_STAMP.hex())):
            s=root._replace(s,old,new)
        p.write_text(s)
        vp=tmp/"validate-early-payload.py"
        vp.write_text(root._replace(vp.read_text().replace("CP14","CP31"),"a.launch_checkpoint!=14","a.launch_checkpoint!=31"))
        j=tmp/"ram-root-profile.json";profile=json.loads(j.read_text());profile["launch_checkpoint"]=31
        j.write_text(json.dumps(profile,indent=2)+"\n");previous._publish(board,tmp,names)


def verify_component(image):
    raw=root._blob(image,32<<20)
    for record in (WINDOW_STAMP,STAMP,BIND_STAMP):
        need(raw.count(record[:8])==raw.count(record)==1,"missing, duplicated or stale CP31 root/DT profile")
    need(not any(m in raw for m in (root.STAMP_MAGIC,previous.STAMP_MAGIC,previous.BIND_MAGIC)),"older root component in CP31 profile")
    return True


def verify_pair(efi,driver):
    from clock_checkpoint import CP31_ENTRY,CP31_RETURN,GENERIC
    a=root._blob(efi,32<<20);d=root._blob(driver,32<<20)
    for blob,role in ((a,10),(d,11)):
        verify_component(blob)
        need(len(blob)>=64 and blob[:2]==b"MZ","missing CP31 EFI PE")
        off=struct.unpack_from("<I",blob,60)[0]
        need(off+94<=len(blob) and blob[off:off+6]==b"PE\0\0\x64\xaa" and struct.unpack_from("<H",blob,off+24)[0]==0x20b and
             struct.unpack_from("<H",blob,off+92)[0]==role,"wrong AArch64 PE role")
    tag=struct.pack("<8sQ",b"ACE6TGT1",31)
    need(d.count(tag[:8])==d.count(tag)==1 and FINAL_CMDLINE.encode()+bytes(1) in a,"wrong CP31 target or boot arguments")
    for mark in (ENTRY_MARKER,SINGLE_CORE_MARKER,RUNTIME_MARKER,RETURN_MARKER,CP31_ENTRY,CP31_RETURN,GENERIC):
        need(mark.encode() in a,"missing CP31 compiled proof marker")
    for prefix in (b"PLQ110 GIC %a D ctl=",b"PLQ110 GIC %a PPI27",b"PLQ110 GIC %a CPU sre="):
        need(prefix in d,"root CP31 requires the compiled read-only GIC survey")
    need(b"PLQ110 VT guard hz=" not in d and b"PLQ110 VT wait target=" not in d,
         "root CP31 prohibits the active virtual-timer test")
    return True


def verify_log(blob,token=None):
    """Verify the full PASS transcript. Only decode() authenticates the transport token/CRC."""
    from clock_checkpoint import CP31_ENTRY,CP31_RETURN,GENERIC
    from irq_observe import parse as irq_parse
    from watch_log import CAP
    need(isinstance(blob,bytes) and 0<len(blob)<=CAP,"invalid CP31 root transcript")
    if token is not None:need(re.fullmatch(r"[0-9A-F]{16}",token),"invalid transport token syntax")
    lines=blob.decode("ascii").splitlines();need(lines[-1:] == ["PLQ110 CP31 RESULT PASS"],"not a positive CP31 record")
    def hit(regex):
        matches=[(i,m) for i,row in enumerate(lines) if (m:=re.fullmatch(regex,row,re.I))]
        need(len(matches)==1,"missing or duplicate CP31 root proof: "+regex);return matches[0]
    tree_i,t=hit(r"device tree 905d3c000 len ([0-9a-f]{1,5}), boot_args 905d4c000, top 905d50000")
    check_i,q=hit(r"PLQ110 CP31 SecureDT root=([a-f0-9]{1,16}) end=([a-f0-9]{1,16}) bytes=([a-f0-9]{1,5}) initialized=([0-9]{1,2})")
    n=int(t[1],16)
    need(n in DT_SIZES and (int(q[1],16),int(q[2],16),int(q[3],16),int(q[4]))==(DT_VA,DT_VA+n,n,1),
         "SecureDT identity/length differs from the root Apple DT")
    x=lambda s:hit(re.escape(s))[0]
    order=[x("RESERVE payload=c0000000 status=Success"),x("HIGH WINDOW add=900000000 bytes=180000000 ABI=4"),
           x("HIGH RESERVE base=900000000 bytes=180000000 status=Success"),x("HIGH PROFILE window=900000000..a80000000 ABI=4"),
           x(ENTRY_MARKER),x("DXE-owned high phys window 900000000 size 180000000"),x("ramdisk at pa 90593c000 size 400000"),
           x("PLQ110 MMU boot arguments match the host page-table replay."),x(CP31_ENTRY),
           x(SINGLE_CORE_MARKER),x(RUNTIME_MARKER),tree_i,x("cmdline: "+FINAL_CMDLINE),x("STOPPED AT CHECKPOINT 31"),
           x(CP31_RETURN),check_i,x(RETURN_MARKER),x(GENERIC),x("ACE6 CHECKPOINT 31 PASS; XNU entry returned."),
           x("StartImage returned=Success")]
    need(order==sorted(order),"out-of-order CP31 root proofs")
    gic=irq_parse(blob,31)
    need(gic["changed_fields"]==[],"read-only GIC samples changed")
    need(not any(row.upper().startswith(("PLQ110 VT ","PLQ110 VTIMER ")) for row in lines),"unexpected active virtual-timer test")
    return dict(root_sha256=ROOT_SHA256,root_bytes=root.ROOT_BYTES,high_window_bytes=root.HIGH_BYTES,
                root_copy_readback=True,apple_dt_ramdisk_verified=True,xnu_secure_dt_observed=True,
                device_tree_va=hex(DT_VA),device_tree_bytes=n,device_tree_end=hex(DT_VA+n),dt_initialized=1,
                wfe_timeout_event_index=4,cntkctl_before=0,cntkctl_after=0,gic_survey=gic,
                wfe_event_stream_enabled=False,apfs_mounted_by_xnu=False,root_mount_verified=False,
                process_execution_observed=False)


def decode(rows,token):
    from watch_log import decode as transport
    blob,proof=transport(rows,token,31)
    if proof["result"]!="PASS": return blob,proof
    need(proof.get("complete") and proof.get("omitted_bytes")==0,"truncated CP31 root proof")
    return blob,dict(**proof,**verify_log(blob,token))
