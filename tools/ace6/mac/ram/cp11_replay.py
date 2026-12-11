"""Replay the pinned, 1 GiB, no-root XNU boot from the CP5 branch to CP11.

Only the host CPU model and Apple trees produced by the host loader build are used. There is no
device connection or modification of a kernel image or a deployment profile.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from irq_replay import PA, PIN, U64, VP, segments, symbol, require
from verify import MachO

COMMON = str(Path(__file__).resolve().parents[2])
if COMMON not in sys.path:
    sys.path.insert(0, COMMON)
from checkpoint import check_entry
from hardware import parse_fdt, read_bounded

BLOCK = 2 << 20
PAGE = 4096
STUBS = (0xbe3a0020, 0xc4800100)
BOOT, TREE, TOP = 0x90594c000, 0x90593c000, 0x905950000
CMD = b"debug=0x8 cpus=1 bootcpu=0"
VIDEO = (0xfc800000,1,5088,1272,2800,32)
TREE_PINS = {
    False: (0x3ff4,"1c141a34d1e32c14b34f1fc1f2187a1d981a2498271211bd763f61aea2adf5c5"),
    True: (0x4020,"91013f44dcafe208dee15a5f58dff22399b3058b5c649719a5d2a980fcde9391"),
}
NORMALIZED = {
    False:"6cab28cee8ae7d8d02d266e3e36f55468bc6d009b67f51539cf6441b53258cbb",
    True:"9e56e0ffa8c23ad2aa24456c293cf82e38d984ed08812cb570105128b54d25f7",
}
MIDR_LAST = 0xfffffff0073888b8
MIDR_CODE = "82a1a1f9cfb14047d3eb4f763f435b827be255d4799ed5b4d6e90e40eed81825"
SYS_NAMES = {(3,0,0,0,0):"MIDR_EL1",(3,0,1,0,2):"CPACR_EL1",(3,3,0,0,7):"DCZID_EL0",(3,3,0,0,1):"CTR_EL0",(3,3,14,3,1):"CNTV_CTL_EL0",
             (3,0,2,0,2):"TCR_EL1",(3,0,2,0,0):"TTBR0_EL1",(3,3,4,2,1):"DAIF",
             (3,0,13,0,4):"TPIDR_EL1",(3,0,13,0,1):"CONTEXTIDR_EL1"}



def timer_frequency(fdt):
    nodes,_ = parse_fdt(read_bounded(fdt,16<<20))
    timers = [v for v in nodes.values() if b"arm,armv8-timer" in v.get("compatible",b"").split(b"\0")]
    require(len(timers)==1 and timers[0].get("clock-frequency")==struct.pack(">I",19200000),
            "different runtime timer binding")
    return 19200000


def reviewed_profile(path,m):
    rec = json.loads(read_bounded(path,64<<10))
    k = rec["kernel"]
    require(hashlib.sha256(m.data).hexdigest()==k["kernel_sha256"]==PIN and
            rec.get("checkpoints")==[999,10] and rec.get("launch_checkpoint")==10 and "ramdisk" not in k,
            "requires pinned, no-root CP10 manifest as the offline starting evidence")
    require(k["bootstrap_mmu"]==dict(kernel_sha256=PIN,host_replay="Unicorn 2.1.4",window=hex(PA),
            bytes=1<<30,virt=hex(VP),boot_args=hex(BOOT),top=hex(TOP),blocks_per_alias=487,table_pages=5,
            write_first="0x9031ce000",write_end="0x9031d20f8",table_pool=["0x9031ce000","0x9031ee000"],
            hardware_tested=False), "bootstrap profile changed")
    require([tuple([int(s["vm"],0),s["bytes"],s["file_offset"],s["file_bytes"]]) for s in k["segments"]]
            == list(segments(m)), "manifest does not describe these Mach-O segments")
    require(int(k["window_start"],0)==PA and k["window_bytes"]==1<<30 and
            int(k["loaded_end_physical"],0)==TREE and BOOT==TREE+0x10000 and TOP==BOOT+0x4000,
            "unexpected no-root input placement")
    return k


def cstring(c,addr):
    raw=bytes(c.mem_read(addr,128)).split(b"\0",1)[0]
    require(len(raw)<128 and all(32<=x<127 for x in raw),"unexpected non-ASCII lookup key")
    return raw.decode()


def run(m,rec,tree,stub,*,midr=None):
    import unicorn as u
    from unicorn import arm64_const as arm
    require(u.__version__=="2.1.4" and stub in STUBS and 0<len(tree)<0x10000,"unsupported CP11 replay")
    rtc=len(tree)==TREE_PINS[True][0]
    require(hashlib.sha256(normalized_tree(tree,rtc)).hexdigest()==NORMALIZED[rtc],
            "Apple tree differs outside the reviewed variable payloads")
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    if midr is not None: c.cpr_write(3,0,0,0,0,midr)
    va=lambda pa: pa-PA+VP
    phys=lambda addr: addr-VP+PA
    sym=lambda name: symbol(m,name)
    db=[(int(s["vm"],0),s["bytes"],s["name"]) for s in rec["segments"]]
    lo,hi=min(v for v,n,k in db),max(v+n for v,n,k in db)
    require(hi-lo<48<<20 and hi==va(TREE),"unexpected model size")
    c.mem_map(lo,hi-lo)
    for v,_,off,n in segments(m):
        if n: c.mem_write(v,m.data[off:off+n])
    c.mem_map(va(TREE),0x10000)
    c.mem_write(va(TREE),bytes(tree))
    c.mem_map(va(BOOT),0x4000)
    ba=bytearray(0x480)
    struct.pack_into("<HH4x4Q",ba,0,2,2,VP,PA,1<<30,TOP)
    struct.pack_into("<6Q",ba,0x28,*VIDEO)
    struct.pack_into("<QI",ba,0x60,va(TREE),len(tree))
    ba[0x6c:0x6c+len(CMD)]=CMD
    struct.pack_into("<Q",ba,0x478,1<<30)
    c.mem_write(va(BOOT),bytes(ba))
    c.mem_map(stub&~4095,PAGE)
    slot=sym("_loader_stub_slot")
    mask=b"XNULDRST"+bytes(24)
    require(bytes(c.mem_read(slot,32))==mask,"unexpected initial stub slot")
    c.mem_write(slot+8,struct.pack("<3Q",stub,11,(PA-VP)&U64))
    site=check_entry(m.data,rec,m.data.index(mask),5)[5]
    for v in sorted({site&~4095,slot&~4095}):
        c.mem_map(phys(v),PAGE)
        c.mem_write(phys(v),bytes(c.mem_read(v,PAGE)))
    op=struct.unpack("<5I",bytes(c.mem_read(sym("common_start"),20)))
    require(op[-1]==0xd5182041 and all(x&0xff80001f==0xf2800001 for x in op[:4]) and
            {x>>21&3 for x in op[:4]}==set(range(4)),"unrecognized TCR setup")
    tcr=sum((x>>5&0xffff)<<(16*(x>>21&3)) for x in op[:4])
    c.reg_write(arm.UC_ARM64_REG_PSTATE,0x3c5)
    c.cpr_write(3,0,2,0,2,tcr)
    c.reg_write(arm.UC_ARM64_REG_SP,sym("_intstack_top"))
    for i,v in ((20,BOOT),(21,0),(22,VP),(23,PA),(30,sym("_arm_init"))):
        c.reg_write(getattr(arm,f"UC_ARM64_REG_X{i}"),v)
    x0,x1,x2=(getattr(arm,f"UC_ARM64_REG_X{i}") for i in range(3))
    critical={sym(n):n for n in ("_arm_init","_loader_checkpoint","_cpu_data_init","_PE_init_platform",
        "_SecureDTInit","_pe_identify_machine","_pe_arm_get_soc_base_phys","_pe_init_debug",
        "_loader_jump","_gic_v3_irq_quiesce")}
    forbid={sym(n):n for n in ("_configure_timer_apple_regs","_pe_arm_init_interrupts","_ml_io_map",
        "_gic_v3_irq_cpu_init","_gic_v3_irq_cpu_shutdown","_halt_all_cpus","_IOFindBSDRoot","_mdevadd","_panic")}
    calls={sym(n):n for n in ("_SecureDTFindEntry","_SecureDTLookupEntry","_SecureDTGetProperty")}
    executable=[(a,b) for a,b,off in m.exec_segments]
    writes={"__DATA_CONST","__DATA","__KLDDATA","__BOOTDATA","__LASTDATA_CONST"}
    seq,keys,checkpoints=[],set(),[]
    counts=dict(instructions=0,adt_reads=0,boot_args_reads=0,identity_reads=0)
    write_sections=set()
    fixups=[]
    patch_pc=sym("_ml_static_if_entry_patch")+0x40
    boundaries={}
    reg_ops={}
    all_system={}
    sys_by_stage={k:set() for k in ("pre_cp10","cp10_to_cp11","cp11_return")}
    midr_history=[]
    midr_value=None
    midr_kill=None
    reg_reads={}
    reg_read_sites={}
    var_reads={"random_seed":0,"boot_epoch":0}
    reg_writes={}
    pending_mrs=None
    gprs=[getattr(arm,f"UC_ARM64_REG_X{i}") for i in range(31)]
    def code(uc,addr,size,_):
        nonlocal pending_mrs,midr_value,midr_kill
        counts["instructions"]+=1
        require(uc.reg_read(arm.UC_ARM64_REG_PSTATE)&0x80,f"IRQ unmasked at {addr:#x}")
        if pending_mrs:
            reg,index=pending_mrs
            result=uc.reg_read(gprs[index]) if index<31 else 0
            reg_reads.setdefault(reg,set()).add(result)
            if reg=="MIDR_EL1": midr_value=result
            pending_mrs=None
        if midr_value is not None and midr_kill is None:
            midr_history.append(addr)
            if addr==MIDR_LAST:
                midr_kill=addr
            else:
                require(uc.reg_read(gprs[12])==midr_value,"MIDR value overwritten early")
        if addr not in reg_ops:
            insn,=struct.unpack("<I", bytes(uc.mem_read(addr,4)))
            if insn>>24==0xd5: all_system[addr]=insn
            op=insn & 0xfff00000
            if op in (0xd5300000,0xd5100000):
                fields=(insn>>19&3,insn>>16&7,insn>>12&15,insn>>8&15,insn>>5&7)
                name=SYS_NAMES.get(fields,"S%d_%d_C%d_C%d_%d" % fields)
                reg_ops[addr]=(name,insn&31,op==0xd5300000)
            else:
                reg_ops[addr]=None
        if addr in all_system:
            phase="pre_cp10" if not checkpoints else ("cp10_to_cp11" if checkpoints[-1]==10 else "cp11_return")
            sys_by_stage[phase].add((hex(addr),hex(all_system[addr])))
        if reg_ops[addr]:
            reg,index,is_read=reg_ops[addr]
            if is_read:
                reg_read_sites.setdefault(reg,set()).add(addr)
                pending_mrs=(reg,index)
            else:
                reg_writes.setdefault(reg,set()).add(uc.reg_read(gprs[index]) if index<31 else 0)
        require(addr not in forbid,f"unqualified path {forbid.get(addr)}")
        require(any(a<=addr<b for a,b in executable) or phys(site)<=addr<phys(site)+0x100,
                f"instruction fetch outside known text at {addr:#x}")
        n=critical.get(addr)
        if n:
            seq.append(n)
            if n=="_arm_init": require(uc.reg_read(x0)==va(BOOT),"incorrect virtual boot arguments")
            if n=="_loader_checkpoint":
                cp=uc.reg_read(x0)
                checkpoints.append(cp)
                require(cp in (10,11),"unexpected checkpoint")
                if cp==11:
                    for label,fmt in (("_DTRootNode","Q"),("_DTSize","Q"),("_DTEnd","Q"),("_DTInitialized","I")):
                        boundaries[label]=struct.unpack("<"+fmt,bytes(uc.mem_read(
                            sym(label),struct.calcsize(fmt))))[0]
            if n=="_PE_init_platform": require(uc.reg_read(x0)==0,"late PE path entered")
            if n=="_SecureDTInit":
                require(uc.reg_read(x0)==va(TREE) and uc.reg_read(x1)==len(tree),"incorrect DT initialization")
        look=calls.get(addr)
        if look=="_SecureDTFindEntry": keys.add(("find",cstring(uc,uc.reg_read(x0)),cstring(uc,uc.reg_read(x1))))
        elif look=="_SecureDTLookupEntry": keys.add(("lookup",cstring(uc,uc.reg_read(x1))))
        elif look=="_SecureDTGetProperty": keys.add(("property",cstring(uc,uc.reg_read(x1))))
    def access(uc,kind,addr,size,value,_):
        if lo<=addr and addr+size<=hi:
            if kind==u.UC_MEM_WRITE:
                seg=next((name for v,n,name in db if v<=addr and addr+size<=v+n),None)
                if seg=="__TEXT_EXEC":
                    # The linked static-if initializer patches only entries from its
                    # __BOOTDATA,__static_if table. This happens before CP10.
                    field=uc.reg_read(x0)
                    require(not checkpoints and size==4 and uc.reg_read(arm.UC_ARM64_REG_PC)==patch_pc and
                            0xfffffff0092f4000<=field<=0xfffffff009336cb0-16 and
                            bytes(uc.mem_read(patch_pc,4))==struct.pack("<I",0xb9000109),
                            "unexpected executable text write")
                    relative,target=struct.unpack("<iI",bytes(uc.mem_read(field,8)))
                    expected=(0x14000000 | (target>>2 & 0x3ffffff)) if uc.reg_read(x1) else 0xd503201f
                    require(addr==field+relative and value==expected,"incorrect static-if fixup")
                    fixups.append(addr)
                else:
                    require(seg in writes,f"unexpected XNU segment write {seg} at {addr:#x}")
                write_sections.add(seg)
            return
        if kind==u.UC_MEM_READ:
            for start,end,label in [(va(TREE),va(TREE)+len(tree),"adt_reads"),
                                    (va(BOOT),va(BOOT)+len(ba),"boot_args_reads"),
                                    (phys(slot),phys(slot)+32,"identity_reads")]:
                if start<=addr and addr+size<=end:
                    counts[label]+=1
                    if label=="adt_reads":
                        off=addr-va(TREE)
                        for name,a,b in [("random_seed",968,1032),("boot_epoch",1356,1364)]:
                            if (name=="random_seed" or len(tree)==TREE_PINS[True][0]) and off<b and a<off+size:
                                var_reads[name]+=1
                    return
        raise ValueError(f"unqualified data access ({kind},{addr:#x},{size})")
    c.hook_add(u.UC_HOOK_CODE,code)
    c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    try:
        c.emu_start(phys(site),stub,count=4000000,timeout=15000000)
    except u.UcError as e:
        raise ValueError(f"CP11 replay stopped at {c.reg_read(arm.UC_ARM64_REG_PC):#x}: {e}") from e
    require(c.reg_read(arm.UC_ARM64_REG_PSTATE)&0x80, "IRQ unmasked at EFI boundary")
    require(c.reg_read(arm.UC_ARM64_REG_PC)==stub and checkpoints==[10,11],"did not return from CP11")
    needed=["_arm_init","_loader_checkpoint","_cpu_data_init","_PE_init_platform","_SecureDTInit",
            "_pe_identify_machine","_pe_arm_get_soc_base_phys","_pe_init_debug","_loader_checkpoint",
            "_loader_jump","_gic_v3_irq_quiesce"]
    require(seq==needed,"unexpected initialization order")
    require(boundaries=={"_DTRootNode":va(TREE),"_DTSize":len(tree),"_DTEnd":va(TREE)+len(tree),
                         "_DTInitialized":1} and counts["adt_reads"]>0,"XNU did not establish the DT bounds")
    require(("lookup","/cpus") in keys and ("lookup","/chosen") in keys and
            ("property","timebase-frequency") in keys and ("property","debug-enabled") in keys and
            ("property","RAMDisk") not in keys and ("lookup","/chosen/memory-map") not in keys,
            "unexpected native DT queries before CP11")
    abi=[c.reg_read(getattr(arm,f"UC_ARM64_REG_X{i}")) for i in range(5)]
    require(abi==[phys(sym("_loader_log")),0,2,11,0] and bytes(c.mem_read(sym("_gicd_base"),8))==bytes(8),
            "incorrect reason, checkpoint, log, or controller state at EFI entry")
    l1,l2=sym("_loader_l1"),sym("_loader_l2")
    pg=lambda v: struct.unpack("<512Q",bytes(c.mem_read(v,PAGE)))
    p1,p2=pg(l1),pg(l2)
    leaf=p2[stub>>21&511]
    require(c.reg_read(arm.UC_ARM64_REG_TTBR0_EL1)==phys(l1) and
            sum(bool(x) for x in p1)==sum(bool(x) for x in p2)==1 and p1[stub>>30]==phys(l2)|3 and
            leaf&3==1 and leaf&1<<10 and leaf&0x0000ffffffe00000==stub&~(BLOCK-1),"bad return table")
    # The 56 linked instructions have also been independently disassembled. None
    # names W12/X12 until an LDR X12,[X10,#8] overwrites it without reading it.
    pcs=sorted({v if v>=VP else va(v) for v in midr_history})
    midr_code=hashlib.sha256(b"".join(struct.pack("<Q",v)+bytes(c.mem_read(v,4)) for v in pcs)).hexdigest()
    require(midr_kill==MIDR_LAST and len(pcs)==56 and midr_code==MIDR_CODE and
            bytes(c.mem_read(MIDR_LAST,4))==struct.pack("<I",0xf940054c),"unreviewed live MIDR use")
    require(not any(var_reads.values()),"XNU read a variable counter or RTC payload")
    require(sys_by_stage["cp10_to_cp11"]=={(hex(a),"0xd503201f") for a in
            (0xfffffff00754aae4,0xfffffff00754aae8,0xfffffff00754aaec)},
            "new privileged instruction between CP10 and CP11")
    return dict(stub=hex(stub),checkpoint=11,reason=2,actually_executed=seq,queries=sorted(keys),
                counts=counts,kernel_write_sections=sorted(write_sections),
                irq_masked_every_instruction=True,framebuffer_accessed=False,modeled_video=list(VIDEO),
                adt_variable_payload_reads=var_reads,
                system_instructions_by_stage={k:sorted(v) for k,v in sys_by_stage.items()},
                midr_first_overwrite=hex(midr_kill) if midr_kill else None,
                midr_live_instruction_count=len(pcs),midr_live_code_sha256=midr_code,
                cp10_to_cp11_sysregs_written=[],cp10_to_cp11_sysregs_read=[],
                sampled_system_read_sites={k:[hex(x) for x in sorted(v)] for k,v in reg_read_sites.items()},
                sampled_system_reads={k:sorted(v) for k,v in reg_reads.items()},
                sampled_system_writes={k:sorted(v) for k,v in reg_writes.items()},
                reviewed_pre_cp10_text_fixups=len(fixups),no_guest_helper_calls_mocked=True,
                unwritten_and_guarded_adt=bool(counts["adt_reads"]),native_ramdisk_property_read=False,
                gic_initialized=False,device_mmio=False,hardware_tested=False,efi_stub_executed=False)


def normalized_tree(tree,rtc):
    """Normalize only the two named leaf payloads at their pinned structure offsets."""
    length, _ = TREE_PINS[rtc]
    require(len(tree)==length, "wrong complete no-root Apple tree size")
    buf=bytearray(tree)
    leaves=[(968,"random-seed",64)]
    if rtc:
        leaves.append((1356,"boot-epoch",8))
    for at,name,n in leaves:
        require(bytes(buf[at-36:at])==struct.pack("<32sI",name.encode(),n),
                "variable property header mismatch")
        buf[at:at+n]=bytes(n)
    return bytes(buf)


def trees(no_rtc,rtc):
    out=[]
    for flag,path in [(False,no_rtc),(True,rtc)]:
        raw=read_bounded(path,0x10000)
        expected=TREE_PINS[flag]
        require((len(raw),hashlib.sha256(raw).hexdigest())==expected,"unreviewed reference Apple tree")
        norm=hashlib.sha256(normalized_tree(raw,flag)).hexdigest()
        require(norm==NORMALIZED[flag], "changed normalized reference tree")
        out.append((flag,raw,norm))
    return out



def efi_pairs(raw):
    """Check actual linked MRS/STR and LDR/MSR pairs at matching saved-context slots."""
    require(0x400<=len(raw)<=2<<20 and raw[:2]==b"MZ","invalid EFI container")
    pe,=struct.unpack_from("<I",raw,60)
    require(pe+24<=len(raw) and raw[pe:pe+4]==b"PE\0\0" and
            struct.unpack_from("<H",raw,pe+4)[0]==0xaa64,"not AArch64 PE")
    n,=struct.unpack_from("<H",raw,pe+6)
    opt,=struct.unpack_from("<H",raw,pe+20)
    at=pe+24+opt
    require(0<n<=32 and at+40*n<=len(raw) and struct.unpack_from("<H",raw,pe+24)[0]==0x20b,"bad PE table")
    code=[]
    for i in range(n):
        p=at+i*40
        if raw[p:p+8]==b".text\0\0\0":
            actual,_,count,off=struct.unpack_from("<4I",raw,p+8)
            require(0<actual<=count and off+count<=len(raw) and struct.unpack_from("<I",raw,p+36)[0]&0x20000000,
                    "EFI code section is invalid")
            code.append(raw[off:off+actual])
    require(len(code)==1,"expected one PE code section")
    code=code[0]
    slots=(("TTBR0_EL1",(3,0,2,0,0),0,0x00,0x00),
           ("TCR_EL1",(3,0,2,0,2),8,0x10,0x10),
           ("CPACR_EL1",(3,0,1,0,2),40,0x30,0x28),
           ("DAIF",(3,3,4,2,1),64,0x48,0x108),
           ("CNTV_CTL_EL0",(3,3,14,3,1),72,0x50,0xd4),
           ("TPIDR_EL1",(3,0,13,0,4),280,0x68,0x74),
           ("TPIDR_EL0",(3,3,13,0,2),288,0x70,0x7c),
           ("TPIDRRO_EL0",(3,3,13,0,3),296,0x78,0x84))
    pairs={}
    for name,(op0,op1,crn,crm,op2),slot,delta_s,delta_r in slots:
        spec=op0<<19|op1<<16|crn<<12|crm<<8|op2<<5|9
        save=struct.pack("<II",0xd5200000|spec,0xf9000149|slot//8<<10)
        restore=struct.pack("<II",0xf9400149|slot//8<<10,0xd5000000|spec)
        if name=="TTBR0_EL1":
            require(code.count(save)==code.count(restore)==1,"ambiguous return code")
            sa,ra=code.index(save),code.index(restore)
            require(0<ra-sa<0x400 and sa%4==ra%4==0,"return blocks are inconsistent")
        require(code[sa+delta_s:sa+delta_s+8]==save and code[ra+delta_r:ra+delta_r+8]==restore,
                "unmatched EFI state save/restore for "+name)
        pairs[name]=slot
    return pairs


def later_ramdisk_consumer(m):
    vm,body=m.body("_IOFindBSDRoot")
    refs={}
    for i,(w,) in enumerate(struct.iter_unpack("<I",body)):
        if w&0x9f000000!=0x90000000: continue
        raw=(w>>5&0x7ffff)<<2 | (w>>29&3)
        page=((vm+4*i)&~4095)+((raw-(1<<21) if raw>>20 else raw)<<12)
        add,=struct.unpack_from("<I",body,i*4+4)
        if add&0xffc00000!=0x91000000 or add>>5&31!=w&31: continue
        dest=page+(add>>10&0xfff)
        for va,size,off,count in segments(m):
            if va<=dest<va+count:
                s=m.data[off+dest-va:off+dest-va+24].split(b"\0",1)[0]
                if s in (b"RAMDisk",b"RAMDisk1",b"/chosen/memory-map"):
                    refs[s.decode()]=hex(vm+4*i)
                break
    require(refs=={"/chosen/memory-map":"0xfffffff007bf6ecc","RAMDisk":"0xfffffff007bf6ef4",
            "RAMDisk1":"0xfffffff007bf6f50"} and {"_mdevadd","_ml_static_ptovirt"}<=m.edges("_IOFindBSDRoot"),
            "native RAMDisk consumer changed")
    return refs

def audit(kernel,manifest,fdt,no_rtc_tree,rtc_tree):
    m=MachO(kernel)
    rec=reviewed_profile(manifest,m)
    freq=timer_frequency(fdt)
    efi=read_bounded(Path(manifest).with_name("ace6-xnu26.efi"),2<<20)
    sha=hashlib.sha256(efi).hexdigest()
    meta=json.loads(read_bounded(manifest,64<<10))
    require(meta["sha256"]["ace6-xnu26.efi"]==sha,"mismatched reference EFI")
    result=dict(kernel_sha256=PIN,window_bytes=1<<30,boot_command=CMD.decode(),ramdisk_present=False,
                apple_dt_source="Host runs of the complete private EFI tree writer; counter and RTC values synthesized",
                timer_hz=freq,runs=[],reference_efi_sha256=sha,reference_efi_save_restore_slots=efi_pairs(efi),
                later_native_ramdisk_consumer=later_ramdisk_consumer(m),limitations=[
                    "No live Apple-format tree, firmware return, or hardware boot was executed.",
                    "The synthetic early-boot register state and the active CPU model are explicit.",
                    "This does not qualify a container, hardware boot, RAMDisk property, or mount."])
    for flag,tree,normalized in trees(no_rtc_tree,rtc_tree):
        for stub in STUBS:
            proof=run(m,rec,tree,stub)
            proof.update(rtc_present=flag,tree_bytes=len(tree),tree_sha256=hashlib.sha256(tree).hexdigest(),
                         normalized_tree_sha256=normalized)
            result["runs"].append(proof)
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("kernel","manifest","fdt","no_rtc_tree","rtc_tree"): p.add_argument(arg,type=Path)
    args=p.parse_args()
    print(json.dumps(audit(**vars(args)),indent=2,sort_keys=True))
