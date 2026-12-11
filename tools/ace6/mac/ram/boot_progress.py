"""Host-only replay of native checkpoints after platform initialization on PLQ110.

The linked XNU functions execute without host substitutes. Unmapped memory,
unsupported architectural state and interrupt delivery terminate the replay.
"""
import argparse
import bisect
from collections import defaultdict
import hashlib
import json
import re
from pathlib import Path
import struct

from cp11_replay import (BLOCK,BOOT,CMD,NORMALIZED,PAGE,PA,PIN,TREE,TREE_PINS,TOP,STUBS,VIDEO,VP,
                         SYS_NAMES,U64,check_entry,normalized_tree,read_bounded,reviewed_profile,
                         segments,symbol,timer_frequency,trees,require,efi_pairs)
from verify import MachO

ORDER=(10,11,30,31,32,33,34,35,12,40,41,42,43,44,13,14,15,16,17,18,19,20)
NAMES={**SYS_NAMES,(3,0,0,0,5):"MPIDR_EL1",(3,0,14,1,0):"CNTKCTL_EL1",
       (3,3,13,0,2):"TPIDR_EL0",(3,3,13,0,3):"TPIDRRO_EL0",(3,0,13,0,1):"CONTEXTIDR_EL1",
       (3,3,14,0,0):"CNTFRQ_EL0",(3,3,14,0,2):"CNTVCT_EL0",(3,3,14,0,1):"CNTPCT_EL0",
       (3,3,14,3,2):"CNTV_CVAL_EL0",(3,2,0,0,0):"CSSELR_EL1",(3,1,0,0,0):"CCSIDR_EL1",
       (3,1,0,0,1):"CLIDR_EL1",(3,0,2,0,1):"TTBR1_EL1",(3,0,10,2,0):"MAIR_EL1",
       (3,0,1,0,0):"SCTLR_EL1",(3,0,12,0,0):"VBAR_EL1",(3,0,0,5,0):"ID_AA64DFR0_EL1",
       (3,0,0,4,0):"ID_AA64PFR0_EL1",(3,3,14,0,6):"CNTVCTSS_EL0"}
TRACED=("_arm_init","_cpu_data_init","_PE_init_platform","_SecureDTInit","_configure_timer_apple_regs",
        "_wfe_timeout_configure","_wfe_timeout_init","_configure_misc_apple_boot_args",
        "_configure_misc_apple_regs","_check_for_failure_injection","_ml_parse_cpu_topology",
        "_thread_bootstrap","_machine_set_current_thread","_cpu_bootstrap","_rtclock_early_init",
        "_kernel_startup_bootstrap","_timer_call_init","_cpu_init","_processor_bootstrap","_arm_vm_init",
        "_serial_init","_PE_create_console","_loader_jump","_gic_v3_irq_quiesce")
FORBID=("_pe_arm_init_interrupts","_ml_io_map","_gic_v3_irq_cpu_init","_gic_v3_irq_cpu_shutdown",
        "_halt_all_cpus","_IOFindBSDRoot","_mdevadd","_panic")


class Guard(Exception):
    pass


ROOT_CMD=b"debug=0x8 rd=md0 cpus=1 bootcpu=0 -v"
ROOT_SIZE=4<<20
ROOT_SHA="83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb"
ROOT_TREES={
    False:(16424,"9da3d4702fa95dc0d234144bb52127ced131a8d5258a4b5cd75a1b69b1990bec",
           "8d2b2e76a0565d55f8adf5b70dafa1e6c2a061a46604533827438b6250988eb7"),
    True:(16468,"6be2d3a5a66d6171056f32a80f011a63fd662054325c0fae69368920241c9737",
          "c79763acf1ca562b3789b51169a23c286c1e3893754b31c7118c6bdd5c5a1aed"),
}


FEATURES=("MIDR_EL1","MPIDR_EL1","ID_AA64DFR0_EL1","ID_AA64MMFR2_EL1","ID_AA64ISAR0_EL1",
          "CNTKCTL_EL1","CLIDR_EL1","CSSELR_EL1")


def u64(v):
    if isinstance(v,str):
        require(re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}",v),"invalid register encoding")
        v=int(v,16)
    require(type(v) is int and 0<=v<=U64,"register is not an unsigned 64-bit value")
    return v


def inventory(values):
    require(set(values)==set(FEATURES)|{"CCSIDR_EL1"},"incomplete CPU inventory")
    out={k:u64(values[k]) for k in FEATURES}
    ccs=values["CCSIDR_EL1"]
    require(isinstance(ccs,dict),"cache geometry is not a selector map")
    cache={u64(k):u64(v) for k,v in ccs.items()}
    require(len(cache)==len(ccs),"duplicate cache selector")
    legal=set()
    for lev in range(7):
        ct=out["CLIDR_EL1"]>>(lev*3)&7
        if ct==0: break
        require(ct<5,"reserved cache-type encoding")
        if ct in (2,3,4):legal.add(2*lev)
        if ct in (1,3):legal.add(2*lev+1)
    require(set(cache)==legal and out["CSSELR_EL1"] in legal,"entry or cache selector inventory incomplete")
    require(out["MPIDR_EL1"]&0xff00ffffff==0,"not the primary CPU affinity")
    require((out["ID_AA64MMFR2_EL1"]>>20&15) in (0,1),"reserved CCIDX encoding")
    out["CCSIDR_EL1"]=cache
    return out


def read_inventory(log):
    lines=read_bounded(log,1<<20).decode("ascii","strict").splitlines()
    head=re.compile(r"PLQ110 CPU inventory midr=([0-9A-Fa-f]+) mpidr=([0-9A-Fa-f]+) dfr0=([0-9A-Fa-f]+) "
                    r"mmfr2=([0-9A-Fa-f]+) isar0=([0-9A-Fa-f]+) cntkctl=([0-9A-Fa-f]+) "
                    r"clidr=([0-9A-Fa-f]+) csselr=([0-9A-Fa-f]+)")
    heads=[m for line in lines if (m:=head.fullmatch(line))]
    require(len(heads)==1,"missing or ambiguous CPU inventory")
    raw=dict(zip(FEATURES,heads[0].groups()));cc={}
    for line in lines:
        if not line.startswith("PLQ110 CPU cache sel="): continue
        m=re.fullmatch(r"PLQ110 CPU cache sel=([0-9A-Fa-f]+) ccsidr=([0-9A-Fa-f]+)",line)
        require(m is not None and u64(m[1]) not in cc,"malformed or duplicate cache sample")
        cc[u64(m[1])]=m[2]
    require(lines.count("PLQ110 CPU cache selector restored PASS")==1,"CPU selector restoration unproven")
    raw["CCSIDR_EL1"]=cc
    return inventory(raw)


def geometry(raw,extended):
    line_bytes=1<<(4+(raw&7))
    ways=1+((raw>>3)&(0x1fffff if extended else 0x3ff))
    sets=1+((raw>>32&0xffffff) if extended else (raw>>13&0x7fff))
    return dict(line_bytes=line_bytes,ways=ways,sets=sets,bytes=line_bytes*ways*sets)


def compare_geometry(inv):
    extended=bool(inv["ID_AA64MMFR2_EL1"]>>20&15)
    return {str(sel):dict(architectural=geometry(raw,extended),compiled_legacy=geometry(raw,False))
            for sel,raw in sorted(inv["CCSIDR_EL1"].items())}


def compare_readback(inv,live):
    """Compare actual post-firmware readings. A match does not attest to WFE event state."""
    before=inventory(inv);after=inventory(live)
    return dict(matching=before==after,changed=[k for k in (*FEATURES,"CCSIDR_EL1") if before[k]!=after[k]],
                wfe_event_latch_observed=False)


def efi_context(raw):
    slots=efi_pairs(raw)
    for name,(crn,crm,op2),slot in (("CNTKCTL_EL1",(14,1,0),104),("CONTEXTIDR_EL1",(13,0,1),312)):
        spec=3<<19|crn<<12|crm<<8|op2<<5|9
        save=struct.pack("<II",0xd5200000|spec,0xf9000149|slot//8<<10)
        restore=struct.pack("<II",0xf9400149|slot//8<<10,0xd5000000|spec)
        require(raw.count(save)==raw.count(restore)==1 and 0<raw.index(restore)-raw.index(save)<1024,
                "unmatched firmware save/restore for "+name)
        slots[name]=slot
    return slots


def reference_profile(m,manifest,root=False):
    if not root:
        return reviewed_profile(manifest,m)
    from ram_root_contract import inspect_payload
    from c_checkpoint import validate_mmu
    j=json.loads(read_bounded(manifest,65536));rec=j["kernel"]
    require(hashlib.sha256(m.data).hexdigest()==rec["kernel_sha256"]==PIN and j["checkpoints"]==[10] and
            j["launch_checkpoint"]==10 and rec.get("ramdisk")==dict(sha256=ROOT_SHA,bytes=ROOT_SIZE,
            start=hex(TREE),device_tree=hex(TREE+ROOT_SIZE)), "incorrect RAMDisk manifest")
    validate_mmu(PIN,rec["bootstrap_mmu"],True)
    require([(int(v["vm"],0),v["bytes"],v["file_offset"],v["file_bytes"]) for v in rec["segments"]]
            ==list(segments(m)) and rec["window_bytes"]==6<<30 and int(rec["loaded_end_physical"],0)==TREE,
            "wrong root kernel placement")
    facts=inspect_payload(Path(manifest).with_name("ace6-xnu26.xnup"))
    require(facts["payload_sha256"]==j["sha256"]["ace6-xnu26.xnup"],"RAM payload mismatch")
    efi=read_bounded(Path(manifest).with_name("ace6-xnu26.efi"),2<<20)
    require(hashlib.sha256(efi).hexdigest()==j["sha256"]["ace6-xnu26.efi"] and b"debug=0x8 rd=md0 " in efi
            and facts["cmdline"]=="cpus=1 bootcpu=0 -v","wrong root EFI/payload boot command")
    return rec


def tree_profile(tree,root):
    if not root:
        rtc=len(tree)==TREE_PINS[True][0]
        require(hashlib.sha256(normalized_tree(tree,rtc)).hexdigest()==NORMALIZED[rtc],"no-root tree mismatch")
        return rtc
    rtc=len(tree)==ROOT_TREES[True][0];length,raw_sha,expected=ROOT_TREES[rtc]
    require(len(tree)==length,"wrong complete RAMDisk tree size")
    buf=bytearray(tree)
    for off,name,size in [(968,"random-seed",64)]+([(1356,"boot-epoch",8)] if rtc else []):
        require(buf[off-36:off]==struct.pack("<32sI",name.encode(),size),"changed RAMDisk tree variable header")
        buf[off:off+size]=bytes(size)
    rd=10528 if rtc else 10484
    require(buf[rd-36:rd+16]==struct.pack("<32sIQQ",b"RAMDisk",16,TREE,ROOT_SIZE) and
            hashlib.sha256(buf).hexdigest()==expected,"changed RAMDisk tree")
    return rtc


def setup(m,rec,tree,stub,target,midr,cpu_max,cntkctl):
    import unicorn as u
    from unicorn import arm64_const as arm
    require(u.__version__=="2.1.4" and stub in STUBS and target in ORDER[2:],"unsupported profile")
    root="ramdisk" in rec
    rtc=tree_profile(tree,root)
    offset=ROOT_SIZE if root else 0
    tree_pa,ba_pa,top=TREE+offset,BOOT+offset,TOP+offset
    window=rec["window_bytes"];cmd=ROOT_CMD if root else CMD
    video=(VIDEO[0],0,*VIDEO[2:]) if root else VIDEO
    va=lambda pa: pa-PA+VP
    phys=lambda a: a-VP+PA
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    if cpu_max: c.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    c.cpr_write(3,0,14,1,0,cntkctl)
    c.cpr_write(3,3,14,0,0,19200000)
    if midr is not None: c.cpr_write(3,0,0,0,0,midr)
    db=[(int(s["vm"],0),s["bytes"],s["name"]) for s in rec["segments"]]
    lo,hi=min(v for v,n,k in db),max(v+n for v,n,k in db)
    require(hi-lo<48<<20 and hi==va(TREE),"wrong guest capacity")
    c.mem_map(lo,hi-lo)
    for v,_,off,n in segments(m):
        if n: c.mem_write(v,m.data[off:off+n])
    # Keep the actual XNUP's authenticated 4 MiB APFS unmapped on purpose.
    # Any unexpected read from or write to the disk stops the CPU.
    c.mem_map(va(tree_pa),0x10000);c.mem_write(va(tree_pa),bytes(tree))
    c.mem_map(va(ba_pa),0x4000)
    ba=bytearray(0x480); struct.pack_into("<HH4x4Q",ba,0,2,2,VP,PA,window,top)
    struct.pack_into("<6Q",ba,0x28,*video)
    struct.pack_into("<QI",ba,0x60,va(tree_pa),len(tree));ba[0x6c:0x6c+len(cmd)]=cmd
    struct.pack_into("<Q",ba,0x478,window);c.mem_write(va(ba_pa),bytes(ba))
    c.mem_map(stub&~4095,PAGE)
    slot=symbol(m,"_loader_stub_slot");mask=b"XNULDRST"+bytes(24)
    require(bytes(c.mem_read(slot,32))==mask,"unexpected stub slot")
    c.mem_write(slot+8,struct.pack("<3Q",stub,target,(PA-VP)&U64))
    site=check_entry(m.data,rec,m.data.index(mask),5)[5]
    for v in sorted({site&~4095,slot&~4095}):
        c.mem_map(phys(v),PAGE);c.mem_write(phys(v),bytes(c.mem_read(v,PAGE)))
    words=struct.unpack("<5I",bytes(c.mem_read(symbol(m,"common_start"),20)))
    require(words[-1]==0xd5182041 and all(x&0xff80001f==0xf2800001 for x in words[:4]),"unknown TCR")
    tcr=sum((x>>5&0xffff)<<(16*(x>>21&3)) for x in words[:4])
    require(tcr==0x22a51a251a,"changed compiled TCR")
    c.reg_write(arm.UC_ARM64_REG_PSTATE,0x3c5);c.cpr_write(3,0,2,0,2,tcr)
    for i,v in [(20,ba_pa),(21,0),(22,VP),(23,PA),(30,symbol(m,"_arm_init"))]:
        c.reg_write(getattr(arm,f"UC_ARM64_REG_X{i}"),v)
    # Execute the linked boot-CPU setup of both stack banks. Writing PSTATE
    # with the host register API alone does not switch the dormant Unicorn bank.
    init=symbol(m,"_start_first_cpu")+0xa8
    require(bytes(c.mem_read(init,8))==struct.pack("<2I",0xd51bd07f,0xd51bd05f) and
            bytes(c.mem_read(init+0x18,8))==struct.pack("<2I",0xd50041bf,0x9100001f) and
            bytes(c.mem_read(init+0x30,8))==struct.pack("<2I",0xd50040bf,0x9100001f),
            "unreviewed linked stack initialization")
    c.emu_start(phys(init),phys(init+0x38),count=16,timeout=100000)
    require(c.reg_read(arm.UC_ARM64_REG_PC)==phys(init)+0x38 and
            c.reg_read(arm.UC_ARM64_REG_SP)==symbol(m,"_intstack_top") and
            c.reg_read(arm.UC_ARM64_REG_SP_EL1)==symbol(m,"_excepstack_top") and
            c.reg_read(arm.UC_ARM64_REG_PSTATE)&1==0, "boot stack banks not initialized")
    return c,db,lo,hi,phys(site),phys(slot),rtc,tree_pa,ba_pa,top


def run(m,rec,tree,stub,target,*,midr=None,explore=False,cpu_max=True,cntkctl=0,trace_seed_clear=False,cpu_inventory=None):
    import unicorn as u
    from unicorn import arm64_const as a
    capture=inventory(cpu_inventory) if cpu_inventory is not None else None
    if capture:
        midr,cntkctl=capture["MIDR_EL1"],capture["CNTKCTL_EL1"]
        require(target not in (15,16,17,18,19,20) or (capture["ID_AA64ISAR0_EL1"]>>20&15)>=2,
                "later linked code requires FEAT_LSE")
    c,db,lo,hi,site,slot,rtc,tree_pa,ba_pa,top=setup(m,rec,tree,stub,target,midr,cpu_max,cntkctl)
    va=lambda pa:pa-PA+VP
    phys=lambda v:v-VP+PA
    sy=lambda n:symbol(m,n)
    gp=[getattr(a,f"UC_ARM64_REG_X{i}") for i in range(31)]
    executable=[(a,b) for a,b,off in m.exec_segments]
    steps=0
    cp,route=[],[]
    time_callers=set()
    modeled=set()
    selected=capture["CSSELR_EL1"] if capture else c.cpr_read(3,2,0,0,0)
    if capture:c.cpr_write(3,2,0,0,0,selected)
    selectors=[]
    seed_writes=set()
    eventi_addr=sy("_arm64_eventi")
    eventi_at_target=None
    watched={sy(n):n for n in TRACED}
    cp_addr=sy("_loader_checkpoint");cp10fix=sy("_ml_static_if_entry_patch")+0x40
    blocked={sy(n):n for n in FORBID}
    cache={}
    pending=None
    reads=defaultdict(set);writes=defaultdict(set);misc=defaultdict(set)
    read_sites=defaultdict(set);write_sites=defaultdict(set)
    ranges={"__DATA_CONST","__DATA","__KLDDATA","__BOOTDATA","__LASTDATA_CONST"}
    counts=dict(adt=0,boot_args=0,random_seed=0,boot_epoch=0,fixups=0)
    sections=set()
    def fname(pc):
        v=pc if pc>=VP else va(pc)
        idx=bisect.bisect_right(m.starts,v)-1
        if idx<0: return "unknown"
        start=m.starts[idx]
        return "/".join(sorted(m.by_addr.get(start,["unlabeled"])))+f"+{v-start:#x}"
    def reject(msg):
        raise Guard(msg)
    def step(uc,pc,n,_):
        nonlocal steps,pending,selected,eventi_at_target
        steps+=1
        if not uc.reg_read(a.UC_ARM64_REG_PSTATE)&0x80:reject(f"IRQ unmasked at {pc:#x}")
        if not (any(a<=pc<b for a,b in executable) or site<=pc<site+0x100):reject(f"unreviewed fetch at {pc:#x}")
        if pending:
            phase,reg,index=pending
            v=uc.reg_read(gp[index]) if index<31 else 0
            if capture and reg in ("MIDR_EL1","MPIDR_EL1","ID_AA64DFR0_EL1","ID_AA64ISAR0_EL1",
                                   "ID_AA64MMFR2_EL1","CLIDR_EL1","CCSIDR_EL1"):
                # The MRS instruction itself has executed. Supply the measured
                # hardware register contents before its consumer executes.
                if reg=="CCSIDR_EL1" and selected not in capture[reg]:reject("unmeasured cache selector")
                v=capture[reg][selected] if reg=="CCSIDR_EL1" else capture[reg]
                if index<31:uc.reg_write(gp[index],v)
                modeled.add(reg)
            if len(reads[(phase,reg)])<8:reads[(phase,reg)].add(v)
            pending=None
        if pc in blocked:reject("entered "+blocked[pc])
        if pc in watched:route.append(watched[pc])
        if pc==cp_addr:
            value=uc.reg_read(gp[0]);cp.append(value)
            if cp!=list(ORDER[:len(cp)]):reject(f"unexpected checkpoint sequence {cp}")
            if value==target:eventi_at_target=struct.unpack("<I",bytes(uc.mem_read(eventi_addr,4)))[0]
        phase=("return" if cp and cp[-1]==target else str(cp[-1]) if cp else "initial")
        if pc not in cache:
            op,=struct.unpack("<I",bytes(uc.mem_read(pc,4)))
            info=None
            if op&0xfff00000 in (0xd5300000,0xd5100000):
                fields=(op>>19&3,op>>16&7,op>>12&15,op>>8&15,op>>5&7)
                info=(NAMES.get(fields,"S%d_%d_C%d_C%d_%d"%fields),op&31,op&0xfff00000==0xd5300000)
            cache[pc]=(op,info)
        op,info=cache[pc]
        if info:
            reg,index,rd=info
            (read_sites if rd else write_sites)[phase,reg].add(pc)
            if rd:
                pending=(phase,reg,index)
                if reg=="CNTVCT_EL0":time_callers.add(uc.reg_read(gp[30]))
            else:
                value=uc.reg_read(gp[index]) if index<31 else 0
                writes[phase,reg].add(value)
                if reg=="CSSELR_EL1":
                    selectors.append(value);selected=value
                    if capture and selected not in capture["CCSIDR_EL1"]:reject("unmeasured CSSELR selection")
        elif op>>24==0xd5 and op!=0xd503201f: misc[phase].add((pc,op))
        elif op&0xffe00000==0xd4000000:reject(f"exception-generating instruction {op:#x}")
    def access(uc,kind,addr,n,val,_):
        if lo<=addr and addr+n<=hi:
            if kind==u.UC_MEM_WRITE:
                seg=next((name for v,l,name in db if v<=addr and addr+n<=v+l),None)
                if seg=="__TEXT_EXEC":
                    field=uc.reg_read(gp[0])
                    if cp or n!=4 or uc.reg_read(a.UC_ARM64_REG_PC)!=cp10fix or not 0xfffffff0092f4000<=field<=0xfffffff009336cb0-16:reject("unrecognized code patch")
                    rel,tgt=struct.unpack("<iI",bytes(uc.mem_read(field,8)))
                    expected=(0x14000000|(tgt>>2&0x3ffffff)) if uc.reg_read(gp[1]) else 0xd503201f
                    if addr!=field+rel or val!=expected:reject("invalid early static-if patch")
                    counts["fixups"]+=1
                elif seg not in ranges:reject(f"write to kernel section {seg} at {addr:#x}")
                sections.add(seg)
            return
        if (explore and trace_seed_clear and kind==u.UC_MEM_WRITE and va(tree_pa)+968<=addr
                and addr+n<=va(tree_pa)+1032 and val==0):
            seed_writes.update(range(addr-va(tree_pa)-968,addr+n-va(tree_pa)-968))
            return
        if kind==u.UC_MEM_READ:
            if va(tree_pa)<=addr and addr+n<=va(tree_pa)+len(tree):
                counts["adt"]+=1;off=addr-va(tree_pa)
                for key,x,y in [("random_seed",968,1032),("boot_epoch",1356,1364)]:
                    if (key=="random_seed" or rtc) and off<y and x<off+n: counts[key]+=1
                return
            if va(ba_pa)<=addr and addr+n<=va(ba_pa)+0x480:counts["boot_args"]+=1;return
            if slot<=addr and addr+n<=slot+32:return
        reject(f"unqualified RAM/MMIO access {kind} at {addr:#x} size {n}")
    fault=[]
    def invalid(uc,kind,addr,n,val,_):
        fault.append(dict(kind=kind,address=hex(addr),size=n));return False
    c.hook_add(u.UC_HOOK_CODE,step);c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    c.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    failure=None
    try:c.emu_start(site,stub,count=8_000_000,timeout=45_000_000)
    except (u.UcError,Guard) as e:failure=str(e)
    pc=c.reg_read(a.UC_ARM64_REG_PC)
    if not failure and pc!=stub:failure="instruction or timeout limit"
    if not failure and (not cp or cp[-1]!=target or len(route)<2 or route[-2:]!=["_loader_jump","_gic_v3_irq_quiesce"]):
        failure="did not take the targeted return"
    def serial(d):
        return {f"{phase}/{reg}":[hex(x) for x in sorted(v)] for (phase,reg),v in sorted(d.items())}
    res=dict(window_bytes=rec["window_bytes"],root_profile="ramdisk" in rec,
             root_apfs_sha256=ROOT_SHA if "ramdisk" in rec else None,apfs_memory_mapped=False,
             modeled_video=list((VIDEO[0],0,*VIDEO[2:]) if "ramdisk" in rec else VIDEO),
             command=(ROOT_CMD if "ramdisk" in rec else CMD).decode(),
             tree_address=hex(tree_pa),boot_args_address=hex(ba_pa),top=hex(top),cpu_model="max" if cpu_max else "default",firmware_cntkctl=hex(cntkctl),checkpoint=target,stub=hex(stub),rtc=rtc,reached=not failure,steps=steps,checkpoints=cp,
             route=route,counts=counts,write_sections=sorted(sections),failure=failure,stop_pc=hex(pc),
             stopped_in=None if pc==stub else fname(pc),faults=fault,system_reads=serial(reads),
             system_writes=serial(writes),read_sites=serial(read_sites),write_sites=serial(write_sites),
             system_other={k:[(hex(pc),hex(w)) for pc,w in sorted(v)] for k,v in misc.items()},
             no_guest_helper_calls_mocked=True,hardware_tested=False,efi_stub_executed=False,
             time_counter_callers=[hex(v) for v in sorted(time_callers)],
             arm64_eventi_at_checkpoint=eventi_at_target,arm64_eventi_virtual=hex(eventi_addr),
             arm64_eventi_physical=hex(phys(eventi_addr)),cache_selector_writes=selectors,final_cache_selector=hex(selected),seed_bytes_cleared=len(seed_writes),
             measured_cpu_inputs=capture is not None,modeled_architectural_reads=sorted(modeled),
             final_cntkctl=hex(c.cpr_read(3,0,14,1,0)),
             cntkctl_unchanged=c.cpr_read(3,0,14,1,0)==cntkctl,
             csselr_unchanged=(selected==capture["CSSELR_EL1"]) if capture else None,
             wfe_event_latch_observed=False,hardware_boot_authorized=False,
             cache_geometry=compare_geometry(capture) if capture and selectors else None,
             pre_cp5_stack_setup_instructions=14,initial_spsel=0,diagnostic_only=explore)
    if failure:
        if explore:return res
        raise ValueError(f"{failure} at {pc:#x} in {fname(pc)} after {cp}")
    abi=[c.reg_read(gp[i]) for i in range(5)]
    log_len,=struct.unpack("<I",bytes(c.mem_read(sy("_loader_log_len"),4)))
    require(abi==[phys(sy("_loader_log")),log_len,2,target,0] and
            bytes(c.mem_read(sy("_gicd_base"),8))==bytes(8),"incorrect return ABI or GIC status")
    root,nextt=sy("_loader_l1"),sy("_loader_l2")
    pg=lambda v:struct.unpack("<512Q",bytes(c.mem_read(v,PAGE)))
    p1,p2=pg(root),pg(nextt);leaf=p2[stub>>21&511]
    require(c.reg_read(a.UC_ARM64_REG_PSTATE)&0x80 and c.reg_read(a.UC_ARM64_REG_TTBR0_EL1)==phys(root) and
            sum(bool(v) for v in p1)==sum(bool(v) for v in p2)==1 and p1[stub>>30]==phys(nextt)|3 and
            leaf&3==1 and leaf&1<<10 and leaf&0x0000ffffffe00000==stub&~(BLOCK-1),"bad page table or IRQ return")
    if target==31:
        require(eventi_at_target==4 and "_wfe_timeout_configure" in route and "_wfe_timeout_init" not in route and
                not any(reg=="CNTKCTL_EL1" for _,reg in writes) and res["cntkctl_unchanged"] and
                not any(counts[k] for k in ("random_seed","boot_epoch")),"unexpected CP31 timer activity")
    res.update(abi=abi,return_tables_verified=True,gic_initialized=False,irq_masked_every_instruction=True,
               framebuffer_accessed=False,device_mmio=False)
    return res

def matrix(kernel,manifest,fdt,no_rtc_tree,rtc_tree,target,*,root=False,cpu_inventory=None,
           firmware_cntkctl=0,cpu_max=True):
    """Replay both reference Apple trees and both EFI return addresses."""
    m=MachO(kernel)
    rec=reference_profile(m,manifest,root)
    captures=read_inventory(cpu_inventory) if isinstance(cpu_inventory,(str,Path)) else cpu_inventory
    require(timer_frequency(fdt)==19200000,"unexpected timer frequency")
    efi=read_bounded(Path(manifest).with_name("ace6-xnu26.efi"),2<<20)
    res=dict(kernel_sha256=PIN,checkpoint=target,root_profile=root,window_bytes=rec["window_bytes"],
             firmware_register_slots=efi_context(efi),hardware_tested=False,hardware_boot_authorized=False,runs=[])
    for expected,f in [(False,no_rtc_tree),(True,rtc_tree)]:
        tree=read_bounded(f,65536)
        require(tree_profile(tree,root)==expected,"RTC reference tree mismatch")
        for stub in STUBS:
            r=run(m,rec,tree,stub,target,cpu_max=cpu_max,cntkctl=firmware_cntkctl,cpu_inventory=captures)
            require(not r["counts"]["random_seed"] and not r["counts"]["boot_epoch"] and r["counts"]["fixups"]==10
                    and r["irq_masked_every_instruction"] and r["return_tables_verified"],"matrix invariant failed")
            res["runs"].append(r)
    return res


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ("kernel","manifest","fdt","no_rtc_tree","rtc_tree"):ap.add_argument(key,type=Path)
    ap.add_argument("--target",type=int,choices=(31,14,15,16),required=True)
    ap.add_argument("--root",action="store_true")
    ap.add_argument("--inventory",dest="cpu_inventory",type=Path,help="bounded firmware log from the CPU survey")
    ap.add_argument("--firmware-cntkctl",type=lambda x:int(x,0),default=0)
    print(json.dumps(matrix(**vars(ap.parse_args())),indent=2,sort_keys=True))
