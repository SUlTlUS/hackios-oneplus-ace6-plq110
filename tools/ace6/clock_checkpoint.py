"""Pin the PLQ110 CP31 proof and generate guards in the disposable EFI build tree."""

import hashlib
import json
from pathlib import Path
import struct
import sys

from board import ROOT
from c_checkpoint import require, validate as first_c

RAM=ROOT/"tools/ace6/mac/ram"
if str(RAM) not in sys.path:sys.path.insert(0,str(RAM))
import boot_progress as bp
from loader_tree import build
from verify import MachO

CP31_ENTRY="PLQ110 CP31 timer configuration inputs and initial event index verified."
CP31_RETURN="PLQ110 CP31 returned with event index 4 and unchanged timer control."
GENERIC="PLQ110 bounded C checkpoint returned on the boot CPU."
EVENT_VA=0xfffffff0071ee658
EVENT_PA=0x9031ee658
LOG_PA=0x903ded000
IMAGE_LO,IMAGE_END=0x903004000,0x90593c000
REAL_CPU=bp.inventory(dict(MIDR_EL1=0x514f0014,MPIDR_EL1=0x80000000,ID_AA64DFR0_EL1=0xf010305709,
    ID_AA64MMFR2_EL1=0x1221011112101011,ID_AA64ISAR0_EL1=0x1221111110212120,CNTKCTL_EL1=0,
    CLIDR_EL1=0x2000023,CSSELR_EL1=2,CCSIDR_EL1={0:0xff0000001a,1:0x1ff0000001a,2:0x3fff0000005a}))
SOURCES=(Path(__file__),RAM/"boot_progress.py",RAM/"cp11_replay.py",RAM/"irq_replay.py",RAM/"loader_tree.py",
         RAM/"verify.py")
SHA=lambda v:hashlib.sha256(v).hexdigest()


OLD_NO_ROOT_31={'boot_progress.py': 'a2f197ace4ad568329b384f9c8c362c646cb5b411ae5dc49a11d01fe4a56545c',
 'clock_checkpoint.py': 'bc4ffa80741fd00613439395e7865da9cea12ff8eaa97d2e59f55f62899fb140',
 'cp11_replay.py': '7861c8d720024f160a9ef877784e35ba45b8e83ba4f1ab67c14577a2f4050a9a',
 'irq_replay.py': 'afdf691dbcb830e2a3c55a2b697ba7de9cc7846986d4854f79bfcd8091ee5198',
 'loader_tree.py': '0990dd8ff51127f9eaa183b61e22be53d6f8fc05f671abbc55def5c316091147',
 'verify.py': '5fb1962d88863cffaa5cde64ff75b431c43026ee4f08e0e92bcb68fb6c4fcb04'}


def hashes(root=False):
    paths=SOURCES+((Path(__file__).with_name("clock_root_checkpoint.py"),) if root else ())
    return {p.name:SHA(bp.read_bounded(p,192<<10)) for p in paths}


def cpu_hash():
    return SHA(json.dumps(REAL_CPU,sort_keys=True,separators=(",",":")).encode("ascii"))


def event_symbol(m,record):
    require(SHA(m.data)==record["kernel_sha256"]==bp.PIN and bp.symbol(m,"_arm64_eventi")==EVENT_VA and
            bp.symbol(m,"_loader_log")-bp.VP+bp.PA==LOG_PA and EVENT_VA-bp.VP+bp.PA==EVENT_PA and
            int(record["loaded_start_physical"],0)==IMAGE_LO and int(record["loaded_end_physical"],0)==IMAGE_END
            and IMAGE_LO<=EVENT_PA<=IMAGE_END-4 and EVENT_PA%4==0,"unqualified CP31 probe location")
    items=[(va,off) for va,size,off,n in bp.segments(m) if va<=EVENT_VA and EVENT_VA+4<=va+n]
    require(len(items)==1,"event index is not in one file-backed segment")
    va,off=items[0];fileoff=off+EVENT_VA-va
    require(fileoff==0x1ea658 and struct.unpack_from("<I",m.data,fileoff)[0]==0xffffffff,
            "event index must start at UINT32_MAX")
    return dict(symbol="_arm64_eventi",va=hex(EVENT_VA),pa=hex(EVENT_PA),file_offset=hex(fileoff),
                bytes=4,initial=0xffffffff,expected=4)


def _trees(spec,root):
    if isinstance(spec,(tuple,list)):
        require(len(spec)==2,"expected no-RTC and RTC trees")
        return [bytes(x) if isinstance(x,(bytes,bytearray)) else bp.read_bounded(x,65536) for x in spec]
    if isinstance(spec,dict):
        return _trees(spec.get("tree_source",spec.get("tree_paths")),root)
    require(isinstance(spec,(Path,str)),"provide a staged loader source, a tree directory, or two tree paths")
    base=Path(spec)
    if not base.is_dir():
        base=base.parent
    if (base/"loader.c").is_file():
        return [build(base,root_disk=root,epoch=t) for t in (0,1700000000)]
    if (base/"xnuloader/loader.c").is_file():
        return [build(base/"xnuloader",root_disk=root,epoch=t) for t in (0,1700000000)]
    stem="root" if root else "plain"
    return [bp.read_bounded(base/f"dt-{stem}-{t}.bin",65536) for t in (0,1700000000)]


def _compact(r,cp):
    require(r["abi"]==[LOG_PA,0,2,cp,0] and r["reached"] and r["return_tables_verified"] and
            r["irq_masked_every_instruction"] and r["no_guest_helper_calls_mocked"] and
            not r["hardware_tested"] and not r["efi_stub_executed"] and not r["framebuffer_accessed"]
            and not r["device_mmio"] and not r["gic_initialized"] and not r["counts"]["random_seed"]
            and not r["counts"]["boot_epoch"] and r["arm64_eventi_at_checkpoint"]==4 and
            r["arm64_eventi_physical"]==hex(EVENT_PA) and not r["faults"],"CP return evidence failed")
    require(r["checkpoints"]==list(bp.ORDER[:bp.ORDER.index(cp)+1]),"wrong checkpoint sequence")
    if cp==31:
        require("_wfe_timeout_configure" in r["route"] and "_wfe_timeout_init" not in r["route"] and
                not any(k.endswith("/CNTKCTL_EL1") for k in r["system_writes"]) and
                r["cntkctl_unchanged"] and r["final_cntkctl"]=="0x0","CP31 changed timer control")
    return dict(stub=r["stub"],rtc=r["rtc"],checkpoint=cp,reason=2,steps=r["steps"],
                log_pa=hex(LOG_PA),log_bytes=0,validated_return_tables=True,irq_masked=True,
                hardware_tested=False,device_mmio=False,event_index=4,final_cntkctl=r["final_cntkctl"],
                variable_payload_reads=0)


def inspect(record,kernel,manifest,fdt,root_disk=None,checkpoint=31):
    """Accept two reference trees or their staged source. No EFI or device mutation."""
    root=root_disk is not None and root_disk is not False
    require((checkpoint,root) in ((31,False),(31,True),(14,False),(14,True)),"unsupported clock profile")
    first_c(record,root)
    if root:
        disk=bytes(root_disk) if isinstance(root_disk,(bytes,bytearray)) else bp.read_bounded(root_disk,bp.ROOT_SIZE)
        require(len(disk)==bp.ROOT_SIZE and SHA(disk)==bp.ROOT_SHA,"unreviewed APFS")
    require(bp.timer_frequency(fdt)==19200000,"unqualified timer frequency")
    m=MachO(kernel);symbol=event_symbol(m,record)
    pair=_trees(manifest,root);runs=[];digests=[]
    for rtc,tree in enumerate(pair):
        expected=bp.ROOT_TREES[bool(rtc)][1] if root else bp.TREE_PINS[bool(rtc)][1]
        require(bp.tree_profile(tree,root)==bool(rtc) and SHA(tree)==expected,"host trees changed")
        for stub in bp.STUBS:
            r=bp.run(m,record,tree,stub,checkpoint,cpu_inventory=REAL_CPU)
            runs.append(_compact(r,checkpoint))
        digests.append(expected)
    result=dict(kernel_sha256=bp.PIN,checkpoint=checkpoint,root=root,window_bytes=record["window_bytes"],
                source_sha256=hashes(root),cpu_inventory_sha256=cpu_hash(),symbol=symbol,runs=runs,
                tree_sha256=digests,hardware_tested=False,offline_only=checkpoint!=31)
    return result


def validate(record,checkpoint=31):
    p=record.get("clock_return_review",{});root="ramdisk" in record
    require(p.get("root") is root,"clock receipt does not match presence of the RAM disk")
    require(type(checkpoint) is int and (checkpoint,root) in ((31,False),(31,True),(14,False),(14,True)),
            "unrecognized clock profile")
    first_c(record,root)
    checked=p.get("source_sha256")==hashes(root)
    if checkpoint==31 and not root:
        checked=checked or p.get("source_sha256")==OLD_NO_ROOT_31
    require(checked and p.get("cpu_inventory_sha256")==cpu_hash() and
            p.get("kernel_sha256")==bp.PIN and p.get("checkpoint")==checkpoint and
            p.get("hardware_tested") is False and p.get("window_bytes")==record["window_bytes"] and
            p.get("offline_only") is (checkpoint!=31),"stale or incomplete clock receipt")
    require(p.get("tree_sha256")==[bp.ROOT_TREES[i][1] if root else bp.TREE_PINS[i][1] for i in (False,True)]
            and p.get("symbol")==dict(symbol="_arm64_eventi",va=hex(EVENT_VA),pa=hex(EVENT_PA),file_offset="0x1ea658",
            bytes=4,initial=0xffffffff,expected=4),"clock tree or event symbol receipt changed")
    runs=p.get("runs",[])
    require(len(runs)==4,"missing four clock runs")
    for i,r in enumerate(runs):
        steps=(([256145,256407] if root else [254818,255090]) if checkpoint==31 else ([276455,276813] if root else [273938,274312]))[i//2]
        expected=dict(stub=hex(bp.STUBS[i%2]),rtc=bool(i//2),checkpoint=checkpoint,reason=2,steps=steps,
                      log_pa=hex(LOG_PA),log_bytes=0,validated_return_tables=True,irq_masked=True,
                      hardware_tested=False,device_mmio=False,event_index=4,
                      final_cntkctl="0x0" if checkpoint==31 else "0x4c",variable_payload_reads=0)
        require(r==expected,"clock run receipt changed")
    return True


def build_guards(src,kernel,inspection,fdt,checkpoint=31,root_disk=None):
    """Mutate only the private prepared EFI tree and the supplied build inspection record."""
    require(checkpoint==31,"CP14 is offline only")
    if root_disk is not None:
        from clock_root_checkpoint import build_root_guards
        return build_root_guards(src,kernel,inspection,fdt,root_disk)
    src=Path(src);early=src.parent/"devices/ace6/early-loader-entry.h";loader=src/"loader.c"
    raw=bp.read_bounded(loader,1<<20).decode("utf-8");entry=bp.read_bounded(early,128<<10).decode("utf-8")
    inc='#include "../devices/ace6/early-loader-contract.h"'
    anchor='\tprint("device tree %x len %x, boot_args %x, top %x\\n", dt_pa, (uint64_t)dt_len, ba_pa, top);'
    generic='print("'+GENERIC+'\\n");'
    flag='if (loader_ctx[CTX_REASON] == 2 && loader_ctx[CTX_ESR] == options.checkpoint) {'
    require(raw.count(inc)==raw.count(anchor)==entry.count(generic)==entry.count(flag)==1 and
            entry.index(flag)<entry.index(generic) and (entry.index(generic)-entry.index(flag))<320 and
            not (src/"clock-tree.h").exists(),"missing unique private clock guard insertion sites")
    pair=_trees(src,False)
    review=inspect(inspection,kernel,pair,fdt,None,31)
    validate({**inspection,"clock_return_review":review},31)
    lit=lambda t:",".join(hex(x) for x in t)
    h="\n".join(f"static const uint8_t plq110_clock_dt{i}[]={{"+lit(t)+"};" for i,t in enumerate(pair))
    h+="""
static unsigned plq110_clock_ready;
static int plq110_clock_tree(const uint8_t *p,uint32_t n) {
    const uint8_t *q;
    if(n==sizeof(plq110_clock_dt0)) q=plq110_clock_dt0;
    else if(n==sizeof(plq110_clock_dt1)) q=plq110_clock_dt1;
    else return 0;
    for(uint32_t i=0;i<n;i++){
        if((i>=968 && i<1032)||(n==sizeof(plq110_clock_dt1) && i>=1356 && i<1364)) continue;
        if(p[i]!=q[i]) return 0;
    }
    return 1;
}
static int plq110_clock_range(uint64_t base,uint64_t bytes) {
    const uint64_t p=0x9031ee658ULL;
    return base==0x900000000ULL && bytes==0x40000000ULL && !(p&3) &&
           p>=base && p-base<=bytes-4 && p>=0x903004000ULL && p<=0x90593c000ULL-4;
}
static uint32_t plq110_clock_index(void) {
    return *(const volatile uint32_t *)(uintptr_t)0x9031ee658ULL;
}
"""
    gate=f"""    plq110_clock_ready=0;
    if(checkpoint!=31 || !have_checkpoint || pi.checkpoint!=1 || rd_size || rd1_size || rd_resident ||
       cpu_count!=1 || boot_core!=0 || kernel_mpidr || this_mpidr ||
       READ_SYSREG(CurrentEL)!=4 || READ_SYSREG(MIDR_EL1)!=0x514f0014ULL ||
       READ_SYSREG(MPIDR_EL1)!=0x80000000ULL || READ_SYSREG(CNTFRQ_EL0)!=19200000 || READ_SYSREG(CNTKCTL_EL1)!=0 ||
       !plq110_clock_range(win_base,win_size) || phys_base!=win_base || w.overflow || w.depth ||
       dt_pa!=0x90593c000ULL || ba_pa!=0x90594c000ULL || top!=0x905950000ULL ||
       ba->virtBase!=0xfffffff004000000ULL || ba->physBase!=win_base || ba->memSize!=win_size ||
       ba->memSizeActual!=win_size || ba->topOfKernelData!=top || ba->bootFlags || ba->machineType ||
       ba->deviceTreeP!=0xfffffff00993c000ULL || ba->deviceTreeLength!=dt_len ||
       !str_eq(ba->commandLine,"debug=0x8 cpus=1 bootcpu=0") ||
       ba->video.v_baseAddr!=0xfc800000ULL || ba->video.v_display!=1 || ba->video.v_rowBytes!=5088 ||
       ba->video.v_width!=1272 || ba->video.v_height!=2800 || ba->video.v_depth!=32 ||
       !plq110_clock_tree((const uint8_t *)(uintptr_t)dt_pa,dt_len) || plq110_clock_index()!=0xffffffffU) {{
        print("PLQ110 CP31 configuration rejected before XNU.\\n"); return 0;
    }}
    plq110_clock_ready=1;
    print("{CP31_ENTRY}\\n");
"""
    after=f"""if(options.checkpoint!=31 || plq110_clock_ready!=1 || !plq110_clock_range(win_base,win_size) ||
            loader_ctx[CTX_REASON]!=2 || loader_ctx[CTX_ESR]!=31 || loader_ctx[CTX_LOG_LEN]!=0 ||
            loader_ctx[CTX_LOG_PA]!=0x903ded000ULL || loader_ctx[CTX_ELR]!=0 ||
            READ_SYSREG(CurrentEL)!=4 || READ_SYSREG(MIDR_EL1)!=0x514f0014ULL ||
            READ_SYSREG(MPIDR_EL1)!=0x80000000ULL || READ_SYSREG(CNTKCTL_EL1)!=0 ||
            plq110_clock_index()!=4U) {{
            print("PLQ110 CP31 post-return evidence mismatch.\\n"); return invalid;
        }}
        plq110_clock_ready=0;
        print("{CP31_RETURN}\\n");
        """
    (src/"clock-tree.h").write_text(h+"\n",encoding="utf-8")
    loader.write_text(raw.replace(inc,inc+'\n#include "clock-tree.h"').replace(anchor,gate+anchor),encoding="utf-8")
    early.write_text(entry.replace(generic,after+generic),encoding="utf-8")
    inspection["clock_return_review"]=review
    return review
