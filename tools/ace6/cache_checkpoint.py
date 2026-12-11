"""Single-core, no-disk CP16 for the separately reviewed clock kernel."""
import hashlib
from pathlib import Path
import struct
import sys

from board import ROOT
from c_checkpoint import BOUNDED_MARKER,STUBS,require
from kernel_review import REGIONS,check_early_regions
from mmu import replay_tables
from sources import replace_once

RAM=ROOT/"tools/ace6/mac/ram"
if str(RAM) not in sys.path:sys.path.insert(0,str(RAM))
from clock_image_replay import CACHE_WORDS,REAL_CPU,entire_path
from loader_tree import build as build_tree
from platform_checkpoint import CMD,SIZES,TREE_HASH
from verify import MachO
import boot_progress as bp

# No candidate is accepted until two clean builds and the complete, measured
# four-way host path agree on the exact binary and the readback below.
KERNEL="2ee8225a21a24b5f3a4cbd485c8a70480d1db560f7697c030f4fc330af73ae91"
ENTRY="PLQ110 CP16 single CPU tree and original cache selectors verified."
RETURN="PLQ110 CP16 kernel cache and restored CPU registers verified."
CPU_GUARD="PLQ110 CP16 measured CPU and three cache descriptors match."
READBACK="PLQ110 CP16 cache L1D=10000 L1I=20000 L2=C00000 line=40 ways=C colors=100 page_shift=C"
INDEX=0x9031ee658
CACHE_BASE=0x903fdfcd4
CACHE_VA=0xfffffff007fdfcd4
SYMBOLS={"_arm64_eventi":(INDEX,4),"_cpuid_cache_info":(CACHE_BASE,48),
         "_cpuid_cache_info_boot_cpu":(0x9031cc7c0,8),"_PAGE_SHIFT_CONST":(0x9031cd120,4),
         "_vm_cache_geometry_colors":(0x903de06d0,4),"_plq110_clock_csselr_live":(0x903fdfcc0,4),
         "_plq110_clock_saved_csselr":(0x903fdfcc8,8),"_loader_log":(0x903ded000,4)}
KERNEL_IMAGE_RANGE=(0x903004000,0x90593c000)


def mmu(digest,r):
    expected=dict(kernel_sha256=KERNEL,host_replay="Unicorn 2.1.4",window="0x900000000",bytes=1<<30,
                  virt="0xfffffff004000000",boot_args="0x90594c000",top="0x905950000",blocks_per_alias=487,
                  table_pages=5,write_first="0x9031ce000",write_end="0x9031d20f8",
                  table_pool=["0x9031ce000","0x9031ee000"],hardware_tested=False)
    require(isinstance(KERNEL,str) and digest==KERNEL and r==expected,"unknown CP16 kernel or bootstrap")


def qualify(path,blob,record,sites):
    require(KERNEL is not None and record["kernel_sha256"]==KERNEL==hashlib.sha256(blob).hexdigest() and
            record["window_bytes"]==1<<30 and "ramdisk" not in record,"CP16 requires the qualified no-disk diagnostic")
    m=MachO(path);lo,hi=KERNEL_IMAGE_RANGE
    for name,(pa,n) in SYMBOLS.items():
        va=bp.symbol(m,name)
        require(bp.PA+va-bp.VP==pa and lo<=pa<=hi-n and
                any(v<=va and va+n<=v+size for v,size,off,fn in bp.segments(m)),
                "typed kernel readback is outside its matched symbol")
    _,stop=m.body("_loader_checkpoint")
    require(m.edges("_loader_checkpoint")=={"_loader_jump"} and
            stop.count(struct.pack("<4I",0xd5034fdf,0xa8c17bfd,0xd503205f,0x17ffffff))==1,
            "kernel no longer stops when the selected checkpoint cannot return")
    record["early_review"]=dict(kernel_sha256=KERNEL,regions=check_early_regions(blob,record))
    record["bootstrap_mmu"]=replay_tables(blob,record,sites);mmu(KERNEL,record["bootstrap_mmu"])


def validate(rec):
    mmu(rec["kernel_sha256"],rec.get("bootstrap_mmu"))
    require("ramdisk" not in rec and rec.get("early_review")==dict(kernel_sha256=KERNEL,
            regions={k:v[1] for k,v in REGIONS.items()}),"wrong CP16 vector or RAM policy")
    r=rec.get("cache_return_review",{})
    expected=[dict(stub=hex(stub),rtc=bool(i),reason=2,checkpoint=16,steps=(1271506,1272654)[i],
                   irq_masked=True,restored_selector=2,event_control=0,log_len=0,page_shift=12,colors=256,
                   cache_words=list(CACHE_WORDS)) for i in range(2) for stub in STUBS]
    require(r==dict(kernel_sha256=KERNEL,tree_sha256=list(TREE_HASH),runs=expected,
                    device_mmio=False,hardware_tested=False),"unqualified native cache return")


def build_guards(src,kernel,record,fdt):
    require(bp.timer_frequency(fdt)==19200000 and record["kernel_sha256"]==KERNEL,"wrong timer or CP16 image")
    m=MachO(kernel);trees=[build_tree(src,epoch=e) for e in (0,1700000000)];runs=[]
    for i,t in enumerate(trees):
        require(len(t)==SIZES[i] and hashlib.sha256(t).hexdigest()==TREE_HASH[i],"unknown published Apple DT")
        for a,n,name in [(968,64,b"random-seed")]+([(1356,8,b"boot-epoch")] if i else []):
            require(t[a-36:a]==struct.pack("<32sI",name,n),"different variable Apple DT field")
        for stub in STUBS:
            r=entire_path(m,record,t,stub,16,REAL_CPU);v=r["kernel_cache_record"]
            runs.append(dict(stub=r["stub"],rtc=r["rtc"],reason=r["abi"][2],checkpoint=r["abi"][3],steps=r["steps"],
                             irq_masked=r["irq_masked_every_instruction"],restored_selector=v["saved_selector"],
                             event_control=int(r["final_cntkctl"],0),log_len=r["abi"][1],page_shift=v["page_shift"],
                             colors=v["colors"],cache_words=v["cache_words"]))
    record["cache_return_review"]=dict(kernel_sha256=KERNEL,tree_sha256=list(TREE_HASH),runs=runs,
                                      device_mmio=False,hardware_tested=False);validate(record)
    h="\n".join(f"static const uint8_t plq_cache_dt{i}[]={{"+",".join(map(str,t))+"};" for i,t in enumerate(trees))
    h+="\n"+(ROOT/"devices/ace6/cache-return.h").read_text()
    (src/"cache-qualification.h").write_text(h)
    loader=src/"loader.c";early=src.parent/"devices/ace6/early-loader-entry.h"
    inc='static int\nrun_kernel(int have_checkpoint, uint64_t checkpoint)'
    replace_once(loader,inc,'#include "cache-qualification.h"\n'+inc)
    anchor='\tprint("device tree %x len %x, boot_args %x, top %x\\n", dt_pa, (uint64_t)dt_len, ba_pa, top);'
    gate=f"""    plq_cache_ready=0;
    if (checkpoint!=16 || !have_checkpoint || pi.checkpoint!=1 || rd_size || rd1_size || rd_resident ||
        win_base!=0x900000000ULL || win_size!=0x40000000ULL || phys_base!=win_base ||
        cpu_count!=1 || boot_core!=0 || this_mpidr || kernel_mpidr || !plq_cache_cpu() ||
        dt_pa!=0x90593c000ULL || ba_pa!=0x90594c000ULL || top!=0x905950000ULL ||
        ba->deviceTreeP!=0xfffffff00993c000ULL || ba->deviceTreeLength!=dt_len || w.overflow || w.depth ||
        !plq_cache_tree((const uint8_t *)(uintptr_t)dt_pa,dt_len) || ba->machineType ||
        !str_eq(ba->commandLine,"{CMD}") || ba->video.v_baseAddr!=0xfc800000ULL || ba->video.v_display!=1 ||
        ba->video.v_rowBytes!=5088 || ba->video.v_width!=1272 || ba->video.v_height!=2800 || ba->video.v_depth!=32 ||
        !plq_cache_initial()) {{ print("PLQ110 cache entry inputs differ.\\n"); return 0; }}
    plq_cache_ready=1;
    print("{ENTRY}\\n");
"""
    replace_once(loader,anchor,gate+anchor)
    mark='print("'+BOUNDED_MARKER+'\\n");'
    after=f"""if (!plq_cache_ready || options.checkpoint!=16 || loader_ctx[CTX_REASON]!=2 ||
            loader_ctx[CTX_ESR]!=16 || loader_ctx[CTX_LOG_LEN] || loader_ctx[CTX_ELR] ||
            loader_ctx[CTX_LOG_PA]!=0x903ded000ULL || win_base!=0x900000000ULL || win_size!=0x40000000ULL ||
            !plq_cache_cpu() || READ_SYSREG(SCTLR_EL1)!=loader_ctx[CTX_SCTLR] ||
            READ_SYSREG(TTBR0_EL1)!=loader_ctx[CTX_TTBR0] || READ_SYSREG(TTBR1_EL1)!=loader_ctx[CTX_TTBR1] ||
            READ_SYSREG(TCR_EL1)!=loader_ctx[CTX_TCR] || !plq_cache_readback()) {{
            print("PLQ110 cache exit state differs.\\n"); return invalid;
        }}
        plq_cache_ready=0;
        print("{RETURN}\\n");
        """
    replace_once(early,mark,after+mark)


def decode(rows,token):
    from watch_log import decode as base_decode
    from irq_observe import parse as gic
    from virtual_timer import cpu_inventory
    data,result=base_decode(rows,token,16)
    if result["result"]=="PASS":
        fields=gic(data,16);cpu=cpu_inventory(data)
        require(not fields["changed_fields"] and cpu["csselr"]==2 and cpu["cntkctl"]==0 and
                cpu["ccsidr"]=={str(k):v for k,v in REAL_CPU["CCSIDR_EL1"].items()} and
                all(cpu[k]==REAL_CPU[r] for k,r in (("midr","MIDR_EL1"),("mpidr","MPIDR_EL1"),
                    ("dfr0","ID_AA64DFR0_EL1"),("mmfr2","ID_AA64MMFR2_EL1"),("isar0","ID_AA64ISAR0_EL1"),
                    ("clidr","CLIDR_EL1"))),"CPU or GIC samples do not corroborate the returned cache data")
        result.update(gic=fields,cpu_inventory=cpu,kernel_l1d_bytes=65536,kernel_l1i_bytes=131072,
                      kernel_l2_bytes=12582912,cache_line_bytes=64,l2_ways=12,page_shift=12,vm_cache_colors=256,
                      selector_restored=True,clock_control_unchanged=True,root_present=False,user_process=False)
    return data,result
