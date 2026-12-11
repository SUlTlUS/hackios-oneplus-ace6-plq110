"""Bind a dedicated pre-GIC CP11 binary to its host-replayed platform tree and boot arguments."""
import hashlib
import struct
import sys

from board import ROOT
from c_checkpoint import KERNEL,STUBS,require,validate as first_c
from sources import replace_once

MARKER="PLQ110 platform initialization returned on the boot CPU."
TREE_MARKER="PLQ110 published Apple tree and platform boot arguments match the CP11 replay."
TREE_HASH=("1c141a34d1e32c14b34f1fc1f2187a1d981a2498271211bd763f61aea2adf5c5",
           "91013f44dcafe208dee15a5f58dff22399b3058b5c649719a5d2a980fcde9391")
SIZES=(0x3ff4,0x4020)
CMD="debug=0x8 cpus=1 bootcpu=0"
ram=str(ROOT/"tools/ace6/mac/ram")
if ram not in sys.path: sys.path.insert(0,ram)


def build_guards(src,kernel,record,fdt):
    from loader_tree import build
    from cp11_replay import run,timer_frequency
    from verify import MachO
    first_c(record)
    require(record['kernel_sha256']==KERNEL and timer_frequency(fdt)==19200000,"different CP11 kernel or timer")
    trees=[build(src,epoch=x) for x in (0,1700000000)]
    m=MachO(kernel);runs=[]
    for i,t in enumerate(trees):
        require(len(t)==SIZES[i] and hashlib.sha256(t).hexdigest()==TREE_HASH[i],"unexpected generated PLQ110 DT")
        ranges=[(968,64)]+([(1356,8)] if i else [])
        for (offset,size),key in zip(ranges,(b'random-seed',b'boot-epoch')):
            require(t[offset-36:offset]==struct.pack('<32sI',key,size) and t.count(struct.pack('<32sI',key,size))==1,
                    "ambiguous variable DT field")
        for stub in STUBS:
            result=run(m,record,t,stub)
            require(result['cp10_to_cp11_sysregs_written']==[] and result['cp10_to_cp11_sysregs_read']==[],
                    "platform initialization changed CPU registers")
            runs.append(result)
    record["platform_return_review"]=dict(tree_sha256=list(TREE_HASH),tree_bytes=list(SIZES),runs=runs)
    validate(record)
    # No hash tolerance at runtime. Compare every header, value and padding byte,
    # except the pinned timer seed and optional boot epoch values not used before this stop.
    literal=lambda arr: ",".join(hex(v) for v in arr)
    h="\n".join(f"static const unsigned char plq110_cp11_dt{i}[]={{"+literal(t)+"};" for i,t in enumerate(trees))
    h+="""
static int plq110_cp11_tree(const uint8_t *p,uint32_t n) {
    const uint8_t *q;
    if(n==sizeof(plq110_cp11_dt0)) q=plq110_cp11_dt0;
    else if(n==sizeof(plq110_cp11_dt1)) q=plq110_cp11_dt1;
    else return 0;
    for (uint32_t i=0;i<n;i++) {
        if ((i>=968 && i<1032) || (n==sizeof(plq110_cp11_dt1) && i>=1356 && i<1364)) continue;
        if(p[i]!=q[i]) return 0;
    }
    return 1;
}
"""
    (src/"platform-tree.h").write_text(h)
    path=src/"loader.c"
    replace_once(path,'#include "../devices/ace6/early-loader-contract.h"',
                 '#include "../devices/ace6/early-loader-contract.h"\n#include "platform-tree.h"')
    anchor='\tprint("device tree %x len %x, boot_args %x, top %x\\n", dt_pa, (uint64_t)dt_len, ba_pa, top);'
    gate=f"""    if(checkpoint!=11 || !have_checkpoint || pi.checkpoint!=1 || rd_size || rd1_size || rd_resident ||
        cpu_count!=1 || boot_core!=0 || kernel_mpidr || this_mpidr || READ_SYSREG(CNTFRQ_EL0)!=19200000 ||
        dt_pa!=0x90593c000ULL || w.overflow || w.depth || !plq110_cp11_tree((const uint8_t *)(uintptr_t)dt_pa,dt_len) ||
        ba->machineType || !str_eq(ba->commandLine,"{CMD}") ||
        ba->video.v_baseAddr!=0xfc800000ULL || ba->video.v_display!=1 || ba->video.v_rowBytes!=5088 ||
        ba->video.v_width!=1272 || ba->video.v_height!=2800 || ba->video.v_depth!=32) {{
        print("PLQ110 platform arguments or Apple tree differ; skip CP11.\\n"); return 0;
    }}
    print("{TREE_MARKER}\\n");
"""
    replace_once(path,anchor,gate+anchor)


def validate(record):
    first_c(record)
    p=record.get("platform_return_review",{})
    require(p.get("tree_sha256")==list(TREE_HASH) and p.get("tree_bytes")==list(SIZES),
            "missing full CP11 Apple tree receipts")
    rs=p.get("runs",[])
    require(len(rs)==4 and all(r.get("stub")==hex(stub) and r.get("checkpoint")==11 and r.get("reason")==2 and
            r.get("no_guest_helper_calls_mocked") is True and r.get("unwritten_and_guarded_adt") is True and
            r.get("irq_masked_every_instruction") is True and r.get("framebuffer_accessed") is False and
            r.get("adt_variable_payload_reads")=={"random_seed":0,"boot_epoch":0} and
            r.get("gic_initialized") is False and r.get("device_mmio") is False and r.get("hardware_tested") is False
            for r,stub in zip(rs,STUBS*2)),"missing pre-GIC CP11 machine-code replays")
