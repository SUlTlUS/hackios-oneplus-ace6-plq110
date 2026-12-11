"""Generate CP31 guards for the 6 GiB window and the dedicated 4 MiB RAM carrier."""

from pathlib import Path
import struct

from clock_checkpoint import (CP31_ENTRY,CP31_RETURN,GENERIC,ROOT, _trees,bp,inspect,validate,require)


def build_root_guards(src,kernel,inspection,fdt,root_disk):
    src=Path(src)
    early=src.parent/"devices/ace6/early-loader-entry.h";loader=src/"loader.c"
    raw=bp.read_bounded(loader,1<<20).decode("utf-8");entry=bp.read_bounded(early,128<<10).decode("utf-8")
    inc='#include "../devices/ace6/early-loader-contract.h"'
    anchor='\tprint("device tree %x len %x, boot_args %x, top %x\\n", dt_pa, (uint64_t)dt_len, ba_pa, top);'
    generic='print("'+GENERIC+'\\n");'
    flag='if (loader_ctx[CTX_REASON] == 2 && loader_ctx[CTX_ESR] == options.checkpoint) {'
    require(raw.count(inc)==raw.count(anchor)==entry.count(generic)==entry.count(flag)==1 and
            0<entry.index(generic)-entry.index(flag)<320 and not (src/"clock-tree.h").exists(),
            "root clock guards require unique, unmodified private insertion sites")
    pair=_trees(src,True);proof=inspect(inspection,kernel,pair,fdt,root_disk,31)
    validate({**inspection,"clock_return_review":proof},31)
    for i,tree in enumerate(pair):
        at=10528 if i else 10484
        require(tree[at-36:at+16]==struct.pack("<32sIQQ",b"RAMDisk",16,bp.TREE,bp.ROOT_SIZE),
                "root clock tree has no exact RAMDisk range")
    literal=lambda t:",".join(hex(x) for x in t)
    h="\n".join(f"static const uint8_t plq110_clock_dt{i}[]={{"+literal(t)+"};" for i,t in enumerate(pair))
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
    return base==0x900000000ULL && bytes==0x180000000ULL && !(p&3) &&
           p>=base && p-base<=bytes-4 && p>=0x903004000ULL && p<=0x90593c000ULL-4;
}
static uint32_t plq110_clock_index(void) {
    return *(const volatile uint32_t *)(uintptr_t)0x9031ee658ULL;
}
"""
    gate=f"""    plq110_clock_ready=0;
    if(checkpoint!=31 || !have_checkpoint || pi.checkpoint!=1 || rd_size!=0x400000ULL ||
       rd_pa!=0x90593c000ULL || rd1_size || rd_resident ||
       cpu_count!=1 || boot_core!=0 || kernel_mpidr || this_mpidr ||
       READ_SYSREG(CurrentEL)!=4 || READ_SYSREG(MIDR_EL1)!=0x514f0014ULL ||
       READ_SYSREG(MPIDR_EL1)!=0x80000000ULL || READ_SYSREG(CNTFRQ_EL0)!=19200000 || READ_SYSREG(CNTKCTL_EL1)!=0 ||
       !plq110_clock_range(win_base,win_size) || phys_base!=win_base || w.overflow || w.depth ||
       dt_pa!=0x905d3c000ULL || ba_pa!=0x905d4c000ULL || top!=0x905d50000ULL ||
       ba->virtBase!=0xfffffff004000000ULL || ba->physBase!=win_base || ba->memSize!=win_size ||
       ba->memSizeActual!=win_size || ba->topOfKernelData!=top || ba->bootFlags || ba->machineType ||
       ba->deviceTreeP!=0xfffffff009d3c000ULL || ba->deviceTreeLength!=dt_len ||
       !str_eq(ba->commandLine,"debug=0x8 rd=md0 cpus=1 bootcpu=0 -v") ||
       ba->video.v_baseAddr!=0xfc800000ULL || ba->video.v_display!=0 || ba->video.v_rowBytes!=5088 ||
       ba->video.v_width!=1272 || ba->video.v_height!=2800 || ba->video.v_depth!=32 ||
       !plq110_clock_tree((const uint8_t *)(uintptr_t)dt_pa,dt_len) || plq110_clock_index()!=0xffffffffU) {{
        print("PLQ110 root CP31 configuration rejected before XNU.\\n"); return 0;
    }}
    plq110_clock_ready=1;
    print("{CP31_ENTRY}\\n");
"""
    post=f"""if(options.checkpoint!=31 || plq110_clock_ready!=1 || !plq110_clock_range(win_base,win_size) ||
            loader_ctx[CTX_REASON]!=2 || loader_ctx[CTX_ESR]!=31 || loader_ctx[CTX_LOG_LEN]!=0 ||
            loader_ctx[CTX_LOG_PA]!=0x903ded000ULL || loader_ctx[CTX_ELR]!=0 ||
            READ_SYSREG(CurrentEL)!=4 || READ_SYSREG(MIDR_EL1)!=0x514f0014ULL ||
            READ_SYSREG(MPIDR_EL1)!=0x80000000ULL || READ_SYSREG(CNTKCTL_EL1)!=0 ||
            plq110_clock_index()!=4U) {{
            print("PLQ110 root CP31 post-return evidence mismatch.\\n"); return invalid;
        }}
        plq110_clock_ready=0;
        print("{CP31_RETURN}\\n");
        """
    (src/"clock-tree.h").write_text(h+"\n",encoding="utf-8")
    loader.write_text(raw.replace(inc,inc+'\n#include "clock-tree.h"').replace(anchor,gate+anchor),encoding="utf-8")
    early.write_text(entry.replace(generic,post+generic),encoding="utf-8")
    inspection["clock_return_review"]=proof
    return proof
