"""Replay a separately linked clock diagnostic using captured PLQ110 CPU inputs.

This standalone host process supplements the existing decoder with the Arm
architectural name of one register. It does not change any instruction or
supply results for a guest function. The old device image contracts remain
unchanged.
"""
import argparse
import json
from pathlib import Path
import struct
from types import FunctionType
import sys

TOOLS=Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:sys.path.insert(0,str(TOOLS))
import boot_progress as b
from board import report
from c_checkpoint import require
from clock_checkpoint import REAL_CPU
from clock_image_audit import HASH,audit
from hardware import read_bounded
from loader import inspect_kernel
from verify import MachO

FEATURE=(3,0,0,7,2)
NAME="ID_AA64MMFR2_EL1"


CACHE_WORDS=(1,0,131072,0,65536,0,4,64,12,12582912,12582912,65536)


def observed_path(m,record,tree,stub,cp,raw_inventory):
    """Install passive, host-side observations when the CPU model is created."""
    import unicorn as u
    from unicorn import arm64_const as a
    require(b.NAMES.get(FEATURE) in (None,NAME),"architectural decoder conflict")
    values=[];timer=[]
    def setup(*args):
        cfg=b.setup(*args);c=cfg[0]
        va,code=m.body("_ml_get_timebase");site=va+0x1c
        require(struct.unpack_from("<I",code,0x1c)[0]==0xd53be049,"unknown CNTVCT read in the linked timebase")
        def counter(uc,pc,size,_data):
            # The linked MRS has retired. Supply a monotonic synthetic clock
            # at its sole reviewed consumer; host wall time must not affect
            # log formatting or the number of guest instructions.
            ticks=0x10000000+64*len(timer);timer.append(ticks)
            uc.reg_write(a.UC_ARM64_REG_X9,ticks)
        c.hook_add(u.UC_HOOK_CODE,counter,begin=site+4,end=site+4)
        def read_result(uc,pc,size,_data):
            if uc.reg_read(a.UC_ARM64_REG_X0)!=cp:return
            def rd(sym,fmt):
                address=b.symbol(m,sym)
                return struct.unpack(fmt,bytes(uc.mem_read(address,struct.calcsize(fmt))))
            values.append(dict(boot_cache_pointer=rd("_cpuid_cache_info_boot_cpu","<Q")[0],
                               base=b.symbol(m,"_cpuid_cache_info"),
                               cache_words=list(rd("_cpuid_cache_info","<12I")),
                               colors=rd("_vm_cache_geometry_colors","<I")[0],
                               page_shift=rd("_PAGE_SHIFT_CONST","<I")[0],
                               saved_selector=rd("_plq110_clock_saved_csselr","<Q")[0],
                               pending_selector=rd("_plq110_clock_csselr_live","<I")[0]))
        addr=b.symbol(m,"_loader_checkpoint")
        c.hook_add(u.UC_HOOK_CODE,read_result,begin=addr,end=addr)
        return cfg
    # Use the same replay implementation in its own namespace. Only the
    # architectural register dictionary and passive measurement are different.
    host=FunctionType(b.run.__code__,{**b.run.__globals__,"NAMES":{**b.NAMES,FEATURE:NAME},"setup":setup},
                      b.run.__name__,b.run.__defaults__,b.run.__closure__)
    host.__kwdefaults__=b.run.__kwdefaults__
    result=host(m,record,tree,stub,cp,cpu_inventory=raw_inventory)
    require(len(values)==1,"missing or repeated checkpoint memory observation")
    reads={pc for k,v in result["read_sites"].items() if k.endswith("/CNTVCT_EL0") for pc in v}
    require((cp==14 and not timer and not reads) or
            (cp==16 and timer and reads=={hex(m.body("_ml_get_timebase")[0]+0x1c)}),"unmodeled timebase read")
    result["host_counter_model"]=dict(first=0x10000000,increment_ticks=64,reads=len(timer),physical_timing=False)
    return result,values[0]


def entire_path(m,record,tree,stub,cp,raw_inventory):
    require(cp in (14,16) and b.inventory(raw_inventory)==REAL_CPU,"unreviewed target or CPU")
    r,values=observed_path(m,record,tree,stub,cp,raw_inventory)
    if cp==16:
        require(values["boot_cache_pointer"]==values["base"] and values["cache_words"]==list(CACHE_WORDS) and
                values["page_shift"]==(14 if "ramdisk" in record else 12) and values["colors"]==16384*64//(1<<values["page_shift"]) and
                values["pending_selector"]==0 and values["saved_selector"]==raw_inventory["CSSELR_EL1"],"native XNU cache globals differ")
        r["kernel_cache_record"]=values
    require(r["reached"] and r["return_tables_verified"] and r["irq_masked_every_instruction"] and
            r["no_guest_helper_calls_mocked"] and r["cntkctl_unchanged"] and r["csselr_unchanged"] and
            r["arm64_eventi_at_checkpoint"]==4 and not r["faults"] and not r["gic_initialized"] and
            not r["framebuffer_accessed"] and not r["device_mmio"] and not r["hardware_tested"],
            "candidate did not return with its input clock state")
    require(r["abi"]==[b.symbol(m,"_loader_log")-b.VP+b.PA,0,2,cp,0] and
            r["checkpoints"]==list(b.ORDER[:b.ORDER.index(cp)+1]) and
            not any(k.endswith("/CNTKCTL_EL1") for k in r["system_writes"]) and
            r["counts"]["random_seed"]==r["counts"]["boot_epoch"]==0,
            "unexpected interrupt, log or device-tree access")
    require(r["cache_selector_writes"]==([] if cp==14 else [0,2,1,2,2,2]),
            "unexpected cache selector write or missing restore")
    if cp==16: require(NAME in r["modeled_architectural_reads"] and
                       r["system_reads"].get("15/"+NAME)==[hex(REAL_CPU[NAME])],
                       "cache routine did not use the captured CCIDX value")
    return r


def simulate(baseline,kernel,inputs,disk,trees,cpu_log,outdir):
    outdir.mkdir(mode=0o700,parents=False,exist_ok=False)
    bootstrap=audit(baseline,kernel,inputs,disk)
    (outdir/"bootstrap.json").write_text(json.dumps(bootstrap,indent=2)+"\n")
    m=MachO(kernel);_,facts=report(inputs);rows=[]
    cpu=b.read_inventory(cpu_log)
    for root in (False,True):
        layout=facts["layout"]
        if root:layout={**layout,"kernel":dict(start=hex(b.PA),bytes=hex(6<<30),end_exclusive=hex(b.PA+(6<<30)))}
        rec=inspect_kernel(kernel,layout,1)
        require(rec["kernel_sha256"]==bootstrap["kernel_sha256"] and int(rec["loaded_end_physical"],0)==b.TREE,
                "new image does not match the reviewed Apple tree geometry")
        if root:rec["ramdisk"]=dict(sha256=b.ROOT_SHA,bytes=4<<20,start=hex(b.TREE))
        for cp in (14,16):
            for i,epoch in enumerate((0,1700000000)):
                file=trees/f"dt-{'root' if root else 'plain'}-{epoch}.bin"
                raw=read_bounded(file,0x10000)
                require(HASH(raw)==(b.ROOT_TREES if root else b.TREE_PINS)[bool(i)][1],"wrong input Apple tree")
                for stub in b.STUBS:
                    r=entire_path(m,rec,raw,stub,cp,cpu)
                    n=f"{'root' if root else 'plain'}-cp{cp}-rtc{i}-{stub:x}.json"
                    (outdir/n).write_text(json.dumps(r,indent=2)+"\n")
                    rows.append(dict(file=n,steps=r["steps"],target=cp,root=root,rtc=bool(i),stub=hex(stub),
                                     return_abi=r["abi"],cntkctl_restored=True,csselr_restored=True))
    result=dict(kernel_sha256=bootstrap["kernel_sha256"],host_replays=rows,efi_return_stub_executed=False,
                physical_boot=False,cleared_for_device=False)
    (outdir/"matrix.json").write_text(json.dumps(result,indent=2)+"\n")
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("baseline","kernel","inputs","disk","trees","cpu-log","outdir"):p.add_argument("--"+n,required=True,type=Path)
    a=p.parse_args()
    r=simulate(a.baseline,a.kernel,a.inputs,a.disk,a.trees,a.cpu_log,a.outdir)
    print(len(r["host_replays"]),"full host paths returned")
