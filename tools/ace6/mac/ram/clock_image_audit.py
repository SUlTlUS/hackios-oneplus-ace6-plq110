"""Host-only regression review for the separately linked PLQ110 clock kernel.

No operator or packaging code imports this module. The report cannot authorize
a device boot. Check the original native board and halt paths before replaying
the candidate's early vectors and bootstrap translation tables.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

TOOLS=Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:sys.path.insert(0,str(TOOLS))

from audit import replay_stage0
from board import report
from c_checkpoint import KERNEL,require
from checkpoint import check_entry
from hardware import read_bounded
from kernel_review import check_early_regions
from loader import inspect_kernel
from mmu import replay_tables
from verify import BTI_C,MARKER,MachO,NOP,RET,verify

RESTORE="_plq110_clock_restore_selector"
HASH=lambda b:hashlib.sha256(b).hexdigest()


def immediate_return(m,name):
    _,code=m.body(name)
    words=iter(struct.iter_unpack("<I",code))
    return next((w for w, in words if w not in (NOP,BTI_C)),None)==RET


def jump_calls(m):
    parts={n for n in m.syms if n=="_loader_jump" or n.startswith("_loader_jump.cold.")}
    return set().union(*(m.edges(n) for n in parts))-parts


def board_paths(m,baseline,baseline_proof):
    require(HASH(baseline.data)==KERNEL and m.data.count(MARKER)==1 and b"xnu-12377.121.6" in m.data,
            "wrong baseline or RAM build marker")
    leaves=baseline_proof["checked_disabled_entries"]
    require(all(immediate_return(m,n) for n in leaves),"UFS, watchdog or panic boundary changed")
    route_names=("_bsd_init","_halt_all_cpus","_loader_return","_loader_return_timer","_loader_stop_poll")
    def parts(img):
        return {s for s in img.syms if s in route_names or any(s.startswith(n+".cold.") for n in route_names)}
    require(parts(m)==parts(baseline)==set(baseline_proof["checked_call_sites"]),"different RAM boundary functions")
    for part in sorted(parts(m)):
        require(m.edges(part)==baseline.edges(part),"different hardware or halt targets in "+part)
    old,new=jump_calls(baseline),jump_calls(m)
    require(old=={"_gic_v3_irq_quiesce"} and new==old|{RESTORE},"unexpected targets on the return path")
    require(not m.edges(RESTORE),"cache selector restore calls another function")
    require(immediate_return(m,"_wfe_timeout_init"),"clock diagnostic still programs the event stream")
    return dict(disabled_leaves=list(leaves),matched_boundary_functions=sorted(parts(m)),
                jump_targets=sorted(new),wfe_timeout_init_returns=True)


def audit(baseline_path,candidate,inputs,root):
    baseline=MachO(baseline_path)
    require(HASH(baseline.data)==KERNEL,"uncertified RAM baseline")
    proof=verify(baseline_path);m=MachO(candidate)
    require(HASH(m.data)!=KERNEL,"expected the separately linked candidate")
    paths=board_paths(m,baseline,proof)
    native,facts=report(inputs)
    record=inspect_kernel(candidate,facts["layout"],target=1)
    early=check_early_regions(m.data,record)
    slot=m.data.index(b"XNULDRST"+bytes(24))
    sites=check_entry(m.data,record,slot,5)
    plain=replay_tables(m.data,record,sites)
    expanded=replay_stage0(m.data,sites,root,inputs,native,facts["layout"])
    require(plain["blocks_per_alias"]==487 and expanded["bootstrap_mmu"]["blocks_per_alias"]==3047 and
            (plain["table_pages"],expanded["bootstrap_mmu"]["table_pages"])==(5,15),
            "dedicated PLQ110 bootstrap translation geometry changed")
    return dict(kernel_sha256=record["kernel_sha256"],baseline_sha256=KERNEL,native_board_boundaries=paths,
                normalized_vectors=early,checkpoint_sites={str(n):hex(v) for n,v in sites.items()},
                one_gib=plain,six_gib=expanded,device_boot=False,cleared_for_boot=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("baseline","candidate","inputs","root","out"):p.add_argument("--"+n,required=True,type=Path)
    a=p.parse_args()
    output=audit(a.baseline,a.candidate,a.inputs,a.root)
    with a.out.open("x") as f:json.dump(output,f,indent=2);f.write("\n")
    print("Candidate board boundaries and both bootstrap layouts passed the host review.")
