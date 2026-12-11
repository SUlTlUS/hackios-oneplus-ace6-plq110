"""Decode the PLQ110 4 MiB read-only APFS carrier stopped at CP10."""
import re

from ram_root_contract import ENTRY_MARKER,RUNTIME_MARKER,SINGLE_CORE_MARKER,ROOT_SHA256
from watch_log import decode as decode_c


def decode(rows,token):
    blob,proof=decode_c(rows,token,10)
    if proof["result"]!="PASS": return blob,proof
    lines=blob.decode("ascii").splitlines()
    def at(expr):
        hits=[i for i,line in enumerate(lines) if re.fullmatch(expr,line,re.I)]
        if len(hits)!=1: raise ValueError("missing or ambiguous PLQ110 root record: "+expr)
        return hits[0]
    points=[at(p) for p in (
        r"RESERVE payload=c0000000 status=Success",
        r"HIGH WINDOW add=900000000 bytes=180000000 ABI=4",
        r"HIGH RESERVE base=900000000 bytes=180000000 status=Success",
        r"HIGH PROFILE window=900000000\.\.a80000000 ABI=4",
        re.escape(ENTRY_MARKER),
        r"DXE-owned high phys window 900000000 size 180000000",
        r"ramdisk at pa 90593c000 size 400000",
        re.escape("PLQ110 MMU boot arguments match the host page-table replay."),
        re.escape(SINGLE_CORE_MARKER),
        re.escape(RUNTIME_MARKER),
        r"device tree 905d3c000 len [1-9a-f][0-9a-f]{0,4}, boot_args 905d4c000, top 905d50000",
        re.escape("cmdline: debug=0x8 rd=md0 cpus=1 bootcpu=0 -v"),
        r"STOPPED AT CHECKPOINT 10",r"StartImage returned=Success",
    )]
    if points!=sorted(points): raise ValueError("out-of-order PLQ110 root handoff")
    return blob,dict(**proof,root_sha256=ROOT_SHA256,root_bytes=4<<20,high_window_bytes=6<<30,
                     root_copy_readback=True,apple_dt_ramdisk_verified=True,
                     root_mount_verified=False,process_execution_observed=False)
