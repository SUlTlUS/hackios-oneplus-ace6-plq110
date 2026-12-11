"""Validate the board's read-only GIC survey and decode its separate before/after samples."""

import re
from hardware import regs

HEX=r"([0-9a-fA-F]{1,16})"
FMT=(("D",("ctl","typer","rd","waker")),("PPI27",("group","mod","enable","pending","active","prio")),
     ("CPU",("sre","ctl","pmr","bpr","en","ap1r0","vctl","daif")))


def require(ok,msg):
    if not ok: raise ValueError(msg)


def board_inputs(nodes,regions):
    parts=[(n,p) for n,p in nodes.items() if b"arm,gic-v3" in p.get("compatible",b"").split(b"\0")]
    require(len(parts)==1,"ambiguous GICv3")
    n,p=parts[0]
    require(p.get("status",b"okay\0") in (b"okay\0",b"ok\0") and
            regs(nodes,n)==[(0x16000000,0x10000),(0x16080000,0x200000)] and
            int.from_bytes(p.get("redistributor-stride",b""),"big")==0x40000 and
            int.from_bytes(p.get("#redistributor-regions",b""),"big")==1,"unreviewed GIC mapping or stride")
    timers=[p for p in nodes.values() if b"arm,armv8-timer" in p.get("compatible",b"").split(b"\0")]
    require(len(timers)==1 and timers[0].get("interrupts",b"")[24:36]==bytes.fromhex("000000010000000b0000ff08"),
            "runtime device tree does not identify virtual timer PPI 27")
    for a in (0x16000000,0x16080000,0x16090000):
        require(any(r["address"]<=a and a+4096<=r["address"]+r["bytes"] and
                    r["hob"]=="AddDev" and r["cache"]=="NS_DEVICE" for r in regions),
                "GIC survey outside declared native device memory")
    return dict(distributor_base=0x16000000,redistributor_base=0x16080000,stride=0x40000,ppi=27,mmio_writes=0)


def parse(data,checkpoint=10):
    rows=data.decode("ascii").splitlines()
    def one(s):
        require(rows.count(s)==1,"missing/duplicate kernel return marker")
        return rows.index(s)
    stop=one(f"STOPPED AT CHECKPOINT {checkpoint}"); efi=one("StartImage returned=Success")
    require(stop<efi,"return markers are out of order")
    out={};positions=[]
    for phase in ("BEFORE","AFTER"):
        fields={}; ix=[]
        for group,keys in FMT:
            expr="PLQ110 GIC "+phase+" "+group+" "+" ".join(k+"="+HEX for k in keys)
            found=[(i,m) for i,s in enumerate(rows) if (m:=re.fullmatch(expr,s))]
            require(len(found)==1,"missing/duplicate read-only GIC sample")
            i,m=found[0];ix.append(i);fields[group]={k:int(v,16) for k,v in zip(keys,m.groups())}
        require(ix==sorted(ix),"misordered GIC sample")
        require(all(fields["PPI27"][k] in (0,1) for k in ("group","mod","enable","pending","active"))
                and fields["PPI27"]["prio"]<256 and fields["CPU"]["sre"]&1 and fields["D"]["rd"]>>32==0,
                "invalid GIC sample")
        out[phase.lower()]=fields; positions.extend(ix)
    require(positions[2]<stop<efi<positions[3],"GIC sample outside checkpoint boundaries")
    diffs=[f"{g}.{k}" for g,keys in FMT for k in keys if out["before"][g][k]!=out["after"][g][k]]
    screen=[r for r in rows if r.startswith("PLQ110 framebuffer ")]
    require(len(screen)==1,"missing/duplicate framebuffer result")
    return dict(**out,changed_fields=diffs,framebuffer=screen[0],panel_visibility_verified=False,
                kernel_gic_initialized=False)
