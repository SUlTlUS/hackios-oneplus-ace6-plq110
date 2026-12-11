"""Distinguish an architectural timer deadline from physical IRQ delivery."""
import re

from irq_observe import parse as gic_pair
from watch_log import decode as decode_checkpoint

PHASES=("BEFORE","MASKED","FUTURE","EXPIRED","RESTORED")
FIELDS=("count","ctl","cval","enabled","pending","active")

def parse(data,checkpoint=10):
    g=gic_pair(data,checkpoint)
    lines=data.decode("ascii").splitlines()
    def single(expr):
        hits=[(i,m.groups()) for i,l in enumerate(lines) if (m:=re.fullmatch(expr,l))]
        if len(hits)!=1: raise ValueError("missing or repeated virtual timer record")
        return hits[0]
    guard,val=single(r"PLQ110 VT guard hz=(\d+) daif=([0-9A-Fa-f]+) group1=([0-9A-Fa-f]+) rpr=([0-9A-Fa-f]+) apr=([0-9A-Fa-f]+) edge=([01]) group=([01]) wake=([0-7])")
    if int(val[0])!=19200000 or int(val[1],16)&0xc0!=0xc0 or [int(v,16) for v in val[2:]]!=[0,255,0,0,1,6]:
        raise ValueError("timer preconditions differ")
    pos=[];v=[]
    for phase in PHASES:
        i,vs=single("PLQ110 VT "+phase+r" count=([\da-fA-F]{1,16}) ctl=([\da-fA-F]{1,16}) cval=([\da-fA-F]{1,16}) enabled=([01]) pending=([01]) active=([01])")
        pos.append(i);v.append(dict(zip(FIELDS,(int(x,16) for x in vs))))
    end,_=single("PLQ110 VT deadline cycle and restore PASS")
    begin,_=single(f"=== Ace6 DXE launcher checkpoint {checkpoint} ===")
    if not guard<pos[0]<pos[1]<pos[2]<pos[3]<pos[4]<end<begin:
        raise ValueError("timer probe did not restore before launch")
    pending=[s["pending"] for s in v];a,m,f,x,z=v
    wait=None
    if checkpoint==31 or any(l.startswith("PLQ110 VT wait ") for l in lines):
        wi,ws=single(r"PLQ110 VT wait target=([\da-fA-F]{1,16}) actual=([\da-fA-F]{1,16}) crossed=([01])")
        target,actual,crossed=(int(k,16) for k in ws)
        if not pos[-1]<wi<end or crossed!=1 or actual!=x["count"] or actual<target or target!=f["cval"]+1920:
            raise ValueError("architectural counter did not cross the sampled deadline")
        wait=dict(target=target,actual=actual,crossed=True)
    if (any(s["enabled"] or s["active"] for s in v) or [s["ctl"] for s in v]!=[5,7,1,5,5] or
        not a["count"]<m["count"]<f["count"]<x["count"]<z["count"] or
        not a["cval"]==m["cval"]==z["cval"]<=a["count"] or
        not f["count"]<f["cval"]==x["cval"]<=x["count"] or pending[0]!=1 or pending[4]!=1 or
        g["changed_fields"]):
        raise ValueError("timer state, return or GIC readback differs")
    return dict(phases=dict(zip(PHASES,v)),clock_hz=int(val[0]),pending_samples=pending,
                pending_followed_output=pending==[1,0,0,1,1],
                original_control_and_deadline_restored=True,irq_delivered=False,
                pending_acknowledged=False,gic_mmio_writes=0,gic=g,deadline_wait=wait)

def stopped_before_launch(data,checkpoint):
    """Describe recorded samples even when a timer guard declined to enter XNU."""
    lines=data.decode("ascii").splitlines()
    if (lines[-1:]!=[f"PLQ110 CP{checkpoint} RESULT STOP"] or
        "PLQ110 VT deadline cycle and restore STOP" not in lines or
        any("DXE launcher checkpoint" in l or l.startswith("STOPPED AT CHECKPOINT ") for l in lines)):
        return None
    samples=[]
    for phase in PHASES:
        expr="PLQ110 VT "+phase+" "+" ".join(
             k+(r"=([0-9a-fA-F]{1,16})" if i<3 else r"=([01])") for i,k in enumerate(FIELDS))
        matches=[(i,m) for i,l in enumerate(lines) if (m:=re.fullmatch(expr,l))]
        if len(matches)!=1:raise ValueError("incomplete timer STOP samples")
        i,m=matches[0];samples.append((i,dict(zip(FIELDS,(int(z,16) for z in m.groups())))))
    end=lines.index("PLQ110 VT deadline cycle and restore STOP")
    indices=[i for i,_ in samples]
    if indices!=sorted(indices) or indices[-1]>=end:raise ValueError("misordered timer STOP samples")
    a,_,f,x,z=[r for _,r in samples]
    return dict(xnu_entered=False,original_control_and_deadline_restored=(a["ctl"],a["cval"])==(z["ctl"],z["cval"]),
                expired_at_sample=(x["count"]>=x["cval"] and x["ctl"]==5 and f["cval"]==x["cval"]),
                ticks_before_deadline=max(0,x["cval"]-x["count"]),irq_delivered=False)


def decode(rows,token,checkpoint=10):
    data,proof=decode_checkpoint(rows,token,checkpoint)
    if proof["result"]=="PASS":
        proof["virtual_timer"]=parse(data,checkpoint)
        proof["cpu_inventory"]=cpu_inventory(data)
    else:
        stopped=stopped_before_launch(data,checkpoint)
        if stopped is not None: proof["timer_stop"]=stopped
    return data,proof

def cpu_inventory(data):
    lines=data.decode("ascii").splitlines()
    keys=("midr","mpidr","dfr0","mmfr2","isar0","cntkctl","clidr","csselr")
    pattern=r"PLQ110 CPU inventory "+" ".join(k+r"=([\da-fA-F]{1,16})" for k in keys)
    pairs=[(i,m) for i,line in enumerate(lines) if (m:=re.fullmatch(pattern,line))]
    if len(pairs)!=1:raise ValueError("missing CPU inventory")
    pos,m=pairs[0];d=dict(zip(keys,(int(v,16) for v in m.groups())))
    if d["mpidr"]&0xff00ffffff or (d["midr"]&0xff00fff0)!=0x51000010:
        raise ValueError("inventory does not identify the boot CPU")
    selectors=[];end=False
    for level in range(7):
        kind=(d["clidr"]>>(level*3))&7
        if not kind: end=True;continue
        if end or kind>4:raise ValueError("invalid cache profile")
        if kind>=2:selectors.append(2*level)
        if kind in (1,3):selectors.append(2*level+1)
    hits=[(i,int(m[1]),int(m[2],16)) for i,line in enumerate(lines)
          if (m:=re.fullmatch(r"PLQ110 CPU cache sel=(\d{1,2}) ccsidr=([\da-fA-F]{1,16})",line))]
    before=lines.index("PLQ110 CPU cache selector restored PASS")
    if (not selectors or sorted(selectors)!=[n for _,n,_ in hits] or not pos<hits[0][0]<=hits[-1][0]<before or
          lines.count("PLQ110 CPU cache selector restored PASS")!=1):
        raise ValueError("incomplete cache selection or restoration")
    return dict(**d,ccsidr={str(n):v for _,n,v in hits},selector_restored=True)
