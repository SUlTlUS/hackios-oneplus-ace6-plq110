"""Freeze one host-only CP20 RAM state from the existing, verified diagnostic boot."""
import hashlib
import json
import os
from pathlib import Path
import struct
from unittest.mock import patch

import clock_vm_replay as vm
from irq_replay import PA,VP,segments,symbol
from verify import MachO

ROOT=Path(__file__).resolve().parents[4]
B=ROOT/"out/ace6"
KDIR=B/"mac-build/clock-kernel-z9aeb6yj"
KERNEL=KDIR/"mach.plq110.clock.bin"
PAGE=4096
MASK=0x0000fffffffff000
TOP=0x905d50000
LIMIT=PA+(6<<30)
POINT=0xfffffff0075594c0
LOAD=POINT+12
VECTOR=0xfffffff00753e000
LOW=0xfffffff007543000
CUT=0x96000010    # Architectural test case: external abort on a read at current EL.
sha=lambda b:hashlib.sha256(b).hexdigest()


def need(v,msg):
    if not v:raise ValueError(msg)


def limited(path,limit):
    p=Path(path)
    need(0<p.stat().st_size<=limit and p.is_file() and not p.is_symlink(),"unqualified file "+p.name)
    return p.read_bytes()


def base_page(m,va):
    for vmaddr,count,off,sz in segments(m):
        if vmaddr<=va and va+PAGE<=vmaddr+count:
            k=va-vmaddr
            return m.data[off+k:off+min(sz,k+PAGE)].ljust(PAGE,b'\0')
    raise ValueError("outside Mach-O segments at "+hex(va))


def installed(m):
    """Execute only the two linked VBAR constructions in the physical boot alias."""
    import unicorn as u
    from unicorn import arm64_const as a
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM);c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX)
    c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL);c.reg_write(a.UC_ARM64_REG_PSTATE,0x3c5)
    c.reg_write(a.UC_ARM64_REG_X22,VP);c.reg_write(a.UC_ARM64_REG_X23,PA)
    physical=lambda v:v-VP+PA
    require_data=[(0xfffffff0075450a4,3,physical(LOW)),(0xfffffff0075453cc,5,VECTOR)]
    page=0xfffffff007545000
    c.mem_map(physical(page),PAGE);c.mem_write(physical(page),base_page(m,page))
    result=[]
    for start,count,expected in require_data:
        begin=physical(start);end=begin+count*4
        need(bytes(c.mem_read(end-4,4))==struct.pack("<I",0xd518c000),"VBAR writer changed")
        c.emu_start(begin,end,count=count)
        actual=c.cpr_read(3,0,12,0,0)
        need(actual==expected and c.reg_read(a.UC_ARM64_REG_PC)==end,"compiled VBAR differs")
        result.append(dict(msr_link_va=hex(start+4*(count-1)),msr_execution_pa=hex(end-4),value=hex(actual)))
    return result


def actual_kernel():
    need(0<KERNEL.stat().st_size<48<<20 and not KERNEL.is_symlink(),"unqualified clock Mach-O size")
    m=MachO(KERNEL)
    need(sha(m.data)==vm.PIN and symbol(m,"_ExceptionVectorsBase")==VECTOR and
         symbol(m,"_LowExceptionVectorBase")==LOW and symbol(m,"_loader_jump")==POINT,"wrong clock diagnostic")
    return m


def capture(directory):
    """Save only changed Mach-O pages and live TTBR1 table pages. No physical session is opened."""
    from unicorn import UC_HOOK_CODE
    from unicorn import arm64_const as a
    m=actual_kernel();vectors=installed(m)
    d=Path(directory);d.mkdir(mode=0o700,exist_ok=False)
    refs={};original=vm.bp.setup;vbar_writes=[]
    # Enumerate this one 21 MB Mach-O. All possible MSR VBAR, including physical fetches,
    # are watched after the earlier reconstructed pair. No build directory is searched.
    sites=[]
    for lo,hi,off in m.exec_segments:
        for j,(w,) in enumerate(struct.iter_unpack("<I",m.data[off:off+hi-lo])):
            if w&~31==0xd518c000:sites.append(lo+4*j)
    def hook(*args):
        cfg=original(*args);c=cfg[0];refs['cpu']=c
        c.cpr_write(3,0,12,0,0,int(vectors[1]['value'],16))
        def changed(uc,pc,n,_):vbar_writes.append(hex(pc))
        for va in sites:
            for at in (va,va-VP+PA):c.hook_add(UC_HOOK_CODE,changed,begin=at,end=at)
        return cfg
    with patch.object(vm.bp,"setup",hook):
        report=vm.replay(KERNEL,B/"private",KDIR/"repeatable-cp14-cp16/bootstrap.json",KDIR/"stage0-host.xnup",
             B/"mac-build/host-adt-ok-qqwm63bx/dt-root-0.bin",
             B/"observations/mac-cp10-clockcpu-ycx48nrk/round/usb/firmware.log",target=20,
             pram_efi=B/"xnu26-rootconfig/ace6-xnu26.efi",
             pram_log=B/"observations/mac-cp31-rootconfig-vlhmf2t3/round/usb/firmware.log",display_ptes=True)
    c=refs['cpu'];r=lambda name:c.reg_read(getattr(a,"UC_ARM64_REG_"+name))
    need(report['checkpoints'][-1]==20 and int(report['stop_pc'],16)==r("PC")==POINT and
         report['first_fault'] is None and not report['faults'] and not vbar_writes and
         c.cpr_read(3,0,12,0,0)==VECTOR and r("PSTATE")&0x8f==0x84,"CP20 snapshot mismatch")
    delta=bytearray()
    for va,count,off,sz in segments(m):
        for p in range(va,va+count,PAGE):
            data=bytes(c.mem_read(p,PAGE))
            if data!=base_page(m,p):
                delta.extend(struct.pack("<Q",p));delta.extend(data)
    t0,t1,tcr=(c.cpr_read(3,0,2,0,j) for j in range(3))
    need((t0,t1,tcr)==(TOP,TOP+PAGE,0x22a51a251a),"unexpected late EL1 translation")
    tables={};todo=[(t1,1)]
    while todo:
        pa,lev=todo.pop()
        if pa in tables:continue
        need(pa%PAGE==0 and TOP<=pa<=int(report['last_avail'],16)-PAGE and len(tables)<1024,"unowned table page")
        raw=bytes(c.mem_read(pa,PAGE));tables[pa]=raw
        if lev<3:
            for (entry,) in struct.iter_unpack("<Q",raw[:256*8] if lev==1 else raw):
                if entry&3==3:todo.append((entry&MASK,lev+1))
    packed=b"".join(struct.pack("<Q",p)+v for p,v in sorted(tables.items()))
    state=dict(kernel=vm.PIN,snapshot_pc=hex(POINT),vector_install=vectors,msr_vbar_after=list(vbar_writes),
               steps_to_cp20=report["steps"],last_avail=report["last_avail"],ttbr0=hex(t0),ttbr1=hex(t1),tcr=hex(tcr),
               gpr=[hex(r(f"X{i}")) for i in range(31)],simd=[hex(r(f"Q{i}")) for i in range(32)],
               registers={n:hex(r(n)) for n in ("PSTATE","SP","SP_EL1","TPIDR_EL1","TPIDRRO_EL0","TPIDR_EL0",
                                                   "CPACR_EL1","MAIR_EL1","FPCR","FPSR")},
               system={n:hex(c.cpr_read(*reg)) for n,reg in {
                   'SCTLR':(3,0,1,0,0),'PAR':(3,0,7,4,0),'CONTEXTIDR':(3,0,13,0,1),'VBAR':(3,0,12,0,0)}.items()},
               static_delta_sha256=sha(delta),tables_sha256=sha(packed),static_delta_pages=len(delta)//4104,
               table_pages=len(tables),mmio_provided=False,gic_init_reached=False,host_only=True)
    need(state['gpr'][:2]==['0x2','0x14'] and state['static_delta_pages']<1000,"invalid CPU/dirty page observations")
    (d/"static-delta.bin").write_bytes(delta);(d/"tables.bin").write_bytes(packed)
    (d/"state.json").write_text(json.dumps(state,indent=2)+"\n")
    return state


class Frozen:
    def __init__(self,m,d):
        self.m=m;self.s=json.loads(limited(d/"state.json",32768))
        def pages(name,sha256):
            raw=limited(d/name,8<<20)
            need(len(raw)%4104==0 and sha(raw)==sha256,"unmatched "+name)
            got={p:raw[o+8:o+4104] for o in range(0,len(raw),4104) for p, in [struct.unpack_from("<Q",raw,o)]}
            need(len(got)==len(raw)//4104,"duplicate snapshot page")
            return got
        need(self.s['kernel']==sha(m.data)==vm.PIN and self.s["host_only"] and
             self.s["msr_vbar_after"]==[] and self.s["vector_install"]==installed(m),"wrong synthetic state")
        self.delta=pages('static-delta.bin',self.s['static_delta_sha256'])
        self.tables=pages('tables.bin',self.s['tables_sha256'])

    def walk(self,va):
        need(VP<=va<1<<64,"outside upper kernel aperture")
        p=int(self.s["ttbr1"],16);ro=px=False
        for lev in (1,2,3):
            need(p in self.tables,"missing translation table")
            shift=12+9*(3-lev);i=va>>shift & (255 if lev==1 else 511)
            ent=struct.unpack_from("<Q",self.tables[p],8*i)[0]
            typ=ent&3;target=ent&MASK
            if lev<3 and typ==3:
                ro|=bool(ent>>62&1);px|=bool(ent>>59&1);p=target;continue
            need(((lev<3 and typ==1) or (lev==3 and typ==3)) and ent&(1<<10),"no valid leaf")
            near=(1<<shift)-1;pa=target|(va&near)
            need(target&near==0 and PA<=pa<LIMIT,"table resolves outside claimed high RAM")
            return pa,not(ro or ent>>7&1),not(px or ent>>53&1)
        raise ValueError("unwalkable upper address")

    def data(self,va):
        page=va&-PAGE
        p,_,_=self.walk(page)
        need(p==page-VP+PA,"unreviewed dynamic alias")
        return self.delta[page] if page in self.delta else base_page(self.m,page)


if __name__=="__main__":
    import argparse
    os.umask(0o077);ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("output",type=Path)
    print(json.dumps(capture(ap.parse_args().output),indent=2))
