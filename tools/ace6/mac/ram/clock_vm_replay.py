"""Offline VM initialization in the digest-bound PLQ110 clock diagnostic."""
import argparse
import bisect
from collections import Counter
import ctypes
import hashlib
import json
from pathlib import Path
import struct
from types import FunctionType

import boot_progress as bp
import vm_frontier as first
import clock_pram as pr
from clock_checkpoint import REAL_CPU
from clock_image_replay import FEATURE, NAME
from board import report
from loader import inspect_kernel

PIN="2ee8225a21a24b5f3a4cbd485c8a70480d1db560f7697c030f4fc330af73ae91"
PAGE=4096
MASK=0x0000fffffffff000
U64=(1<<64)-1
MAX_PAGES=16384
ROOT_BYTES=4<<20


def check(ok,message):
    if not ok: raise bp.Guard(message)


def native_function(m,pc):
    i=bisect.bisect_right(m.starts,pc)-1
    return next(iter(sorted(m.by_addr.get(m.starts[i],{"<unknown>"}))),"<unknown>") if i>=0 else "<unknown>"


def op32(uc,pc):
    return int.from_bytes(uc.mem_read(pc,4),"little")


def hx(v):return hex(v)


class Page:
    def __init__(self,physical,owner):
        self.pa=physical
        self.owner=owner
        self.level=None
        self.buf=None
        self.ready=False
        self.zva=0
        self.expected_parent=None
        self.reads=0
        self.writes=0
    def ptr(self):return ctypes.addressof(self.buf)


CARRIER="f7f8c1abe94328bccd1560d7b2e5ce961e4e564ce48426a768d1009eb354459c"


def paired_payload(m, path):
    raw=bp.read_bounded(path,25<<20)
    check(hashlib.sha256(raw).hexdigest()==CARRIER and struct.unpack_from("<4sI",raw)==(b"XNUP",len(raw)-8),
          "wrong clock candidate carrier")
    pos=8;parts={}
    for name,n in ((b"kernel",20697976),(b"ramdisk",4<<20),(b"cmdline",20),(b"checkpoint",2)):
        check(struct.unpack_from("<16sII",raw,pos)==(name.ljust(16,b"\0"),n,0),"bad actual XNUP record")
        content=pos+24;pos=content+((n+15)&~15)
        parts[name]=memoryview(raw)[content:content+n]
        check(not any(raw[content+n:pos]),"bad XNUP padding")
    check(raw[pos:]==bytes(24) and parts[b"kernel"]==m.data and hashlib.sha256(parts[b"ramdisk"]).hexdigest()==bp.ROOT_SHA
          and parts[b"cmdline"]==b"cpus=1 bootcpu=0 -v\0" and parts[b"checkpoint"]==b"1\0",
          "incorrect kernel/root/arguments/fallback pairing")
    return bytes(parts[b"ramdisk"])


def real_tables(m,rec,root):
    import mmu
    records=[]
    def take(read,base,pool,window):
        records.append((base,pool,bytes(read(pool[0],pool[1]-pool[0]))))
        return mmu.page_map(read,base,pool,window)
    runner=FunctionType(mmu.replay_tables.__code__,{**mmu.replay_tables.__globals__,"page_map":take},
                        mmu.replay_tables.__name__,mmu.replay_tables.__defaults__)
    sites=bp.check_entry(m.data,rec,m.data.index(b"XNULDRST"+bytes(24)),5)
    checked=runner(m.data,rec,sites,root)
    check(checked==rec["bootstrap_mmu"] and len(records)==2 and records[0][0]==records[0][1][0] and
          records[1][0]==records[0][0]+PAGE and records[0][1:]==records[1][1:],"different guest bootstrap maps")
    return records[0][1:]

def synthetic_seed_tree(original,case):
    """Create one host-only seeded tree from the unmodified reviewed disk tree."""
    check(case in ('seed-a','seed-b') and hashlib.sha256(original).hexdigest()==bp.ROOT_TREES[False][1]
          and bp.tree_profile(original,True) is False, "unknown seed case or disk tree")
    at=968
    check(original[at-36:at]==struct.pack('<32sI',b'random-seed',64),'wrong root tree seed location')
    seed=hashlib.sha512(b'PLQ110 offline CP20 seed fixture '+case.encode('ascii')).digest()
    changed=original[:at]+seed+original[at+64:]
    check(changed!=original and bp.tree_profile(changed,True) is False,'invalid host-only seed fixture')
    return changed


def replay(kernel,board,bootstrap_file,payload,disk_tree,cpu_log,target=20,pram_efi=None,pram_log=None,display_ptes=False,return_efi=None,*,host_seed_case=None,return_observer=None):
    import unicorn as u
    from unicorn import arm64_const as a
    m=bp.MachO(kernel)
    check(hashlib.sha256(m.data).hexdigest()==PIN and target in (17,18,19,20),"unreviewed image/point")
    candidate=json.loads(bp.read_bounded(bootstrap_file,16384))
    check(candidate["kernel_sha256"]==PIN and candidate["baseline_sha256"]==bp.PIN and not candidate["cleared_for_boot"],
          "unreviewed native board regression")
    _,facts=report(board)
    layout={**facts["layout"],"kernel":dict(start=hx(bp.PA),bytes=hx(6<<30),end_exclusive=hx(bp.PA+(6<<30)))}
    rec=inspect_kernel(kernel,layout,1)
    rec["ramdisk"]=dict(sha256=bp.ROOT_SHA,bytes=ROOT_BYTES,start=hx(bp.TREE))
    proof=candidate["six_gib"]
    check(proof["root_sha256"]==bp.ROOT_SHA and proof["root_bytes"]==ROOT_BYTES and
          int(rec["loaded_end_physical"],0)==bp.TREE and rec["window_bytes"]==6<<30,"wrong root/window")
    rec["bootstrap_mmu"]=proof["bootstrap_mmu"]
    pool,blocks=real_tables(m,rec,paired_payload(m,payload))
    reg=first.installed_registers(m)
    raw=bp.read_bounded(disk_tree,65536)
    check(hashlib.sha256(raw).hexdigest()==bp.ROOT_TREES[False][1] and bp.tree_profile(raw,True) is False,
          "only the canonical no-RTC RAMDisk Apple tree is reviewed")
    check((pram_efi is None)==(pram_log is None),"both prior low-window inputs are required")
    lowdata,lowproof=pr.loader_scratch(raw,pram_efi,pram_log,Path(payload).stat().st_size) if pram_efi else (None,None)
    if host_seed_case is not None:
        check(target==20 and display_ptes and return_efi is not None and lowproof is not None,
              'seed fixtures are only for complete offline CP20 returns')
        raw=synthetic_seed_tree(raw,host_seed_case)
    check(return_observer is None or return_efi is not None, "return observer requires complete baseline replay")
    audit=None
    if return_efi is not None:
        check(target==20 and display_ptes and lowproof is not None,"CP20 return needs the rooted VM and display proofs")
        from vm_return import ReturnAudit
        audit=ReturnAudit(return_efi,m,pram_log)
    pm=dict(va=None,values=[],bound=False,reads=0,cvac=0,zva=0,clear=False,was_zero=False,
            guest_zero_verified=False,options=None)
    check(not display_ptes or lowdata is not None,"display descriptor tracing needs the completed PRAM proof")
    fb=dict(enabled=display_ptes,base=0xfc800000,end=0xfd598000,va=None,ptes=0,verified=False,
            pixels_provided=False,first_pixel_access=None)
    capture=bp.read_inventory(cpu_log)
    check(capture==REAL_CPU,"incomplete/different CPU capture")
    sy=lambda n:bp.symbol(m,n)
    bs,body=m.body("_bzero");vm,vcode=m.body("_arm_vm_init")
    check(len(body)==160 and struct.unpack_from("<I",body,0x44)[0]==0xd50b7423
          and struct.unpack_from("<I",body,0x70)[0]==0xd65f03c0,"unreviewed bzero")
    inputs=dict(kernel_sha256=PIN,boot_tree_sha256=hashlib.sha256(raw).hexdigest(),apfs_sha256=bp.ROOT_SHA,
          top=hx(bp.TOP+ROOT_BYTES),window_bytes=6<<30,bootstrap_table_hash=hashlib.sha256(blocks).hexdigest(),
          window_owned_in_prior_firmware=True,paired_firmware_tested=False,
          apple_tree_layout_from_prior_clock_and_root_profiles=True,new_paired_xnup_sha256=CARRIER,
          normal_memory_is_sparse=True,hardware_tested=False,hardware_boot_authorized=False,
          raw_disk_mapped=False,guest_instruction_skipped=False)
    if host_seed_case is not None:
        inputs['synthetic_seed_case']=host_seed_case
        inputs['canonical_tree_sha256']=bp.ROOT_TREES[False][1]
    top=bp.TOP+ROOT_BYTES
    limit=bp.PA+(6<<30)
    pages={};counts=Counter();allocs=Counter();stores=Counter();leaves=Counter();zeros=Counter()
    evidence=dict(notes=[],first_fault=None,blocked=None,cp_seen=[],active_tables=[],first_l1=None)
    physical_alias={};recent_alias={};alias_rights={};stage1=dict(active=False,walks=0,code_pages=set(),data_pages=set())
    active=None;avail=None;active_zero_ret=None;at_queries=Counter();ticks=0
    first_allocations=[];last_alloc_site=None;initializing=None
    slab=dict(steps=[],start=None,end=None,buf=None,active=False,ready=False,zva=0,
              va=None,reads=0,writes=0,ptd_start=None,ptd_per_page=None)
    asid=dict(start=None,end=None,va=None,buf=None,ready=False,active=False,zva=0,writes=0,bytes=0)
    def align(v,n):return (v+n-1)&-n
    def now(uc,name):
        return uc.reg_read(getattr(a,"UC_ARM64_REG_"+name))
    def glob(uc,name):
        return int.from_bytes(uc.mem_read(sy(name),8),"little")
    def stop(uc,reason,**info):
        pc=now(uc,"PC")
        evidence["blocked"]=dict(reason=reason,pc=hx(pc),function=native_function(m,pc),lr=hx(now(uc,"LR")),**info)
        raise bp.Guard(reason)
    def note(s):
        if len(evidence["notes"])<12:evidence["notes"].append(s)
    def phys_page(virtual):
        if bp.VP<=virtual<bp.VP+(6<<30):return first.pa(virtual)
        if bp.PA<=virtual<limit:return virtual
        return None
    def emu_setup(*args):
        nonlocal active,active_zero_ret,ticks,avail,last_alloc_site
        c,*parts=bp.setup(*args)
        check(parts[-1]==top,"different boot_args top")
        c.mem_map(pool[0],len(blocks),u.UC_PROT_READ);c.mem_write(pool[0],blocks)
        c.mem_write(first.va(pool[0]),blocks)
        first.configure_el1(c,pool,reg)
        time_pc=sy("_ml_get_timebase")+0x20
        check(op32(c,time_pc-4)==0xd53be049,"different counter read")
        def time_consumer(uc,pc,n,ctx):
            nonlocal ticks
            uc.reg_write(a.UC_ARM64_REG_X9,0x10000000+64*ticks);ticks+=1
        c.hook_add(u.UC_HOOK_CODE,time_consumer,begin=time_pc,end=time_pc)
        avail_va=sy("_avail_start")
        def translate(uc,v,access=None):
            root=uc.cpr_read(3,0,2,0,1)&MASK
            if root==pool[0]+PAGE:
                expected=first.walk(v,pool,blocks)
                return int(expected["physical"],16)
            if root!=top+PAGE:stop(uc,"unknown kernel translation root",root=hx(root),va=hx(v))
            phys=root;no_write=False;priv_xn=False
            for level in (1,2,3):
                pg=pages.get(phys)
                if pg is None or pg.level!=level or not pg.ready or pg.expected_parent is not None:
                    stop(uc,"walk escaped initialized translation tables",root=hx(root),level=level,pa=hx(phys))
                sh=12+9*(3-level);idx=(v>>sh)&(255 if level==1 else 511)
                entry=struct.unpack_from("<Q",pg.buf,idx*8)[0]
                typ=entry&3;ptr=entry&MASK
                if level<3 and typ==3:
                    no_write|=bool(entry&(1<<62));priv_xn|=bool(entry&(1<<59));phys=ptr;continue
                if (level==3 and typ==3) or (level<3 and typ==1):
                    span=1<<sh
                    special=(lowdata is not None and pm["va"] is not None and
                        pm["va"]<=v<pm["va"]+pr.SIZE and level==3 and
                        ptr==pr.BASE+((v-pm["va"])&-PAGE) and entry==(pr.ATTRS|ptr))
                    display=(display_ptes and access is None and fb["va"] is not None and
                        fb["va"]<=v<fb["va"]+fb["end"]-fb["base"] and level==3 and
                        ptr==fb["base"]+((v-fb["va"])&-PAGE) and entry==(pr.ATTRS|ptr))
                    if ptr%span or not (bp.PA<=ptr<=limit-span or special or display) or not entry&(1<<10):
                        stop(uc,"translation resolves outside high RAM",va=hx(v),desc=hx(entry))
                    if access=="write" and (no_write or entry&(1<<7)):
                        stop(uc,"active XNU table forbids a privileged write",va=hx(v),desc=hx(entry))
                    if access=="code" and (priv_xn or entry&(1<<53) or
                            (uc.cpr_read(3,0,1,0,0)&(1<<19) and not (no_write or entry&(1<<7)))):
                        stop(uc,"active XNU table forbids privileged instruction fetch",va=hx(v),desc=hx(entry))
                    stage1["walks"]+=1
                    return ptr|(v&(span-1))
                stop(uc,"guest table has no mapping for the requested VA",va=hx(v),level=level,index=idx,desc=hx(entry))
        def metadata(uc,pc,n,val):
            nonlocal avail
            seq=(0xfffffff00752e250,0xfffffff00752e274,0xfffffff00752e294,0xfffffff00752e310,0xfffffff00752e35c)
            i=len(slab["steps"])
            if i>=len(seq) or pc!=seq[i] or n!=8 or avail is None:
                stop(uc,"unknown metadata allocator store",value=hx(val))
            mem=glob(uc,"_mem_size")
            shift=int.from_bytes(uc.mem_read(sy("_PAGE_SHIFT_CONST"),4),"little")
            ptd=int.from_bytes(uc.mem_read(sy("_ptd_per_page"),4),"little")
            if mem!=6<<30 or shift!=14 or not 1<=ptd<=256:
                stop(uc,"pmap bootstrap geometry not independently bounded",mem=hx(mem),shift=shift,ptd=ptd)
            size=1<<shift;nphys=mem//size
            np=((mem//((size//8)*PAGE))*2)//ptd+1
            expected=(align(avail,2),align(avail+nphys*2,8),avail,
                      align(avail+align(nphys*8,size),size),align(avail+np*size,size))[i]
            if val!=expected or not top<=avail<=val<=limit or i==2 and now(uc,"X20")!=0:
                stop(uc,"metadata size not supplied by the checked XNU formula",step=i,
                     old=hx(avail),new=hx(val),expected=hx(expected),io_bytes=hx(now(uc,"X20")))
            if i==0:slab["start"]=val;slab["ptd_per_page"]=ptd
            if i==3:slab["ptd_start"]=val
            if i==4:slab["end"]=val
            slab["steps"].append(dict(type=("start","pp_attr","io_attr","pv_heads","ptd_root")[i],
                                      pc=hx(pc),end=hx(val)))
            avail=val
        def allocate(uc,pc,n,val):
            nonlocal avail,last_alloc_site
            loc=native_function(m,pc)
            if loc=="_arm_vm_init" and pc==0xfffffff00753adf0:
                check(val==align(avail,1<<14) and 0<=val-avail<1<<14 and asid["ready"] and
                      counts["pmap_init_pte_page"]>0 and n==8,"unreviewed final VM padding")
                counts["unmapped_alignment_padding_bytes"]+=val-avail;avail=val;return
            if loc=="_pmap_bootstrap" and pc in (0xfffffff00751c1a8,0xfffffff00751c204,0xfffffff00751c4cc):
                ma=int.from_bytes(uc.mem_read(sy("_pmap_max_asids"),4),"little")
                check(0<ma<=65536 and ma%64==0 and slab["ready"] and n==8,"unexpected ASID geometry")
                useful=((ma+63)//64)*8
                if pc==0xfffffff00751c1a8:
                    check(asid["start"] is None and val==align(avail,8),"ASID alignment")
                    asid["start"]=val;asid["bytes"]=useful
                elif pc==0xfffffff00751c204:
                    check(asid["start"]==avail and val==align(avail+useful,1<<14) and val<=limit,"ASID allocation")
                    asid["end"]=val
                else:check(asid["ready"] and val==align(avail,1<<14),"final ASID alignment")
                avail=val;return
            if loc=="_pmap_data_bootstrap":
                metadata(uc,pc,n,val);return
            if avail is None:
                if val!=top or loc!="_arm_vm_init" or n!=8:stop(uc,"wrong first allocator cursor",value=hx(val))
                avail=val;return
            if n!=8 or val!=avail+PAGE or val>limit or len(pages)>=MAX_PAGES:
                stop(uc,"allocator request needs typed range review",old=hx(avail),new=hx(val),width=n,
                     x0=hx(now(uc,"X0")),x1=hx(now(uc,"X1")))
            if loc=="_arm_vm_page_granular_helper":
                if pc!=0xfffffff00753b66c or op32(uc,pc)!=0xf9009e88:
                    stop(uc,"unreviewed granular allocation")
            elif loc not in {"_arm_vm_init","_alloc_ptpage"}:
                stop(uc,"unreviewed page allocation instruction",value=hx(val),owner=loc)
            if avail in pages:stop(uc,"repeated physical allocation",address=hx(avail))
            p=Page(avail,loc+"@"+hx(pc));pages[avail]=p;avail=val;allocs[p.owner]+=1;last_alloc_site=pc
            if len(first_allocations)<3:first_allocations.append(dict(pa=hx(p.pa),source=p.owner))
        def bzero(uc,pc,n,ctx):
            nonlocal active,active_zero_ret
            dest=now(uc,"X0");length=now(uc,"X1");base=phys_page(dest)
            lr=now(uc,"LR")
            if lr==0xfffffff007c1e940:
                check(pm["bound"] and dest==pm["va"] and length==pr.SIZE and not pm["clear"] and
                      pm["cvac"]==pr.SIZE//64 and pm["reads"]==1,"unqualified kernel panic RAM clear")
                pm["clear"]=True;return
            if lr==0xfffffff00751c21c:
                lo,hi=asid["start"],asid["end"]
                check(lo is not None and hi is not None and hi-lo==length==1<<14 and dest%PAGE==0,
                      "unexpected ASID slab clear")
                check(all(translate(uc,dest+i,"write")==lo+i for i in range(0,length,PAGE)),"ASID translation")
                asid["buf"]=(ctypes.c_ubyte*length)();ptr=ctypes.addressof(asid["buf"])
                ctypes.memset(ptr,0xa5,length)
                for alias in (lo,dest):uc.mem_map_ptr(alias,length,u.UC_PROT_READ|u.UC_PROT_WRITE,ptr)
                asid["va"]=dest;asid["active"]=True;return
            if lr==0xfffffff00752e374:
                lo,hi=slab["start"],slab["end"]
                if lo is None or hi is None or not (hi-lo==length<=8<<20) or lo%PAGE or hi%PAGE or active is not None:
                    stop(uc,"unreviewed PMAP metadata clear",dst=hx(dest),length=length)
                if slab["buf"] is not None or dest%PAGE or now(uc,"X19")!=lo:
                    stop(uc,"repeated or unaligned metadata clear")
                for off in range(0,length,PAGE):
                    check(translate(uc,dest+off,"write")==lo+off,"metadata mapped to a different physical frame")
                slab["buf"]=(ctypes.c_ubyte*length)()
                ptr=ctypes.addressof(slab["buf"]);ctypes.memset(ptr,0xa5,length)
                for alias in (lo,dest):
                    uc.mem_map_ptr(alias,length,u.UC_PROT_READ|u.UC_PROT_WRITE,ptr)
                slab["va"]=dest;slab["active"]=True;return
            if base not in pages and bp.VP<=dest and length==PAGE and active is None and avail is not None:
                base=translate(uc,dest)
            if base not in pages:return
            p=pages[base]
            if length!=PAGE or dest%PAGE or translate(uc,dest,"write")!=base or p.ready or p.buf is not None or active is not None:
                stop(uc,"unreviewed clear of dynamic RAM",dst=hx(dest),length=length)
            lr=now(uc,"LR");caller=native_function(m,lr-4)
            op=op32(uc,lr-4);imm=op&0x3ffffff
            if op>>26!=0x25 or lr-4+4*((imm^0x2000000)-0x2000000)!=bs:
                stop(uc,"clear must be a direct call to the pinned bzero",caller=caller)
            if base==top:
                check(glob(uc,"_invalid_tte")==dest and glob(uc,"_invalid_ttep")==base,"invalid root does not match")
                p.level=0
            elif base==top+PAGE:
                check(glob(uc,"_cpu_tte")==dest and glob(uc,"_cpu_ttep")==base,"active L1 does not match")
                p.level=1
            if p.level is None and lr==0xfffffff00753b678 and last_alloc_site==0xfffffff00753b66c:
                parent_va=now(uc,"X23")
                idx=now(uc,"X19")
                parent_pa=phys_page(parent_va)
                if idx>=512 or parent_va%PAGE or parent_pa not in pages or not pages[parent_pa].ready or pages[parent_pa].level!=2:
                    stop(uc,"L3 clear lacks a valid L2 parent",candidate=hx(parent_va))
                parent_slot=parent_va+8*idx
                check(int.from_bytes(uc.mem_read(parent_slot,8),"little")==0,"prospective L2 slot is in use")
                p.level=3;p.expected_parent=parent_slot
            late={0xfffffff00753ac28:("X27",0xfffffff00753ac50),0xfffffff00753ad68:("X24",0xfffffff00753ad90)}
            if p.level is None and lr in late:
                regname,store=late[lr]
                parent_slot=now(uc,regname)
                parent_pa=translate(uc,parent_slot)
                parent=pages.get(parent_pa&-PAGE)
                if parent is None or not parent.ready or parent.level!=2 or parent_pa%8 or struct.unpack_from("<Q",parent.buf,parent_pa%PAGE)[0]!=0:
                    stop(uc,"dynamic L3 lacks empty initialized L2 slot",slot=hx(parent_slot))
                check(now(uc,"X23")==base and slab["ready"] and asid["ready"],"incomplete PTE bootstrap metadata")
                p.expected_parent=parent_slot;p.expected_pc=store;p.level=3
            if p.level is None:
                stop(uc,"table has no allocating parent descriptor",name=caller,pa=hx(base),caller_pc=hx(lr-4))
            p.buf=(ctypes.c_ubyte*PAGE)()
            ctypes.memset(p.ptr(),0xa5,PAGE)
            for alias in (base,dest):
                uc.mem_map_ptr(alias,PAGE,u.UC_PROT_READ|u.UC_PROT_WRITE,p.ptr())
                physical_alias[alias]=base
            p.zero_va=dest;active=p;active_zero_ret=lr;zeros[caller+"@"+hx(lr-4)]+=1
        def zva(uc,pc,n,ctx):
            if pm["clear"]:
                check(now(uc,"X3")==pm["va"]+64*(pm["zva"]+1) and pm["zva"]<pr.SIZE//64-2,
                      "panic RAM clear escapes its buffer")
                pm["zva"]+=1;return
            if asid["active"]:
                check(now(uc,"X3")==asid["va"]+64*(asid["zva"]+1) and asid["zva"]<254,"ASID zero bound")
                asid["zva"]+=1;return
            if slab["active"]:
                addr=now(uc,"X3");size=slab["end"]-slab["start"]
                check(addr==slab["va"]+64*(slab["zva"]+1) and addr+64<=slab["va"]+size-64
                      and uc.cpr_read(3,3,0,0,7)==4,"metadata zero strayed outside its allocation")
                slab["zva"]+=1;return
            if active is None:return
            ptr=now(uc,"X3")
            if (uc.cpr_read(3,3,0,0,7)!=4 or ptr%64 or not active.zero_va<=ptr<=active.zero_va+PAGE-64):
                stop(uc,"unbounded cache-line clear",ptr=hx(ptr))
            active.zva+=1
        def bzero_return(uc,pc,n,ctx):
            nonlocal active,active_zero_ret
            if pm["clear"]:
                check(now(uc,"LR")==0xfffffff007c1e940 and pm["zva"]==pr.SIZE//64-2 and
                      bytes(uc.mem_read(pm["va"],pr.SIZE))==bytes(pr.SIZE),"incomplete XNU panic RAM clear")
                pm["clear"]=False;pm["guest_zero_verified"]=True;return
            if asid["active"]:
                check(asid["zva"]==254 and now(uc,"LR")==0xfffffff00751c21c and not any(asid["buf"]),"ASID clear incomplete")
                asid["active"]=False;asid["ready"]=True;return
            if slab["active"]:
                size=slab["end"]-slab["start"]
                check(now(uc,"LR")==0xfffffff00752e374 and slab["zva"]==size//64-2
                      and bytes(slab["buf"])==bytes(size),"metadata zero left poison or missed guest stores")
                slab["active"]=False;slab["ready"]=True;return
            if active is None:return
            if now(uc,"LR")!=active_zero_ret or active.zva!=62 or bytes(active.buf)!=bytes(PAGE):
                stop(uc,"nonzero poison remains or incomplete line clearance",pa=hx(active.pa),zva=active.zva)
            active.ready=True;active=None;active_zero_ret=None
        for addr,fn in ((bs,bzero),(bs+0x44,zva),(bs+0x70,bzero_return),(bs+0x9c,bzero_return)):
            c.hook_add(u.UC_HOOK_CODE,fn,begin=addr,end=addr)
        def cp(uc,pc,n,ctx):
            checkpoint=now(uc,"X0")
            evidence["cp_seen"].append(dict(cp=checkpoint,pages=len(pages),ready=sum(p.ready for p in pages.values())))
        c.hook_add(u.UC_HOOK_CODE,cp,begin=sy("_loader_checkpoint"),end=sy("_loader_checkpoint"))
        at=sy("_mmu_kvtop")+0x10
        check(op32(c,at)==0xd5387401,"unreviewed PAR_EL1 consumer")
        def translation(uc,pc,n,ctx):
            v=now(uc,"X0");par=uc.cpr_read(3,0,7,4,0)
            root=uc.cpr_read(3,0,2,0,1)&MASK
            if par&1:stop(uc,"AT reports unmapped VA",va=hx(v),par=hx(par))
            wanted=translate(uc,v)
            check((par&MASK)+(v&4095)==wanted,"native AT disagrees with executed translation descriptors")
            at_queries[hx(root)]+=1
        c.hook_add(u.UC_HOOK_CODE,translation,begin=at,end=at)
        def pinit(uc,pc,n,ctx):
            nonlocal initializing
            ptr=now(uc,"X1");p=pages.get(translate(uc,ptr))
            check(p is not None and p.ready and p.expected_parent is not None and p.level==3 and
                  now(uc,"X3")==3 and now(uc,"X4")==1 and now(uc,"X0")==sy("_kernel_pmap_store") and
                  now(uc,"LR") in (0xfffffff00753ac40,0xfffffff00753ad80) and initializing is None,
                  "PTE init does not refer to the pending kernel L3 page")
            initializing=p;counts["pmap_init_pte_page"]+=1
        c.hook_add(u.UC_HOOK_CODE,pinit,begin=sy("_pmap_init_pte_page"),end=sy("_pmap_init_pte_page"))
        def table_switch(uc,pc,n,ctx):
            new=now(uc,"X0")
            if pc==sy("_set_mmu_ttb_alternate"):
                check(new==top+PAGE and pages[new].level==1 and pages[new].ready,"invalid kernel TTBR1")
                name="TTBR1_EL1";old=uc.cpr_read(3,0,2,0,1)
            else:
                if new!=top:return
                check(pages[new].level==0 and pages[new].ready and not any(pages[new].buf),"invalid empty TTBR0")
                name="TTBR0_EL1";old=uc.cpr_read(3,0,2,0,0)
            evidence["active_tables"].append(dict(register=name,before=hx(old),after=hx(new),caller=hx(now(uc,"LR")-4),
                                                  ready_pages=sum(z.ready for z in pages.values())))
        for name in ("_set_mmu_ttb","_set_mmu_ttb_alternate"):
            c.hook_add(u.UC_HOOK_CODE,table_switch,begin=sy(name),end=sy(name))
        def committed(uc,pc,n,ctx):
            register="TTBR1_EL1" if pc==sy("_set_mmu_ttb_alternate")+12 else "TTBR0_EL1"
            live=uc.cpr_read(3,0,2,0,1 if register.startswith("TTBR1") else 0)
            events=[e for e in evidence["active_tables"] if e["register"]==register]
            if events and int(events[-1]["after"],16)==live:
                events[-1]["observed_after_isb"]=True
                if register=="TTBR1_EL1":stage1["active"]=True
        for name in ("_set_mmu_ttb","_set_mmu_ttb_alternate"):
            addr=sy(name)+12;c.hook_add(u.UC_HOOK_CODE,committed,begin=addr,end=addr)
        def visit(uc,v,access):
            key=(v&-PAGE,access)
            if key not in alias_rights:
                alias_rights[key]=translate(uc,v&-PAGE,access)
                if len(alias_rights)>32768:stop(uc,"translation cache capacity exceeded")
                (stage1["code_pages"] if access=="code" else stage1["data_pages"]).add(v&-PAGE)
            return alias_rights[key]+(v&(PAGE-1))
        def callers(uc):
            pc=now(uc,"PC");lr=now(uc,"LR");fp=now(uc,"FP")
            chain=[dict(site=hx(pc),owner=native_function(m,pc)),dict(site=hx(lr-4),owner=native_function(m,lr-4))]
            upper=sy("_intstack_top")
            for _ in range(9):
                if not upper-(1<<16)<=fp<=upper-16 or fp%16:break
                prev,ret=struct.unpack("<QQ",uc.mem_read(fp,16))
                if not any(a<=ret-4<b for a,b,o in m.exec_segments):break
                row=dict(site=hx(ret-4),owner=native_function(m,ret-4))
                if row!=chain[-1]:chain.append(row)
                if row["owner"]=="_arm_init" or prev<=fp:break
                fp=prev
            return chain
        def low_setup(uc,pc,n,ctx):
            if lowdata is None:return
            values=[now(uc,"X"+str(i)) for i in range(5)]
            v,b,e,prot,opts=values
            evidence.setdefault("low_map_calls",[]).append(dict(virtual=hx(v),physical=hx(b),end=hx(e),
                                                    prot=prot,options=opts,callers=callers(uc)))
            if display_ptes and pm["bound"] and pm["guest_zero_verified"] and fb["va"] is None and b==fb["base"]:
                chain=evidence["low_map_calls"][-1]["callers"]
                expected_va=0xfffffff1be480000
                if host_seed_case is not None:
                    # The guest's randomized static-map end determines the next
                    # 2 MiB block. The verified panic mapping consumes 512 KiB.
                    last=audit.geometry['static_end']
                    check(last==audit.geometry['physmap_end'] and pm['va']==align(last,2<<20)
                          and len(evidence['low_map_calls'])==2,'seeded console placement differs')
                    expected_va=align(last,2<<20)+pr.SIZE
                check(v==expected_va and e==fb["end"] and prot==3 and opts==1 and
                      any(f["owner"]=="_initialize_screen" for f in chain) and
                      any(f["owner"]=="_PE_create_console" for f in chain) and
                      bp.VIDEO[0]==b and ((bp.VIDEO[2]*bp.VIDEO[4]+0x3fff)&~0x3fff)==e-b,
                      "display descriptor-only range or origin mismatch")
                fb["va"]=v;return
            if not (b==pr.BASE and e==pr.BASE+pr.SIZE and pm["va"] is None and
                    bp.VP<=v and v%(1<<14)==0 and prot==3 and opts==1 and evidence["cp_seen"][-1]["cp"]==19):
                stop(uc,"unqualified low physical mapping request",start=hx(b),end=hx(e),virt=hx(v),prot=prot,options=opts)
            pm["va"]=v;pm["options"]=opts
        addr=sy("_pmap_map_bd_with_options");c.hook_add(u.UC_HOOK_CODE,low_setup,begin=addr,end=addr)
        def low_bind(uc,pc,n,ctx):
            if lowdata is None:return
            check(pm["va"]==now(uc,"X0") and pm["values"]==list(range(pr.BASE,pr.BASE+pr.SIZE,PAGE)) and
                  not pm["bound"],"panic RAM mapper did not return the complete range")
            for n in range(0,pr.SIZE,PAGE):
                check(translate(uc,pm["va"]+n,"write")==pr.BASE+n,"incorrect panic RAM leaf readback")
            uc.mem_map(pm["va"],pr.SIZE,u.UC_PROT_READ|u.UC_PROT_WRITE);uc.mem_write(pm["va"],lowdata)
            pm["bound"]=True;pm["was_zero"]=bytes(uc.mem_read(pm["va"],pr.SIZE))==bytes(pr.SIZE)
        c.hook_add(u.UC_HOOK_CODE,low_bind,begin=0xfffffff007c1e8b8,end=0xfffffff007c1e8b8)
        def framebuffer_mapped(uc,pc,n,ctx):
            if not display_ptes:return
            size=fb["end"]-fb["base"]
            check(fb["va"]==now(uc,"X0") and fb["ptes"]==size//PAGE,"incomplete framebuffer PTE sequence")
            for off in range(0,size,PAGE):
                check(translate(uc,fb["va"]+off)==fb["base"]+off,"framebuffer descriptor readback changed")
            fb["verified"]=True
            # Deliberately no physical or virtual backing for the framebuffer.
        c.hook_add(u.UC_HOOK_CODE,framebuffer_mapped,begin=0xfffffff00750870c,end=0xfffffff00750870c)
        def pixel_boundary(uc,k,addr,n):
            if fb["va"] is None:return
            size=fb["end"]-fb["base"]
            is_virtual=fb["va"]<=addr<fb["va"]+size
            if not is_virtual and not fb["base"]<=addr<fb["end"]:return
            phys=fb["base"]+addr-fb["va"] if is_virtual else addr
            fb["first_pixel_access"]=dict(pc=hx(now(uc,"PC")),query=hx(addr),physical=hx(phys),bytes=n,kind=k)
            stop(uc,"framebuffer contents unavailable; stopped before first pixel access",
                 physical=hx(phys),query=hx(addr),bytes=n,kind=k)
        def clean_line(uc,pc,n,ctx):
            if not pm["bound"]:stop(uc,"cache clean without qualified private PRAM")
            check(now(uc,"X0")==pm["va"]+pm["cvac"]*64 and pm["cvac"]<pr.SIZE//64,
                  "out-of-range cache line clean")
            pm["cvac"]+=1
        addr=sy("_CleanPoC_DcacheRegion_internal")+0x1c
        check(op32(c,addr)==0xd50b7a20,"different cache-maintenance instruction")
        c.hook_add(u.UC_HOOK_CODE,clean_line,begin=addr,end=addr)
        def selected(uc,pc,n,ctx):
            check(evidence["cp_seen"][-1]["cp"]==target,"unexpected return request")
            evidence["cp20_return_entry" if audit is not None else "stop_before_firmware_handoff"]=dict(checkpoint=target,pc=hx(pc),lr=hx(now(uc,"LR")),
                ttbr0=hx(uc.cpr_read(3,0,2,0,0)),ttbr1=hx(uc.cpr_read(3,0,2,0,1)),irq_masked=bool(now(uc,"PSTATE")&0x80),
                tcr=hx(uc.cpr_read(3,0,2,0,2)),sctlr=hx(uc.cpr_read(3,0,1,0,0)))
            if audit is None:
                raise bp.Guard("selected checkpoint entered the XNU return helper; stopped before firmware handoff")
            audit.enter(uc,translate,evidence)
        addr=sy("_loader_jump");c.hook_add(u.UC_HOOK_CODE,selected,begin=addr,end=addr)
        def typed_alias(uc,addr,k):
            if pm["bound"] and pm["va"]<=addr<pm["va"]+pr.SIZE:return False
            if not stage1["active"] or addr<bp.VP or addr&-PAGE in physical_alias:return False
            if first.va(bp.PA)<=addr<first.va(top):return False
            for group in (slab,asid):
                if group["buf"] is not None and group["va"]<=addr<group["va"]+group["end"]-group["start"]:return False
            pp=visit(uc,addr&-PAGE,"write" if k==u.UC_MEM_WRITE else "read")
            pg=pages.get(pp)
            if pg is None or not pg.ready or pg.expected_parent is not None:return False
            alias=addr&-PAGE
            uc.mem_map_ptr(alias,PAGE,u.UC_PROT_READ|u.UC_PROT_WRITE,pg.ptr())
            physical_alias[alias]=pp;counts["validated_alive_table_alias"]+=1;return True
        def data(uc,k,addr,n,val):
            nonlocal active,initializing
            if pm["bound"] and pm["va"]<=addr<pm["va"]+pr.SIZE:
                check(0<n<=16 and addr+n<=pm["va"]+pr.SIZE,"out-of-range panic RAM operation")
                if pm["clear"]:
                    check(k==u.UC_MEM_WRITE and val==0,"unexpected read/initialization of panic RAM")
                    return True
                pc=now(uc,"PC")
                if pc==0xfffffff007c1e8e8 and k==u.UC_MEM_READ and addr==pm["va"] and n==4:
                    check(not pm["reads"] and not any(uc.mem_read(addr,4)),"prior panic RAM not blank")
                    pm["reads"]+=1;return True
                stop(uc,"unexpected panic RAM consumer",address=hx(addr),kind=k,size=n)
            if asid["buf"] is not None:
                lo,hi,sv=asid["start"],asid["end"],asid["va"]
                phys=(lo+addr-sv) if sv<=addr<sv+hi-lo else addr
                if lo<=phys<hi:
                    check(0<n<=16 and phys+n<=hi,"ASID access escapes allocation")
                    if asid["active"]:
                        check(k==u.UC_MEM_WRITE and val==0,"uninitialized ASID bitmap read");return True
                    pc=now(uc,"PC")
                    check(asid["ready"] and phys+n<=lo+asid["bytes"] and
                          pc in (0xfffffff00751c308,0xfffffff00751c32c,0xfffffff00751c35c)
                          and k==u.UC_MEM_WRITE and (val&U64)==U64,"unknown ASID bitmap consumer")
                    asid["writes"]+=1;return True
            if slab["buf"] is not None:
                lo,hi,sv=slab["start"],slab["end"],slab["va"]
                phys=(lo+addr-sv) if sv<=addr<sv+hi-lo else addr
                if lo<=phys<hi:
                    if not 0<n<=16 or phys+n>hi:stop(uc,"metadata access crosses its allocation")
                    if slab["active"]:
                        if k!=u.UC_MEM_WRITE or val!=0:stop(uc,"uninitialized metadata accessed")
                        return True
                    check(slab["ready"],"metadata was not fully zeroed")
                    pc=now(uc,"PC");owner=native_function(m,pc)
                    if initializing is not None:
                        pvlo=int(slab["steps"][2]["end"],16)
                        pvaddr=pvlo+((initializing.pa-bp.PA)>>14)*8
                        if owner=="_pmap_init_pte_page" and ((pvaddr==phys and n==8) or
                                (phys==pvaddr+7 and n==1 and k==u.UC_MEM_READ and pc==0xfffffff00752468c)):
                            counts["pv_head_slot_read" if k==u.UC_MEM_READ else "pv_head_slot_write"]+=1
                            return True
                        if slab["ptd_start"]<=phys and phys+n<=hi and owner in ("_ptd_alloc_unlinked","_ptd_alloc","_ptd_info_init"):
                            counts["PTD"+(" read" if k==u.UC_MEM_READ else " write")+" "+owner]+=1
                            return True
                    if not slab["ptd_start"]<=phys<hi or owner!="_ptd_bootstrap":
                        stop(uc,"unreviewed PMAP metadata user",owner=owner,phys=hx(phys),access=k,size=n)
                    if k==u.UC_MEM_READ:slab["reads"]+=1;return True
                    poff=phys-slab["ptd_start"]
                    check(n==8 and pc==0xfffffff00752e85c and poff%(1<<14)==(slab["ptd_per_page"]-1)*64
                          and ((val&U64)==(0 if poff<(1<<14) else
                          sv+slab["ptd_start"]-lo+(poff&-(1<<14))-(1<<14))),
                          "wrong typed page-table-descriptor free list link")
                    slab["writes"]+=1;return True
            alias=addr&-PAGE
            if alias not in physical_alias:return False
            p=pages[physical_alias[alias]]
            if not 0<n<=16 or (addr&(PAGE-1))+n>PAGE:stop(uc,"access spans a typed frame")
            if active is p:
                if k!=u.UC_MEM_WRITE or val!=0:stop(uc,"uninitialized guest read or nonzero bzero")
                return True
            if not p.ready:stop(uc,"uninitialized page access",pa=hx(p.pa))
            if p.expected_parent is not None:stop(uc,"unlinked L3 read or edit",pa=hx(p.pa))
            if k==u.UC_MEM_READ:p.reads+=1;return True
            pc=now(uc,"PC");off=addr&(PAGE-1)
            if display_ptes and fb["va"] is not None and not fb["verified"] and p.level==3 and native_function(m,pc)=="_pmap_map_bd_with_options":
                check(pc in (0xfffffff00751b56c,0xfffffff00751b584,0xfffffff00751b58c) and n in (8,16) and off%8==0,
                      "unknown display PTE writer")
                entries=[val&U64] if n==8 else [now(uc,"Q0")&U64,now(uc,"Q0")>>64]
                for j,desc in enumerate(entries):
                    i=fb["ptes"]
                    check(i<(fb["end"]-fb["base"])//PAGE and desc==((fb["base"]+i*PAGE)|pr.ATTRS)
                          and off//8+j==((fb["va"]//PAGE+i)&511) and
                          struct.unpack_from("<Q",p.buf,off+8*j)[0]==0,
                          "unapproved display descriptor")
                    fb["ptes"]+=1
                p.writes+=1;alias_rights.clear();return True
            if lowdata is not None and pm["va"] is not None and not pm["bound"] and p.level==3 and native_function(m,pc)=="_pmap_map_bd_with_options":
                check(pc in (0xfffffff00751b56c,0xfffffff00751b584,0xfffffff00751b58c) and n in (8,16) and off%8==0,
                      "unknown PRAM table descriptor writer")
                raw_entries=[val&U64] if n==8 else [now(uc,"Q0")&U64,now(uc,"Q0")>>64]
                for j,desc in enumerate(raw_entries):
                    i=len(pm["values"])
                    check(i<pr.SIZE//PAGE and desc==((pr.BASE+i*PAGE)|pr.ATTRS) and
                          off//8+j==((pm["va"]//PAGE+i)&511) and
                          struct.unpack_from("<Q",p.buf,off+8*j)[0]==0,
                          "unreviewed PRAM descriptor address, permissions or order")
                    pm["values"].append(pr.BASE+i*PAGE)
                p.writes+=1;alias_rights.clear();return True
            if n!=8 or off&7 or p.level not in (1,2,3):
                stop(uc,"unreviewed page table write span",pa=hx(p.pa),size=n,value=hx(val&U64),level=p.level)
            val &= U64
            if val==0:
                p.writes+=1;stores["clear L"+str(p.level)]+=1;return True
            kind=val&3;ptr=val&MASK
            if p.level<3 and kind==3:
                if ptr not in pages or val&~(0xf800000000000000|MASK|3):
                    stop(uc,"table descriptor outside typed allocations",level=p.level,pa=hx(p.pa),desc=hx(val))
                child=pages[ptr]
                if child.level not in (None,p.level+1):stop(uc,"incompatible child table level",child=hx(ptr))
                if child.expected_parent is not None:
                    expected_pc=getattr(child,"expected_pc",0xfffffff00753b688)
                    check(addr==child.expected_parent and pc==expected_pc and p.level==2 and child.ready,
                          "unreviewed L2 to newly cleared L3 link")
                    if expected_pc!=0xfffffff00753b688:
                        check(initializing is child and val==(ptr|0x1800000000000003),"incorrect dynamic L3 link")
                        initializing=None
                    child.expected_parent=None
                child.level=p.level+1;stores["table L"+str(p.level)]+=1
                if evidence["first_l1"] is None:evidence["first_l1"]=dict(pa=hx(p.pa+off),descriptor=hx(val),child=hx(ptr))
            elif (p.level in (1,2) and kind==1) or (p.level==3 and kind==3):
                size=1<<(12+9*(3-p.level))
                if ptr%size or not bp.PA<=ptr<=limit-size or not val&(1<<10) or ((val>>2)&7) not in (0,1,2,4):
                    stop(uc,"unreviewed leaf descriptor",level=p.level,pa=hx(p.pa),desc=hx(val),span=size)
                leaves["leaf L"+str(p.level)]+=1
            else:stop(uc,"unreviewed descriptor type",level=p.level,desc=hx(val))
            p.writes+=1
            if stage1["active"]:alias_rights.clear()
            return True
        if audit is not None:
            audit.instrument(c,translate)
        class CPU:
            def __getattr__(self,name):return getattr(c,name)
            def emu_start(self,start,end,**kwargs):
                return c.emu_start(start,end,count=125_000_000,timeout=300_000_000)
            def hook_add(self,kind,fn):
                if kind==u.UC_HOOK_CODE:
                    def code(uc,pc,n,ctx):
                        if stage1["active"] and pc>=bp.VP:
                            phys=visit(uc,pc,"code")
                            if phys!=first.pa(pc):stop(uc,"guest fetch has a different physical backing",va=hx(pc),pa=hx(phys))
                        return fn(uc,pc,n,ctx)
                    return c.hook_add(kind,code)
                if kind==u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE:
                    def memory(uc,k,addr,n,val,ctx):
                        if fb["va"] is not None:pixel_boundary(uc,k,addr,n)
                        if addr==avail_va and k==u.UC_MEM_WRITE:allocate(uc,now(uc,"PC"),n,val)
                        if stage1["active"] and addr>=bp.VP:
                            if slab["active"] or asid["active"] or pm["clear"] or active is not None:
                                pass  # The complete zero span was checked before its first write.
                            else:
                                phys=visit(uc,addr,"write" if k==u.UC_MEM_WRITE else "read")
                                if parts[1]<=addr<parts[2] and phys!=first.pa(addr):
                                    stop(uc,"kernel memory has a different physical backing",va=hx(addr),pa=hx(phys))
                            if typed_alias(uc,addr,k):
                                recent_alias[(now(uc,"PC"),addr,n,k)]=val&U64
                        if data(uc,k,addr,n,val):return
                        if k==u.UC_MEM_WRITE and any(x<=addr<x+len(blocks) for x in (pool[0],first.va(pool[0]))):
                            stop(uc,"guest altered the original bootstrap table pool")
                        return fn(uc,k,addr,n,val,ctx)
                    return c.hook_add(kind,memory)
                if kind==u.UC_HOOK_MEM_INVALID:
                    def invalid(uc,k,addr,n,val,ctx):
                        pc=now(uc,"PC")
                        if fb["va"] is not None:pixel_boundary(uc,k,addr,n)
                        actual={u.UC_MEM_READ_UNMAPPED:u.UC_MEM_READ,u.UC_MEM_WRITE_UNMAPPED:u.UC_MEM_WRITE}.get(k)
                        key=(pc,addr,n,actual)
                        if key in recent_alias and recent_alias.pop(key)==(val&U64):
                            check((addr&-PAGE) in physical_alias,"alias was not installed");return True
                        if k in (u.UC_MEM_READ_UNMAPPED,u.UC_MEM_WRITE_UNMAPPED) and bp.VP<=addr<=U64 and uc.cpr_read(3,0,2,0,1)&MASK==top+PAGE:
                            try:physical=translate(uc,addr&-PAGE)
                            except bp.Guard:physical=None
                            pg=pages.get(physical)
                            alias=addr&-PAGE
                            if pg is not None and pg.ready and alias not in physical_alias and pg.expected_parent is None:
                                uc.mem_map_ptr(alias,PAGE,u.UC_PROT_READ|u.UC_PROT_WRITE,pg.ptr())
                                physical_alias[alias]=pg.pa;counts["validated_alive_table_alias"]+=1;return True
                        evidence["first_fault"]=dict(kind=k,va=hx(addr),width=n,value=hx(val&U64),pc=hx(pc),
                            op=hx(op32(uc,pc)),function=native_function(m,pc),lr=hx(now(uc,"LR")),
                            x0=hx(now(uc,"X0")),x1=hx(now(uc,"X1")),x2=hx(now(uc,"X2")))
                        return fn(uc,k,addr,n,val,ctx)
                    return c.hook_add(kind,invalid)
                return c.hook_add(kind,fn)
        return (CPU(),*parts)
    host=FunctionType(bp.run.__code__,{**bp.run.__globals__,"NAMES":{**bp.NAMES,FEATURE:NAME},"setup":emu_setup},
                      bp.run.__name__,bp.run.__defaults__,bp.run.__closure__)
    host.__kwdefaults__=bp.run.__kwdefaults__
    r=host(m,rec,raw,bp.STUBS[1],target,explore=True,trace_seed_clear=True,cpu_inventory=capture)
    if host_seed_case is not None and r['reached']:
        table_counts=Counter(p.level for p in pages.values())
        check(all(p.ready and p.expected_parent is None and top<=pa and pa+PAGE<=avail<=limit and pa%PAGE==0
                  for pa,p in pages.items()) and table_counts[0]==table_counts[1]==1 and
              table_counts[2]==stores['table L1'] and table_counts[3]==stores['table L2'] and
              sum(allocs.values())==len(pages),'seeded return has unverified table allocations')
        evidence['seeded_table_pages_sha256']=hashlib.sha256(
            b''.join(struct.pack('<QI',pa,p.level) for pa,p in sorted(pages.items()))).hexdigest()
    if audit is not None:
        evidence["return_audit"]=audit.finish(r)
        if return_observer is not None:
            check(r['reached'], 'cannot observe an incomplete normal return')
            evidence['paired_firmware_return']=return_observer(audit)

    for k in ("reached","checkpoints","route","steps","stop_pc","stopped_in","failure","faults","seed_bytes_cleared",
              "cntkctl_unchanged","csselr_unchanged","no_guest_helper_calls_mocked"):
        evidence[k]=r[k]
    return dict(**inputs,**evidence,target=target,pages_allocated=len(pages),pages_zeroed=sum(p.ready for p in pages.values()),
                typed_pages=dict(Counter(str(p.level) for p in pages.values())),last_avail=hx(avail) if avail else None,
                first_allocations=first_allocations,allocation_sites=dict(allocs),table_edits=dict(stores),
                leaf_edits=dict(leaves),zero_callers=dict(zeros),native_translation_queries=dict(at_queries),
                metadata={k:v for k,v in slab.items() if k!="buf"},asid={k:v for k,v in asid.items() if k!="buf"},
                display=fb,prior_pram=lowproof,pram={**{k:v for k,v in pm.items() if k!="values"},"leaf_count":len(pm["values"])},
                active_permissions=dict(walks=stage1["walks"],code_pages=len(stage1["code_pages"]),
                    data_pages=len(stage1["data_pages"])),observations=dict(counts),synthetic_counter_reads=ticks)

def _verify_progress(r,last):
    """Verify the shared inputs, actual CP sequence and both versions of the RAM model."""
    check(last in (19,20),"unknown checked frontier")
    check(r["kernel_sha256"]==PIN and r["new_paired_xnup_sha256"]==CARRIER and r["apfs_sha256"]==bp.ROOT_SHA
          and r["boot_tree_sha256"]==bp.ROOT_TREES[False][1] and r["target"]==20
          and not (r["paired_firmware_tested"] or r["raw_disk_mapped"] or r["guest_instruction_skipped"] or
                   r["hardware_tested"] or r["hardware_boot_authorized"] or r["reached"]),"wrong evidence scope")
    check(r["checkpoints"]==list(bp.ORDER[:bp.ORDER.index(last)+1]) and
          [e["cp"] for e in r["cp_seen"]]==r["checkpoints"] and
          all(e["ready"]==e["pages"]==192 for e in r["cp_seen"][-3:]) and
          r["route"][-1]=="_PE_create_console","wrong natural checkpoint route")
    check(r["typed_pages"]=={"0":1,"1":1,"2":48,"3":142} and r["pages_allocated"]==r["pages_zeroed"]==192
          and r["seed_bytes_cleared"]==64 and r["last_avail"]=="0x9061f4000"
          and r["cntkctl_unchanged"] and r["csselr_unchanged"],"bad allocator/timer results")
    maps=r["active_tables"]
    check([(e["register"],e["before"],e["after"],e["ready_pages"],e.get("observed_after_isb")) for e in maps]==[
          ("TTBR1_EL1","0x9031cf000","0x905d51000",60,True),
          ("TTBR0_EL1","0x9031ce000","0x905d50000",60,True)],"unverified page-table switch")
    meta=r["metadata"];a=r["asid"];pm=r["pram"];prior=r["prior_pram"]
    check(meta["ready"] and meta["end"]-meta["start"]==4063232 and meta["zva"]==63486 and meta["writes"]==8 and
          a["ready"] and a["end"]-a["start"]==16384 and a["zva"]==254,"metadata was not initialized")
    check(prior["previous_efi_sha256"]==pr.EFI_SHA and prior["previous_log_sha256"]==pr.LOG_SHA
          and prior["physical"]==hex(pr.BASE) and prior["physical_end"]==hex(pr.BASE+pr.SIZE)
          and prior["bytes"]==prior["compiled_byte_writes"]==pr.SIZE and prior["before_poison"]==165
          and prior["apple_tree_pram_verified"] and not prior["paired_efi_tested"]
          and int(prior["paired_xnup_end"],16)<=pr.BASE,"PRAM initialization is not bound to isolated low RAM")
    check(pm["leaf_count"]==128 and pm["was_zero"] and pm["bound"] and pm["reads"]==1 and
          pm["cvac"]==8192 and pm["zva"]==8190 and pm["guest_zero_verified"] and pm["options"]==1 and
          not pm["clear"],"PRAM kernel map, header, cache maintenance or actual zero incomplete")
    check(r["native_translation_queries"]=={"0x9031cf000":61,"0x905d51000":132} and
          r["observations"]["pmap_init_pte_page"]==132 and r["first_fault"] is None and
          r["faults"]==[] and r["no_guest_helper_calls_mocked"],"guest made an unmodeled access")
    if "low_map_calls" in r:
        check([a["physical"] for a in r["low_map_calls"]]==[hex(pr.BASE),"0xfc800000"] and
              all(any(f["owner"]=="_PE_create_console" for f in a["callers"]) for a in r["low_map_calls"])
              and any(f["owner"]=="_initialize_screen" for f in r["low_map_calls"][-1]["callers"]),
              "source of the two low-space requests does not match")


def verify_framebuffer_stop(r):
    """Require the first external framebuffer request before any display descriptor."""
    _verify_progress(r,19)
    b=r["blocked"]
    check(b["function"]=="_pmap_map_bd_with_options" and b["start"]=="0xfc800000" and
          b["end"]=="0xfd598000" and b["pc"]=="0xfffffff00751b328" and b["options"]==1 and b["prot"]==3
          and int(b["end"],16)-int(b["start"],16)==((5088*2800+16383)&-16384) and
          r["first_fault"] is None and not r["faults"] and "stop_before_firmware_handoff" not in r,
          "not the framebuffer request before CP20")
    fb=r.get("display")
    if fb is not None:
        check(not fb["enabled"] and not fb["pixels_provided"] and fb["ptes"]==0 and fb["first_pixel_access"] is None,
              "scanout resources unexpectedly available")
    return True

def verify_descriptor_cp20(r):
    """CP20 before the first loader-return instruction, with no framebuffer backing."""
    _verify_progress(r,20)
    fb=r["display"]
    check(fb==dict(enabled=True,base=0xfc800000,end=0xfd598000,va=0xfffffff1be480000,ptes=3480,
              verified=True,pixels_provided=False,first_pixel_access=None) and
          len(r["low_map_calls"])==2 and r["blocked"] is None,
          "unexpected display backing, PTEs, or incomplete replay")
    check(r["stop_before_firmware_handoff"]==dict(checkpoint=20,pc="0xfffffff0075594c0",
          lr="0xfffffff007559560",ttbr0="0x905d50000",ttbr1="0x905d51000",irq_masked=True,
          tcr="0x22a51a251a",sctlr="0x3454593d") and r["stop_pc"]=="0xfffffff0075594c0" and
          r["active_permissions"]["code_pages"]>=60 and r["active_permissions"]["data_pages"]>=90 and
          r["failure"].startswith("selected checkpoint entered the XNU return helper"),
          "unqualified or misreported XNU return boundary")
    return True


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ("kernel","board","bootstrap_file","payload","disk_tree","cpu_log"):ap.add_argument(n,type=Path)
    ap.add_argument("--target",default=20,type=int,choices=[17,18,19,20])
    ap.add_argument("--pram-efi",type=Path)
    ap.add_argument("--pram-log",type=Path)
    ap.add_argument("--display-ptes",action="store_true",help="Audit descriptor writes only, never supply or access framebuffer bytes")
    ap.add_argument("--return-efi",type=Path,help="Verify the CP20 return using the exact host-only EFI")
    args=ap.parse_args()
    results=replay(**vars(args))
    if args.return_efi is not None:
        from vm_return import validate
        validate(results)
    elif args.target==20 and args.pram_efi is not None:
        (verify_descriptor_cp20 if args.display_ptes else verify_framebuffer_stop)(results)
    print(json.dumps(results,indent=2))
