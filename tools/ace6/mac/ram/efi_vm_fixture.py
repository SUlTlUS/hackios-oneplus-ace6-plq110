"""Exercise both sides of the normal EFI return with a small modeled firmware map.

The saved firmware state, three GIC CPU registers and virtual timer device
are modeled. XNU supplies the incoming CP20 state. No device I/O is used.
"""
import hashlib
import struct

import boot_progress as bp
from efi_vm_return import state
from par_firmware import section

PAGE=4096
ROOT, L2, L3, EMPTY = (0x200000+i*PAGE for i in range(4))
# This Unicorn model lacks the GIC CPU interface. Preserve the
# three sampled firmware values and reject any write with a different value.
GIC = {0xd5184600:0xf8, 0xd518cc60:3, 0xd518cce0:0}
FIXTURE_PAR = 0x12345000
CALL=0x54cc


def need(ok,reason):
    if not ok:
        raise bp.Guard(reason)


def descriptors(mapping):
    tables={a:bytearray(PAGE) for a in (ROOT,L2,L3,EMPTY)}
    slots=set()
    for pa,perm in mapping.items():
        need(pa%PAGE==0 and perm in ('rx','rw'),'unreviewed fixture page')
        l1,l2,l3=pa>>30,pa>>21&511,pa>>12&511
        slots.add((l1,l2))
        struct.pack_into('<Q',tables[ROOT],8*l1,L2|3)
        struct.pack_into('<Q',tables[L2],8*l2,L3|3)
        # All pages are EL1-only. Code is read-only. Data is execute-never.
        flags=0x40000000000783 if perm=='rx' else 0x60000000000703
        struct.pack_into('<Q',tables[L3],8*l3,pa|flags)
    need(len(slots)==1,'fixture does not fit the three-level page table')
    return {k:bytes(v) for k,v in tables.items()}


def exercise(candidate, layout, source, transition_tables, stub):
    return _exercise(candidate,layout,source,transition_tables,stub,CALL,0x97ffeecd,0x340017e0)


def exercise_rooted(candidate, layout, source, transition_tables, stub):
    """Same context fixture at the separately linked rooted CP20 C call."""
    need(hashlib.sha256(candidate).hexdigest()==
         'bc6f47a20f901a552755b9d23ce4c540f037257353b34e4448574b0ab59a621e',
         'different rooted loader')
    return _exercise(candidate,layout,source,transition_tables,stub,0x5584,0x97ffee9f,0x34000340)


def _exercise(candidate, layout, source, transition_tables, stub, call_rva, bl, cbz):
    import unicorn as u
    from unicorn import arm64_const as a
    _,_,(text,raw)=section(candidate)
    base=stub-layout['ret']; ctx=base+layout['context']
    call=base+call_rva; landing=call+4; data_page=ctx&-PAGE
    kernel_state=source.context_save(); signature=state(source)
    need(signature[31]==stub and layout['ctx_bytes']==392,'not the CP20 state at EFI')
    word=lambda off:struct.unpack_from('<I',raw,off-text)[0]
    need((word(call_rva),word(call_rva+4))==(bl,cbz) and
         call_rva+4*((word(call_rva)&0x3ffffff)-(1<<26))==layout['save'],
         'C call no longer targets the reviewed context save')
    pages={stub&-PAGE:'rx',call&-PAGE:'rx',data_page:'rw',data_page+2*PAGE:'rw'}
    stack=data_page+3*PAGE-0x80; tables=descriptors(pages)
    need(set(tables).isdisjoint(pages) and set(transition_tables).isdisjoint((*pages,*tables)),
         'fixture overlaps the actual return tables')
    def fresh():
        c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX);c.ctl_set_tlb_mode(u.UC_TLB_CPU)
        return c
    def back(c,mode):
        for pa,buf in tables.items():
            buf=bytearray(buf)
            if pa==L3 and mode in ('no_c_return','no_restored_context'):
                denied=landing if mode=='no_c_return' else ctx
                struct.pack_into('<Q',buf,8*(denied>>12&511),0)
            c.mem_map(pa,PAGE,u.UC_PROT_READ);c.mem_write(pa,bytes(buf))
        for pa,p in pages.items():
            c.mem_map(pa,PAGE,u.UC_PROT_READ|(u.UC_PROT_EXEC if p=='rx' else u.UC_PROT_WRITE))
            if p=='rx':
                i=pa-base-text
                code=raw[i:i+PAGE]
                need(i>=0 and len(code)==PAGE,'missing compiled EFI code')
                c.mem_write(pa,code)
    gp=[getattr(a,'UC_ARM64_REG_X'+str(i)) for i in range(31)]
    fw=fresh();back(fw,'valid')
    fw.cpr_write(3,6,1,1,0,0x401);fw.cpr_write(3,4,1,1,0,1<<31)
    fw.reg_write(a.UC_ARM64_REG_PSTATE,0x2c5)
    per={(2,0,0):ROOT,(2,0,1):EMPTY,(2,0,2):source.cpr_read(3,0,2,0,2),
         (10,2,0):source.cpr_read(3,0,10,2,0),(1,0,2):3<<20,(12,0,0):base+0x1800,
         (7,4,0):FIXTURE_PAR,(1,0,0):source.cpr_read(3,0,1,0,0)|(1<<19)}
    for (crn,crm,op2),value in per.items():fw.cpr_write(3,0,crn,crm,op2,value)
    system = {(3,0,13,0,4):0x11110000,(3,3,13,0,2):0x22220000,
              (3,3,13,0,3):0x33330000,(3,0,13,0,1):0x44,
              (3,3,14,3,2):(1<<62)|0x123,(3,3,14,3,1):2}
    for key, value in system.items():
        fw.cpr_write(*key,value)
    fw.reg_write(a.UC_ARM64_REG_FPCR,1<<24)
    fw.reg_write(a.UC_ARM64_REG_FPSR,1<<27)
    fw.reg_write(a.UC_ARM64_REG_SP,stack);fw.reg_write(a.UC_ARM64_REG_SP_EL0,stack-0x80)
    for i in range(18,29):fw.reg_write(gp[i],0xa000+i)
    fw.reg_write(gp[29],stack+0x40)
    def watch(c,phase,mode):
        seen=[];gic=[];accesses=[];timers=[]
        pending=None
        def code(cpu,pc,n,_):
            nonlocal pending
            if pending is not None:
                expected_pc,key,val=pending
                need(pc==expected_pc,'timer write was not followed by its next instruction')
                raw_value=cpu.cpr_read(*key)
                # The guest MSR ran. Unicorn 2.1.4 does not propagate both
                # generic-timer writes to the peripheral without a backend.
                if mode!='timer_without_device':
                    cpu.cpr_write(*key,val)
                    need(cpu.cpr_read(*key)==val,'timer device did not accept expected value')
                timers.append((key[-1],raw_value==val))
                pending=None
            if phase=='save':
                ok=pc==call or base+layout['save']<=pc<stub
            else:
                ok=stub<=pc<=stub+0x15c or pc==landing
            need(n==4 and ok,'unexpected EFI control flow')
            seen.append(pc-base)
            op=word(pc-base)
            if op in (0xd51be349,0xd51be329):
                key=(3,3,14,3,2 if op==0xd51be349 else 1)
                val=cpu.reg_read(gp[9])
                need(phase=='return' and val==system[key],'unexpected virtual timer operand')
                pending=(pc+4,key,val)
            tag=(op&~31)&~(1<<21)
            if tag not in GIC:return
            # Access the modeled CPU interface only. The actual normal firmware
            # context and the rest of the instruction stream execute natively.
            rd=bool(op&(1<<21))
            need(op&31==9 and rd==(phase=='save'),'unexpected GIC instruction')
            if rd:cpu.reg_write(gp[9],GIC[tag])
            else:need(cpu.reg_read(gp[9])==GIC[tag],'firmware GIC value changed')
            gic.append(tag);cpu.reg_write(a.UC_ARM64_REG_PC,pc+4)
        def access(cpu,k,addr,n,val,_):
            need(ctx<=addr and addr+n<=ctx+392 and n in (8,16),'access outside EFI context')
            if phase=='save':need(k==u.UC_MEM_WRITE,'save read uninitialized context')
            if phase!='save' and k==u.UC_MEM_WRITE:
                need(216<=addr-ctx and addr+n-ctx<=280 or addr-ctx==384 and n==8,
                     'unexpected saved-state overwrite')
            accesses.append((k,addr-ctx,n))
        c.hook_add(u.UC_HOOK_CODE,code)
        c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
        return seen,gic,accesses,timers
    path,mirrors,wr,_=watch(fw,'save','valid')
    fw.emu_start(call,landing,count=256,timeout=1000000)
    need(fw.reg_read(a.UC_ARM64_REG_PC)==landing and fw.reg_read(gp[0])==0 and
         sorted(mirrors)==sorted(GIC),'firmware save did not return to its C caller')
    rawctx=bytes(fw.mem_read(ctx,392))
    get=lambda b,k:struct.unpack_from('<Q',b,k)[0]
    expected={0:ROOT,8:per[2,0,2],16:per[10,2,0],24:per[1,0,0],32:per[12,0,0],
              48:stack,56:1,64:0x2c0,208:landing,304:stack-0x80,344:0xf8,352:0,360:3,
              368:EMPTY,376:FIXTURE_PAR,384:0}
    need(all(get(rawctx,k)==v for k,v in expected.items()),'native EFI save returned different fields')
    out={}
    for mode in ('valid','no_c_return','no_restored_context','timer_without_device'):
        c=fresh();c.context_restore(kernel_state)
        need(state(c)==signature,'different incoming kernel CPU state')
        for pa,buf in transition_tables.items():
            c.mem_map(pa,PAGE,u.UC_PROT_READ);c.mem_write(pa,buf)
        back(c,mode);c.mem_write(ctx,rawctx)
        seq,mirrored,accesses,timers=watch(c,'return',mode)
        err=None
        try:c.emu_start(stub,landing+4,count=256,timeout=1000000)
        except u.UcError as e:err=e.errno
        if mode in ('no_c_return','no_restored_context'):
            need(err is not None and call_rva+4 not in seq and 0x1174 in seq,
                 'bad restored table did not prevent C return')
            out[mode]=dict(fetched_c_landing=False,unicorn_errno=err,last_fetched_rva=hex(seq[-1]))
            continue
        need(err is None and c.reg_read(a.UC_ARM64_REG_PC)==landing+4 and seq[-2:]==[0x125c,call_rva+4]
             and c.reg_read(gp[0])==1 and c.reg_read(gp[30])==landing
             and sorted(mirrored)==sorted(GIC),'EFI did not execute its C continuation')
        final=bytes(c.mem_read(ctx,392))
        abi=struct.unpack_from('<8Q',final,216)
        need([i for i,already_set in timers]==[2,1],'missing native timer writes')
        if mode=='timer_without_device':
            need(c.cpr_read(3,3,14,3,2)!=get(rawctx,80) and not timers[0][1],
                 'native timer control no longer reproduces the missing comparator write')
            out[mode]=dict(fetched_c_landing=True,nonzero_comparator_restored=False,
                           rejected_by_timer_comparison=True)
            continue
        for key in system:
            found,expected_value=c.cpr_read(*key),fw.cpr_read(*key)
            need(found==expected_value,f'firmware system register {key}: after {found:#x}, before {expected_value:#x}, timer slot {get(rawctx,80):#x}')
        for key in per:
            found,expected_value=c.cpr_read(3,0,*key),fw.cpr_read(3,0,*key)
            need(found==expected_value,f'firmware translation register {key} changed: {found:#x} rather than {expected_value:#x}')
        for key in (a.UC_ARM64_REG_SP_EL0,a.UC_ARM64_REG_FPCR,a.UC_ARM64_REG_FPSR):
            found,expected_value=c.reg_read(key),fw.reg_read(key)
            need(found==expected_value,f'firmware register {key} changed: {found:#x} rather than {expected_value:#x}')
        need(tuple(signature[:8])==abi and get(final,384)==1 and
             c.cpr_read(3,0,7,4,0)==FIXTURE_PAR
             and c.cpr_read(3,0,2,0,0)==ROOT and c.cpr_read(3,0,2,0,1)==EMPTY
             and c.cpr_read(3,0,1,0,0)==per[1,0,0] and c.cpr_read(3,0,12,0,0)==per[12,0,0]
             and c.reg_read(a.UC_ARM64_REG_SP)==stack and (c.reg_read(a.UC_ARM64_REG_PSTATE)&0x3c0)==0x2c0
             and all(c.reg_read(gp[i])==fw.reg_read(gp[i]) for i in range(18,31)),
             'firmware return state or ABI differs')
        out[mode]=dict(c_landing_rva=hex(call_rva+4),native_save_instructions=len(path)-len(mirrors),
            native_return_instructions=len(seq)-len(mirrored),modeled_gic_reads=len(mirrors),
            modeled_gic_writes=len(mirrored),modeled_timer_writes=len(timers),
            timer_msr_executed=True,nonzero_comparator_restored=True,saved_context_bytes=len(rawctx),
            saved_context_sha256=hashlib.sha256(rawctx).hexdigest(),saved_abi=list(map(hex,abi)),
            code_pages_read_only=True,context_execute_never=True,firmware_table_pages=4,
            verified_par_readback=True,firmware_registers_and_stack_restored=True,
            external_mmio=False,device_firmware_state=False,hardware_boot_authorized=False)
    return out
