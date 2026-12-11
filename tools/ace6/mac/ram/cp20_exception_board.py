"""Fixed, host-only CP21 normal-boot boundary and read-only GIC survey evidence."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import struct
from unittest.mock import patch

import irq_replay as irq
from cp20_exception_state import B,KDIR,KERNEL,PA,VP,actual_kernel,limited,need,sha,symbol,vm

ADC=B/"private/runtime.dtb"
SURVEY=B/"mac-build/fw-survey-CK2iErOz/summary.json"
CP10=B/"observations/mac-cp10-clockcpu-ycx48nrk/round/usb/firmware.log"
CP31=B/"observations/mac-cp31-rootconfig-vlhmf2t3/round/usb/firmware.log"
PINS={ADC:'64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3',
      SURVEY:'7c84c9dd63fb8407cbabb2411448386aeeb077d931ee32f6bd72846bdfc74512',
      CP10:'0ce1872d48f854aec30779b04772b32d9db1bccd9459e41e86fa90f979a387c7',
      CP31:'f3ea3579ae7098340ea176c5153aeaa5e0cc8d5c363b41ab00af7d9add982adf'}
GIC=('D ctl=D0 typer=F96B011F rd=1 waker=6','PPI27 group=1 mod=0 enable=0 pending=1 active=0 prio=0',
     'CPU sre=7 ctl=88400 pmr=F8 bpr=3 en=0 ap1r0=0 vctl=5 daif=2C0')
TYPED={'_arm_init':('_PE_init_printf','_cpu_machine_idle_init','_PE_init_platform','_pe_arm_debug_init_early',
                   '_PE_init_cpu','_fiq_context_init','_machine_startup'),
       '_machine_startup':('_kernel_bootstrap',),
       '_kernel_bootstrap':('_mac_policy_init','_kernel_thread_create','_load_context'),
       '_kernel_bootstrap_thread':('_sched_startup','_PE_init_iokit','_bsd_init'),
       '_bsd_init':('_IOFindBSDRoot','_vfs_mountroot','_bsd_utaskbootstrap'),
       '_bsdinit_task':('_load_init_program',),'_load_init_program':('_load_init_program_at_path',)}

def static_sites(m):
    seen={}
    for name,names in TYPED.items():
        a,b=m.body(name); words=struct.unpack('<'+'I'*(len(b)//4),b); sites=[]
        for i,op in enumerate(words):
            if op>>26&31!=5:continue
            d=op&0x3ffffff;pc=a+i*4;to=pc+4*(d-(1<<26) if d&(1<<25) else d)
            if name=='_arm_init' and to==symbol(m,'_loader_checkpoint'):
                prev=words[i-1]
                need(prev&0xffe0001f==0x52800000,'changed checkpoint immediate')
                cp=prev>>5&0xffff
                if cp in (20,21):sites.append([hex(pc),'CP'+str(cp)])
            else:
                for dest in names:
                    if to==symbol(m,dest):sites.append([hex(pc),dest])
        need(all(any(dst==k for _,dst in sites) for k in names),'call site missing in '+name)
        seen[name]=sites
    need(['0xfffffff007538a70','CP20'] in seen['_arm_init'] and ['0xfffffff007538aec','CP21'] in seen['_arm_init']
         and '_pe_init_fiq' in m.edges('_PE_init_cpu') and m.edges('_pe_init_fiq')=={'_gic_v3_irq_cpu_init'},
         'CP20 / CP21 hardware path changed')
    return seen

def earlier_board():
    blobs={p:limited(p,2<<20) for p in PINS}
    need(all(sha(b)==PINS[p] for p,b in blobs.items()),'unreviewed board capture')
    for p,requests in ((CP31,('BEFORE','AFTER')),(CP10,('BEFORE',))):
        lines=blobs[p].decode().splitlines()
        for phase in requests:
            need([x for x in lines if x.startswith('PLQ110 GIC '+phase+' ')]==
                 ['PLQ110 GIC '+phase+' '+suffix for suffix in GIC],'inconsistent GIC observation')
    j=json.loads(blobs[SURVEY]);v=[s for s in j['surveys'] if s.get('tag')=='vmsurveye']
    need(len(v)==1 and v[0]['status']=='PASS' and v[0]['before']==v[0]['after']==
         {'on':1,'off':254,'pending':0,'unknown':0} and len(v[0]['pages'])==5 and
         all(p['read_identity'] and p['write_identity'] and p['par_restored'] for p in v[0]['pages']),
         'PSCI or EFI-only survey changed')
    return dict(projected_gic=list(GIC),source_sha256={p.name if p not in (CP10,CP31) else
          ('cp10.log' if p==CP10 else 'cp31.log'):h for p,h in PINS.items()},fdt=irq.fdt_geometry(ADC),
          v2_psci_cpu_masks=v[0]['before'],v2_firmware_pages=5,other_spi_ownership_observed=False,
          real_gic_initialized_by_these_tests=False,survey_contains_cp20=bool(j['actual_cp20_kernel_boot']),
          survey_contains_md0_mount=bool(j['actual_md0_mount']),survey_contains_pid1=bool(j['actual_pid1']))

def linked_percpu(m):
    # Only observed PPI and CPU fields are projected. Unobserved low register bits have a
    # declared neutral fixture. TYPER is the full observed CPU0 value. Synchronous wake is a model input.
    g=irq.Model();g.sys.update(MPIDR=0x80000000,SRE=7,AP1R0=0,PMR=0xf8,BPR1=3,IGRPEN1=0,CNTV_CTL=5)
    g.ctlr=0xd0;g.rd.update(TYPER=1,WAKER=6,IGROUPR0=irq.MASK,IGRPMODR0=0,IPRIORITYR27=0,ISENABLER0=0)
    g.pending={27};g.spi_enabled=set();r=irq.Replay(m,g);before=deepcopy(g.snapshot())
    r.initialize();init=list(g.events);after=g.snapshot();g.events.clear()
    r.run('_gic_v3_irq_quiesce',irq.SENTINEL)
    need(g.events==[] and after==g.snapshot() and after['redistributor']['WAKER']==0 and
         after['redistributor']['IPRIORITYR27']==160 and after['redistributor']['ISENABLER0']==irq.MASK
         and after['distributor_ctlr']==0xd2 and g.pending=={27},'modeled transition changed')
    a,code=m.body('_gic_v3_irq_cpu_init')
    for pc,word in ((0xfffffff00755b194,0xd518cca8),(0xfffffff00755b218,0xb9401688),
                    (0xfffffff00755b228,0xb9001688),(0xfffffff00755b2ac,0x3900014b),
                    (0xfffffff00755b2b4,0xb9000128),(0xfffffff00755b2d0,0xb9000109)):
        need(struct.unpack_from('<I',code,pc-a)[0]==word,'GIC instruction changed')
    return dict(before=before,after=after,gic_accesses=init,steps=r.steps,quiesce_accesses=g.events,
                first_changed_mmio=dict(pc='0xfffffff00755b228',address=hex(irq.R+0x14),
                                        register='GICR_WAKER',prior=6,written=4),
                kernel_calls_modeled=['ml_get_cpu_count','ml_install_interrupt_handler','kprintf'],
                prerequisites_modeled=['DT lookup and I/O mapping already populated the four base/geometry globals',
                    'only the CPU0 redistributor is modeled; measured full TYPER=1',
                    'WAKER.ChildrenAsleep clears on the next read, unrelated SPI/SGI state unspecified',
                    'priority-register implemented-bit readback is not modeled'],
                externally_observed_cpu_writes=False)

def normal_until_boundary(m):
    """Select 21 in the initially generated loader slot. Retain the CP20 VM audit and all its stops."""
    import unicorn as u
    from unicorn import arm64_const as arm
    original=vm.bp.setup;seen=[];facts={};slot=symbol(m,'_loader_stub_slot')
    def setup(*args):
        cfg=original(*args);c=cfg[0]
        for at in (slot+16,slot-VP+PA+16):
            need(struct.unpack('<Q',bytes(c.mem_read(at,8)))[0]==20,'initial loader selector differs')
            c.mem_write(at,struct.pack('<Q',21))
        addr=symbol(m,'_loader_checkpoint')
        def checkpoints(uc,pc,n,_):
            if uc.reg_read(arm.UC_ARM64_REG_X0)==20:seen.append('CP20')
        c.hook_add(u.UC_HOOK_CODE,checkpoints,begin=addr,end=addr)
        def visit(tag):
            def arrived(uc,pc,n,_):
                if seen:
                    seen.append(tag);facts[tag]=dict(pc=hex(pc),x0=hex(uc.reg_read(arm.UC_ARM64_REG_X0)),
                                              x1=hex(uc.reg_read(arm.UC_ARM64_REG_X1)),
                                              irq_masked=bool(uc.reg_read(arm.UC_ARM64_REG_PSTATE)&0x80))
            return arrived
        for tag in (*TYPED['_arm_init'],'_pe_init_fiq','_gic_v3_irq_cpu_init','_pe_arm_init_interrupts','_ml_io_map'):
            addr=symbol(m,tag);c.hook_add(u.UC_HOOK_CODE,visit(tag),begin=addr,end=addr)
        return cfg
    with patch.object(vm.bp,'setup',setup):
        r=vm.replay(KERNEL,B/'private',KDIR/'repeatable-cp14-cp16/bootstrap.json',KDIR/'stage0-host.xnup',
            B/'mac-build/host-adt-ok-qqwm63bx/dt-root-0.bin',CP10,target=20,
            pram_efi=B/'xnu26-rootconfig/ace6-xnu26.efi',pram_log=CP31,display_ptes=True)
    need(seen and seen[0]=='CP20' and r['checkpoints'][-1]==20 and r['stop_pc']!='0xfffffff0075594c0',
         'did not observe normal CP20 fallthrough')
    return dict(host_loader_selected=21,first_vm_guard=r['failure'],seen=seen,observed=facts,pc=r['stop_pc'],
                covered_checkpoints=r['checkpoints'],first_fault=r['first_fault'],guard=r['blocked'],
                after_cp20_irq_masked=all(x['irq_masked'] for x in facts.values()),steps=r['steps'],
                gic_hardware_backing_supplied=False,cp21_reached=False)

def run(full):
    m=actual_kernel()
    report=dict(kernel=sha(m.data),prior=earlier_board(),normal_linked_sites=static_sites(m),
            isolated_gic_routines=linked_percpu(m),host_only=True,device_boot_authorized=False)
    if full:report['normal_host_boot']=normal_until_boundary(m)
    return report


if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--include-normal-boot',action='store_true')
    print(json.dumps(run(p.parse_args().include_normal_boot),indent=2))
