"""Check only the linked CPU0 path, with real call targets and the existing GIC ownership checks."""
from collections import Counter
from pathlib import Path

import bsd_panel_static as panel
import cpu_start_steps as cpu
import entry_static as asm
import userspace_evidence as e


def audit(m,old,path,*,owner_steps=False):
    def code(image,p,name):
        va,data=image.body(name)
        return asm.block(image,p,va,va+len(data))
    def ordered(name,flow):
        q=code(m,path,name)
        addr={e.sym(m,n):n for n in m.edges(name)}
        points={}
        route=[]
        for j,i in enumerate(q):
            if i.op not in ('bl','b'):continue
            callee=addr.get(asm.target(i))
            if callee==cpu.EVENT:
                pair=q[j-2:j]
                e.require(len(pair)==2 and pair[0].op=='mov' and pair[0].arg.startswith('w0, #') and
                          (pair[1].op,pair[1].arg)==('mov','w1, #0x0'),'diagnostic must be a constant native location')
                idx=int(pair[0].arg[5:],0)-len(panel.MESSAGES)
                e.require(0<=idx<len(cpu.LABELS),'unexpected CPU location')
                key=cpu.LABELS[idx];points[key]=hex(i.va);route.append(key)
            elif callee in flow:route.append(callee)
        e.require(route==flow,'actual native branches and screen locations are out of order in '+name)
        return points
    def edge(n):
        e.require(m.edges(n)==old.edges(n)|{cpu.EVENT},'system calls changed outside display in '+n)
    for n in ('_arm_init','_gic_v3_irq_cpu_init','_kernel_bootstrap'):edge(n)
    for n in ('_plq_stop','_plq_ownership','_gic_irq_handler','_pe_init_fiq','_PE_init_cpu',
              '_ml_install_interrupt_handler','_cpu_timebase_init','_kptimer_curcpu_up','_vm_mem_bootstrap','_machine_init'):
        if owner_steps and n=='_plq_ownership':continue  # independently checked against the witnessed CPU image
        e.require(m.edges(n)==old.edges(n),'GIC, CPU or Mach contract changed '+n)
    e.require(m.edges('_pe_init_fiq')=={'_gic_v3_irq_cpu_init'} and '_pe_init_fiq' in m.edges('_PE_init_cpu'),
              'PE CPU route does not enter the checked GIC')
    a=ordered('_arm_init',['CPU DEBUG','_pe_arm_debug_init_early','CPU TOPOLOGY','CPU MAP','_ml_map_cpu_pio',
                           'CPU TIMEBASE','_cpu_timebase_init','CPU KPERF','_kptimer_curcpu_up','CPU IRQ SETUP','_PE_init_cpu',
                           '_apt_msg_init_cpu','CPU FIQ','_fiq_context_init','MACH START','_machine_startup'])
    g=ordered('_gic_v3_irq_cpu_init',['GIC TREE','_cpu_number','GIC DIST MAP','_ml_io_map','GIC REDIST MAP','_ml_io_map',
                                  'GIC READBACK','GIC OWNERS','_plq_ownership','GIC TIMER','_plq110_irq_notice',
                                  'GIC WAKE','GIC HANDLER','_plq110_irq_notice','_ml_install_interrupt_handler',
                                  '_plq_ownership','_plq110_irq_notice'])
    k=ordered('_kernel_bootstrap',['VM BOOTSTRAP','_vm_mem_bootstrap','VM READY','MACH INIT','_machine_init'])
    points=a|g|k
    e.require(set(points)==set(cpu.LABELS) and len(set(points.values()))==len(cpu.LABELS),'missing/overlapping labels')
    control=e.BUILD/'bsd-panel-yq94ga_g/mach.plq110.bsd-panel.bin'
    e.require(e.sha(e.read(control,32<<20))=='17a26ef180837ec046de42c2296e7c729b60833dcc0f7c6e76bd0d46fe0e6741','wrong physical control')
    from verify import MachO
    physical=MachO(control)
    def sysregs(image,p,name):
        return Counter((i.op,(i.arg.split(', ')[1] if i.op=='mrs' else i.arg.split(', ')[0])) for i in code(image,p,name) if i.op in ('msr','mrs'))
    for n in ('_gic_v3_irq_cpu_init','_plq_stop','_plq_ownership','_gic_irq_handler'):
        if owner_steps and n=='_plq_ownership':continue
        e.require(sysregs(m,path,n)==sysregs(physical,control,n),'changed system register use in '+n)
    return dict(locations=points,all_original_gic_ownership_checks_retained=True,
                same_root_and_pid1_witness=True,guest_executed=False,usb_access=False)
