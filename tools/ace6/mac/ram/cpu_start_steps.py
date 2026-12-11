"""Instrument normal CPU0 initialization on the already witnessed PLQ110 board. Static build only."""
from pathlib import Path

import entry_kernel as k
import userspace_evidence as e

GIC=Path('osfmk/arm64/gic_v3_irq.c')
PREVIOUS=e.BUILD/'cp21-handoff-dfp684wl'
FILES={
    GIC.name:'d8d86da07e64427416c956dab14829fa774bd37cd0db47f343fd810311a38948',
    'irq-handoff.c':'2018dbed681f58dd0e1258fb95a9dc6eb8229774adcaa365bad005c69ba363e6',
    'irq-handoff-reset.c':'03829322dc6f0b66c6dced08be71984252ef8cc5dab10e4f68fade3cabcb3503'}
# Each code means the call immediately following it is about to run.
ARM_STEPS=[
    ('CPU DEBUG','pe_arm_debug_init_early(&BootCpuData);'),
    ('CPU TOPOLOGY','if (!cpu_config_correct) {'),
    ('CPU MAP','ml_map_cpu_pio();'),
    ('CPU TIMEBASE','cpu_timebase_init(TRUE);'),
    ('CPU KPERF','kptimer_curcpu_up();'),
    ('CPU IRQ SETUP','PE_init_cpu();')]
GIC_STEPS=['GIC TREE','GIC DIST MAP','GIC REDIST MAP','GIC READBACK','GIC OWNERS','GIC TIMER','GIC WAKE','GIC HANDLER']
MORE=['CPU FIQ','MACH START','VM BOOTSTRAP','VM READY','MACH INIT']
LABELS=[label for label,_ in ARM_STEPS]+GIC_STEPS+MORE
EVENT='_plq110_panel_event'


def en(label):
    return 'PLQ_STEP_'+label.replace(' ','_')


def before(code,anchor,label):
    return k.once(code,anchor,'plq110_panel_event('+en(label)+',0);\n\t'+anchor)


def sources(out):
    from bsd_panel import START, HEADER, INC
    inc=out/'headers'; hp=inc/HEADER; s=hp.read_text()
    hp.write_text(k.once(s,'PLQ_EXEC_RETURN, PLQ_GIC_STOP','PLQ_EXEC_RETURN, PLQ_GIC_STOP,\n    '+', '.join(map(en,LABELS))))
    p=inc/INC;s=p.read_text()
    s=k.once(s,'"GIC STOP R"};','"GIC STOP R",\n    '+','.join('"'+x+'"' for x in LABELS)+'};')
    # Only widen the range of printable events. Fail/terminal ownership stays separate.
    e.require(s.count('event>PLQ_GIC_STOP')==2,'panel dispatch changed')
    p.write_text(s.replace('event>PLQ_GIC_STOP','event>'+en(LABELS[-1])))
    d=out/'src';p=d/k.ARM;s=p.read_text()
    a=s.index('PE_init_platform(TRUE, &BootCpuData);');b=s.index('machine_startup(args);',a)+len('machine_startup(args);')
    t=s[a:b]
    for label,anchor in ARM_STEPS+[('CPU FIQ','fiq_context_init(TRUE);'),('MACH START','machine_startup(args);')]:
        t=before(t,anchor,label)
    p.write_text('#include "'+HEADER+'"\n'+s[:a]+t+s[b:])
    p=d/START;s=p.read_text()
    s=before(s,'vm_mem_bootstrap();','VM BOOTSTRAP')
    s=k.once(s,'\n\tvm_mem_bootstrap();','\n\tvm_mem_bootstrap();\n\tplq110_panel_event('+en('VM READY')+',0);')
    p.write_text(before(s,'machine_init();','MACH INIT'))
    src=PREVIOUS/'src'/GIC.parent;dest=d/GIC.parent;dest.mkdir(parents=True,exist_ok=True)
    e.require(e.sha(e.read(PREVIOUS/'gic_v3_irq.o',1<<20))=='30790059a09881c668e21e4e854fb37fb40298b40e04049ded78a9768f363f08','different tested GIC object')
    for name,pin in FILES.items():
        raw=e.read(src/name,64000);e.require(e.sha(raw)==pin,'different witnessed GIC source '+name)
        s=raw.decode()
        if name==GIC.name:
            x='gic_v3_irq_cpu_init(void)\n{';s=k.once(s,x,x+'\n\tplq110_panel_event('+en('GIC TREE')+',0);')
            for label,anchor in [('GIC DIST MAP','gicd_base = ml_io_map(soc_base + reg[0], reg[1]);'),('GIC REDIST MAP','gicr_base = ml_io_map(soc_base + reg[2], reg[3]);')]:
                s=before(s,anchor,label)
            s='#include "'+HEADER+'"\n'+s
        if name=='irq-handoff.c':
            for label,anchor in [('GIC READBACK','if (gic_read32(gicd_base+4)!='),('GIC OWNERS','plq_ownership(rd);\n    plq_phase(1);'),('GIC TIMER','plq_phase(1);'),
                                ('GIC WAKE','uint32_t waker=gic_read32(rd+GICR_WAKER);'),('GIC HANDLER','plq_phase(2);')]:
                s=before(s,anchor,label)
        (dest/name).write_text(s)
    return [k.ARM,GIC]
