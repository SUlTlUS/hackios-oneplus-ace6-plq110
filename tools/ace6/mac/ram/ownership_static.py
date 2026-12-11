"""Static inspection of the PLQ110 ownership diagnostic. No guest or device execution."""
from pathlib import Path

import entry_static as asm
import ownership_steps as steps
import userspace_evidence as e
from verify import MachO

SRC = {
    'headers/plq110-bsd-screen.h':'9e78bf4eca4e6409fea790efdb31176d77487f814ab6e26ddd12470f094488cb',
    'headers/plq110-bsd-screen.inc':'87b5fe2857311d4d5485e6b1af27d332e4a587a64a1371e6675fa687415de640',
    'src/osfmk/arm64/irq-handoff.c':'da9daf307120138e3f5a3da6f59e27a6e48c64af89b3bf6d45ccb40191fb027e',
}
# All instructions, including internal control-flow destinations and external
# target names. ADRP pages are checked against actual symbols separately.
REVIEWED = {
    '_plq_ownership':'147930c5d0aabc53ce7e918925eee765a31bec413cc9db13a54e7e184c4cc97a',
    '_plq_owner_maps':'86dfa1d75947531715990f65b35dd27db60a4bb54e5571fe2b2777cf020de24d',
    '_plq_owner_page':'ff68f1b793fa6fd9a203626f9dba3d6145f0d3a8226f0512271d66e70f94132a',
    '_plq_owner_read32':'491635fd7f5700ca44d055b32ac1d0157b1983612a0f0a9cd8379f0ee6b83287',
    '_plq_owner_read64':'bddac261131a3e1c714c8a0fc7ba267f8bc7876dc0ed5049f7ea70a3c3344901',
    '_plq_owner_reject':'e916b35fd6a7f64eb8711da0bd0ae5a5f6b4462a70bf14a90dec6816599a4b5e',
    '_plq110_panel_event':'219da6eb0f02929a479b0f54d0403e13bf7127158fde22aaf53daa72e12154f9',
}
EVENT='_plq110_panel_event'
OLD_OWNERS='3e87d04ed3455eda32ce52ccd3b947803027d81630b68dc9ebf98d8cabe6682c'

def code(m,p,name):
    a,b=m.body(name)
    return asm.block(m,p,a,a+len(b))

def form(m,q):
    rows=[]; a=q[0].va; end=q[-1].va+4
    for i in q:
        arg=i.arg
        if i.op in ('bl','b','tbz','tbnz','cbz','cbnz') or i.op.startswith('b.'):
            target=asm.target(i)
            val=str(target-a) if a<=target<end else '|'.join(sorted(m.by_addr.get(target,()))) or hex(target)
            arg=arg.rsplit('0x',1)[0]+'@'+val
        if i.op=='adrp':arg=arg.split(',')[0]+', @page'
        rows.append(i.op+' '+arg)
    return rows

def pin(m,q):
    return e.sha('\n'.join(form(m,q)).encode())

def edge(m,q,n):
    addr=e.sym(m,n)
    return [i for i in q if i.op in ('b','bl') and asm.target(i)==addr]

def page(i):
    e.require(i.op=='adrp','missing symbol page')
    return int(i.arg.split(', ')[1],16)

def unchanged_init(m,path,old,oldpath):
    name='_gic_v3_irq_cpu_init'; nq=code(m,path,name);oq=code(old,oldpath,name)
    new=form(m,nq);prior=form(old,oq)
    e.require(len(new)==len(prior),'GIC entry length changed')
    for i,(after,before) in enumerate(zip(new,prior)):
        if after!=before:
            # The string table moves when the new diagnostic labels are added.
            # The installed callback address can move for exactly the same reason.
            def resolved(image,q):
                adr,add=q[i-1:i+1]
                v=add.arg.split(', ')
                e.require(adr.op=='adrp' and add.op=='add' and len(v)==3 and v[0]==v[1]==adr.arg.split(',')[0],
                          'GIC init semantic change')
                target=page(adr)+asm.imm(v[2])
                if target==e.sym(image,'_gic_irq_handler'):return '_gic_irq_handler'
                b=e.data_at(image,target,32).split(b'\0',1)[0]
                e.require(b in (b'reg',b'/arm-io/gic',b'redistributor-stride'),'unreviewed GIC reference')
                return b
            e.require(resolved(m,nq)==resolved(old,oq),'different GIC input or handler')
    e.require(len(edge(m,nq,'_plq_ownership'))==2,'ownership scan missing before or after enable')
    return [hex(i.va) for i in edge(m,nq,'_plq_ownership')]

def audit(m,previous,binpath):
    """Check the exact sources and linked CPU0 read, rejection, paint, and reset paths."""
    p=Path(binpath);oldp=steps.CONTROL;old=MachO(oldp)
    e.require(e.sha(old.data)==steps.CONTROL_SHA,'different physical predecessor')
    if not hasattr(previous,'edges'):previous=MachO(previous)
    e.require(previous.edges('_plq_ownership')=={'_plq_stop'},'not an original ownership predecessor')
    for f,want in SRC.items():
        e.require(e.sha(e.read(p.parent/f,64<<10))==want,'different generated '+f)
    oldown=code(old,oldp,'_plq_ownership')
    e.require(pin(old,oldown)==OLD_OWNERS,'physical predecessor lost a bank or condition')
    q={n:code(m,p,n) for n in REVIEWED}
    for n,want in REVIEWED.items():
        e.require(pin(m,q[n])==want,'changed linked instructions or branch target in '+n)
    for n in ('_plq_stop','_gic_irq_handler','_ml_io_map','_pmap_map_bd'):
        e.require(form(m,code(m,p,n))==form(old,code(old,oldp,n)),'existing handoff changed '+n)
    scans=unchanged_init(m,p,old,oldp)
    o=q['_plq_ownership']; mp=q['_plq_owner_maps']; pg=q['_plq_owner_page']; pe=q[EVENT]
    e.require(page(o[5])+0xae0==e.sym(m,'_gicd_base') and page(o[12])+0x4c8==e.sym(m,'_plq110_irq_receipt')+40,
              'scan uses the wrong distributor or report destination')
    for jump in (i for i in pe if i.op=='adrp'):
        e.require(page(jump)==e.sym(m,'_plq110_panel')&~4095,'different panel RAM')
    e.require((e.sym(m,'_plq110_panel')&4095)+44==0x27c,'linked panel layout differs')
    # Scalar width and order. An owner refusal branches before any later
    # register read. High IRQs use two plain word loads per implemented bank.
    reads32=edge(m,o,'_plq_owner_read32');read64=edge(m,o,'_plq_owner_read64')
    e.require(len(reads32)==5 and len(read64)==1 and reads32[0].va<read64[0].va<reads32[1].va,
              'changed scalar count/order')
    ids=[asm.imm(o[o.index(i)-1].arg.split(', ')[1]) for i in reads32]
    e.require(ids==[steps.EVENT0+j for j in (2,4,5,6,7)],'one local read has the wrong marker')
    e.require([(i.op,i.arg) for i in q['_plq_owner_read32'] if i.op=='ldr']==[('ldr','w0, [x19]')] and
              [(i.op,i.arg) for i in q['_plq_owner_read64'] if i.op=='ldr']==[('ldr','x0, [x19]')],
              'MMIO reads duplicated, widened or elided')
    e.require([i.arg for i in o if i.op=='ldr' and i.arg.startswith('w')]==
              ['w11, [x11]','w12, [x8], #0x4','w9, [x8]','w10, [x8, #0x800]'],
              'unreviewed SPI or ESPI read')
    addr={n:e.sym(m,n) for n in REVIEWED}
    # All reject callsites are tied to the actual guarded branch by the
    # complete control-flow digest above. The detail register still carries
    # the current bank for SPI/ESPI, zero for local ownership, or GICR_CTLR.
    rejects=edge(m,o,'_plq_owner_reject')
    e.require(len(rejects)==4 and [x.arg for x in o if x.op=='mov' and x.arg in
              ('w0, #0x5','w0, #0x6','w0, #0x7','w0, #0x8')]==
              ['w0, #0x7','w0, #0x8','w0, #0x6','w0, #0x5'],'changed GIC rejection cases')
    e.require(len(edge(m,mp,'_plq_owner_page'))==4 and [i.op for i in pg[:7]]==
              ['mrs','at','isb','mrs','msr','isb','mrs'] and pg[1].arg=='s1e1r, x0' and
              pg[4].arg=='PAR_EL1, x8','unexpected translation or unbalanced PAR')
    e.require([i.arg for i in mp if i.op=='mrs']==['x8, CurrentEL','x8, MPIDR_EL1','x8, DAIF','x8, SCTLR_EL1'],
              'unexpected EL1 admission')
    e.require(edge(m,mp,EVENT)[1].va<edge(m,mp,'_plq_stop')[0].va and
              len(edge(m,q['_plq_owner_reject'],EVENT))==1 and
              edge(m,q['_plq_owner_reject'],EVENT)[0].va<edge(m,q['_plq_owner_reject'],'_plq_stop')[0].va,
              'a failure did not reach the native panel before the standard stop')
    # The MAP failure and the original Rxx both latch fatal. A subsequent
    # generic STOP bypasses every latest/detail/fatal store and the repaint.
    st=asm.find(pe,'str','w9, [x8, #0x27c]')
    ci=pe.index(asm.find(pe,'cmp','w19, #0x25'))
    e.require(asm.target(pe[ci+1])==st.va-8 and (pe[ci+2].op,pe[ci+2].arg)==('cmp','w19, #0x10') and
              asm.target(asm.find(pe,'cbnz','w9, '+hex(pe[-8].va)))>=st.va+4,
              'MAP FAILED could be replaced by R03')
    stop=code(m,p,'_plq_stop'); notice=code(m,p,'_plq110_irq_notice')
    e.require(len(edge(m,notice,EVENT))==2 and edge(m,stop,'_plq110_irq_notice')[0].va<
              edge(m,stop,'_plq110_os_reset_after_display')[0].va,'weak notice or no standard reset')
    return dict(kernel_sha256=e.sha(m.data),previous_device_sha256=steps.CONTROL_SHA,linked_scan_calls=scans,
                labels=steps.LABELS,code_sha256=REVIEWED.copy(),symbols={k:hex(v) for k,v in addr.items()},
                physical_translation_pages=['0x16000000','0x16080000','0x16090000','0x16001000'],
                effective_device_attr=0,translation='AT S1E1R with PAR restore/readback',
                scalar_mmio_reads_on_success={'32bit':5,'64bit':1},
                banks={'SPI':{'count':31,'reads_per_bank':2,'last_valid_mask':'0x0fffffff'},
                       'ESPI':{'count':32,'reads_per_bank':2,'last_valid_mask':'0xffffffff'}},
                declines=[5,6,7,8],map_failure_latches_before_stop3=True,guest_executed=False,device_access=False)
