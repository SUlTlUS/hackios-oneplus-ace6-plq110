"""Run host checks against one explicitly fingerprinted OS kernel and final OS ADT."""
import argparse,json,os
from pathlib import Path
from cp20_exception_state import ROOT,limited,need,sha
from cp21_handoff_replay import review,scenarios,ramdisk_end
from cp21_reset_proof import verify as reset
from verify import MachO

def usb():
    src=ROOT/'devices/ace6/reference/drivers/usb'
    data=limited(src/'hakios.ace6_usb.c',512<<10);man=json.loads(limited(src/'source-manifest.json',32768))
    need(sha(data)==man['output_sha256']=='6508d2aca688a806788a46bab665319f15cfaea1672640e2f2ea58fc6c0cc04b',
         'unknown old-board USB implementation')
    loc={}
    for label,find in (('dma_pool',b'xu_dma_pool.virtual_base=(void *)ml_io_map_unmappable'),
                       ('start',b'Usb->StartController(Usb)'),('endpoints',b'Usb->ConfigureEnableEndpoints(Usb'),
                       ('opt_in',b'PE_parse_boot_argn("ace6_usb",')):
        hits=[i for i,l in enumerate(data.splitlines(),1) if find in l]
        need(len(hits)==1,'unbound USB dependency '+label);loc[label]=hits[0]
    return dict(donor_lines=loc,legacy_driver_sha256=sha(data),dma_pa='0xc2000000',dma_bytes=4<<20,
                 usable_by_read_only_os=False,firmware_usb_available_after_ebs=False,
                 use_disabled=True,reason='Starting the controller, DMA transfers and endpoints require a writable runtime transport.')

def run(k,t,expected):
    need(not k.is_symlink() and 0<k.stat().st_size<48<<20 and len(expected)==64,'invalid kernel')
    m=MachO(k);need(sha(m.data)==expected,'unexpected requested OS candidate')
    tree=limited(t,32768)
    report=dict(kernel=expected,tree_bytes=len(tree),private_tree_sha256=sha(tree),dt_physical=hex(ramdisk_end(tree)),
                gic=review(m),native_cpu_and_tree=scenarios(m,tree,admitted_os_tree=t),cases=scenarios(m),
                actual_phone_kernel_boot=False,complete_scheduler_executed=False,pid1_observed=False,
                usb=usb(),tools_sha256={Path(f).name:sha(limited(f,1<<20)) for f in
                   (Path(__file__),Path(__file__).with_name('cp21_handoff_replay.py'),Path(__file__).with_name('cp21_reset_proof.py'))})
    if '_plq110_os_reset_after_display' in m.syms:report['timed_psci_reset']=reset(m)
    return report

if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('kernel',type=Path);p.add_argument('private_tree',type=Path);p.add_argument('--sha256',required=True)
    args=p.parse_args();print(json.dumps(run(args.kernel,args.private_tree,args.sha256),indent=2))
