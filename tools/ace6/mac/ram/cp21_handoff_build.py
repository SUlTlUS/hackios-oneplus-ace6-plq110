"""Compile one detached PLQ110 post-EBS, CPU0/PPI27 kernel. No package or device entry."""
import argparse, hashlib, json, os, shlex, subprocess, tempfile
from pathlib import Path
import clock_kernel as ck
import run as ram
from cp20_exception_state import B,KDIR,KERNEL,ROOT,limited,need,sha,vm
from verify import MachO

BOARD=ROOT/'devices/ace6/xnu26'
_KREL=Path('out/ace6/kernel-src/xnu-src/xnu-12377.121.6')
SRC=next((p.resolve() for p in (
    Path(os.environ['ACE6_KERNEL_SRC']).expanduser() if os.environ.get('ACE6_KERNEL_SRC') else None,
    ROOT/_KREL, ROOT.parent/'ace6-work'/_KREL, ROOT.parent/'ace6-mac/ace6-work'/_KREL,
) if p and p.is_dir()), (ROOT/_KREL).resolve())
DONOR=SRC.parents[1]/'xnu/files/osfmk/arm64/gic_v3_irq.c'
REL=Path('osfmk/arm64/gic_v3_irq.c')
ORIGINAL='3105069c0349877ce80dfa08fc066b8161e2180878df1e82bb620398572f47b3'
LIST='af7abefe78270660737cbc996dfc6372deef431c79f32a6125688a06976de420'
OBJ_H={'cpuid.o':'e6f2cc00d4d3ea73c2d4fcff67dbb61905eef843f0ca908d568484626a18abc0',
       'machine_routines.o':'b7e740b1feb2caf47db842d3b622bb30036656629c94e8fba4d08d88d7038b9c',
       'loader_return.o':'2abd1927aa30d5bb23245b7f36b0bb4f5c7563c6b0bdd0fe64af670bb0a03f98'}
def build(*,timed_reset=False):
    os.umask(0o077);src=SRC;obj=src/'BUILD/obj/DEVELOPMENT_ARM64_BCM2837'
    need(ram.revision(src)==ram.profile()['xnu_commit'] and sha(limited(KERNEL,48<<20))==vm.PIN,
         'incorrect XNU source or input kernel')
    for path in (src/REL,DONOR):need(sha(limited(path,1<<20))==ORIGINAL,'GIC donor not the actual compiler input')
    for k,h in OBJ_H.items():need(sha(limited(KDIR/k,2<<20))==h,'unqualified clock object')
    parent=(B/'mac-build').resolve(); out=Path(tempfile.mkdtemp(prefix='cp21-handoff-',dir=parent))
    print('private build '+str(out),file=__import__('sys').stderr,flush=True)
    s=out/'src';p=s/REL;p.parent.mkdir(parents=True);p.write_bytes(limited(src/REL,1<<20))
    irq=limited(BOARD/'irq-handoff.c',1<<20)
    if timed_reset:
        same=b'extern uint64_t loader_stub_slot[4];'
        end=b'for (;;) { __asm__ volatile("wfi" ::: "memory"); }'
        need(irq.count(same)==irq.count(end)==1,'changed GIC termination source')
        irq=irq.replace(same,same+b'\n#include "irq-handoff-reset.c"').replace(end,b'plq110_os_reset_after_display();')
        (p.parent/'irq-handoff-reset.c').write_bytes(limited(BOARD/'irq-handoff-reset.c',1<<20))
    (p.parent/'irq-handoff.c').write_bytes(irq)
    argv=['/usr/bin/patch','--batch','-p1','-i',str(BOARD/'irq-handoff.patch')]
    tmp=out/'tmp';tmp.mkdir();env=dict(os.environ,ZERO_AR_DATE='1',TMPDIR=str(tmp))
    ck.run_logged(argv,s,env,out/'patch.log')
    with ram.source_lock(src):
        recipes=ck.named_recipes(obj);database=json.loads(recipes['compile_commands.json'])
        rows=[r for r in database if r['file']==str(src/REL)]
        need(len(rows)==1,'unmatched compile recipe')
        row=rows[0];a=list(row['arguments']);d=Path(row['directory']);cc=subprocess.check_output(['xcrun','--find','clang'],text=True).strip()
        need(a[0]==cc and a.count('-c')==a.count('-o')==a.count(str(src/REL))==1 and
             a[a.index('-o')+1]=='gic_v3_irq.o' and d==obj/'osfmk/DEVELOPMENT' and
             not any(t.startswith(('-MF','-MJ','-MD','-MMD','-save-temps','-fprofile','-serialize-diagnostics','@')) for t in a),
             'unknown compiler recipe')
        a[a.index(str(src/REL))]=str(p);a[a.index('-o')+1]=str(out/'gic_v3_irq.o')
        a.extend(['-DPLQ110_EBS_PPI27_ONLY=1','-fdebug-prefix-map='+str(s)+'=/PLQ110-EBS'])
        ck.run_logged(a,d,env,out/'compile.log')
        old=limited(KDIR/'diag.filelist',1<<20);need(sha(old)==LIST,'changed baseline clock filelist')
        listing=old.decode().splitlines();orig=str(d/'gic_v3_irq.o');need(listing.count(orig)==1,'missing original GIC object')
        listing[listing.index(orig)]=str(out/'gic_v3_irq.o');lst=out/'os.filelist';lst.write_text('\n'.join(listing)+'\n')
        flags=shlex.split(recipes['.LDFLAGS'].decode().strip('\0\n'))
        libs=shlex.split(recipes[ck.ARCHIVES].decode())
        need(flags[-1]=='-lcc_kext' and '-o' not in flags and flags[0].endswith('/clang++') and
             bool(libs),'unknown linker recipe')
        def link(filelist,name):
            a=flags[:-1]+['-Wl,-reproducible','-Wl,-oso_prefix,.','-filelist',str(filelist)]+[
                str(obj/i) for i in ('lastkerneldataconst.o','lastkernelconstructor.o','nonlto.o','version.o')
            ]+['-o',name+'.unstripped']+flags[-1:]+libs
            ck.run_logged(a,out,env,out/(name+'.link.log'));ck.run_logged(
                ['xcrun','strip','-S',name+'.unstripped','-o',name+'.bin'],out,env,out/(name+'.strip.log'))
            return limited(out/(name+'.bin'),48<<20)
        baseline=link(KDIR/'diag.filelist','baseline');ck.compare_relink(limited(KERNEL,48<<20),baseline)
        raw=link(lst,'mach.plq110.os');digest=sha(raw);need(raw==link(lst,'mach.plq110.os'),'unstable OS relink')
    m=MachO(out/'mach.plq110.os.bin')
    from cp21_handoff_replay import review,scenarios
    tests=scenarios(m)
    (out/'scenarios.json').write_text(json.dumps(dict(kernel=digest,review=review(m),cases=tests),indent=2)+'\n')
    result=dict(kernel=digest,prior_kernel=vm.PIN,prior_gic_source=ORIGINAL,reference_tree_commit=ram.revision(src),
                source_sha256={f.name:sha(limited(f,1<<20)) for f in (Path(__file__),BOARD/'irq-handoff.patch',BOARD/'irq-handoff.c',
                    Path(__file__).with_name('cp21_handoff_replay.py'))},asm=review(m),scenarios={k:v["final_reason"] for k,v in tests.items()},compiler=cc,stable_relink=True,
                firmware_boot_services_callable=False,device_boot_authorized=False,host_only=True)
    if timed_reset:
        from cp21_reset_proof import verify
        result['timed_reset']=verify(m)
        result['source_sha256'].update({f.name:sha(limited(f,1<<20)) for f in
                 (BOARD/'irq-handoff-reset.c',Path(__file__).with_name('cp21_reset_proof.py'))})
    (out/'report.json').write_text(json.dumps(result,indent=2)+'\n')
    return out,result
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--timed-reset",action="store_true")
    p,j=build(timed_reset=ap.parse_args().timed_reset);print(json.dumps(dict(directory=str(p),sha256=j['kernel'],host_only=True)))
