"""Build a distinct, nonce-specific display for the normal PLQ110 OS. Compile and inspect only."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

import entry_kernel as k
import userspace_evidence as e
import userspace_evidence_witness as w

NAME='mach.plq110.bsd-panel'
OLD='e4bfdd0627c8d29760ad43ed59c2f5b693898fc95cde7c798e0b2f5c7283938f'
START,PE,BSD,EXEC,SYS=map(Path,('osfmk/kern/startup.c','pexpert/arm/pe_init.c','bsd/kern/bsd_init.c','bsd/kern/kern_exec.c','bsd/dev/arm/systemcalls.c'))
PINS={START:'8a328a70dfcdc8b9f67ba5325e1734a440071bf5c2f04b0e8fcb69fcade610e3',PE:'e8dc60fafb6bcf407ceaf3ec8a6ed6237d5d927d57b87827a09136a67d6482eb',
      BSD:'ff0fa9986e6dbb8a550fa0e6723c85dc131082c1a8131b262ad7b3e099ea4e66',EXEC:'a6c67471b610b951bdb914703ae13d464c46ed7ac7e75a709cf3300763af0287',
      SYS:'b6cfe4736c1b5885605f4137f7fb6687b8fa6a81e23aa086b9c4379e6081ffb0'}
HEADER='plq110-bsd-screen.h'
INC='plq110-bsd-screen.inc'
TERMINAL='APFS MD0 PID1 EL0 OPEN'


def changes(early,out,grant,args):
    k.sources(out,grant,args)
    raw={}
    for rel,digest in PINS.items():
        d=(k.BASE/'progress/src' if rel==BSD else e.BUILD/'userspace-os-rftt6wj7/src' if rel==SYS else w.SOURCE)
        b=e.read(d/rel,400000);e.require(e.sha(b)==digest,'old OS source changed '+str(rel));raw[rel]=b.decode()
    text={};h='\n#include "'+HEADER+'"\n'
    # The starter expressly reserves everything before idle-thread creation.
    text[START]=k.once(raw[START], '\tidle_thread_create(processor, idle_thread);','\tidle_thread_create(processor, idle_thread);\n\tplq110_panel_event(PLQ_BOOT_THREAD,0);')
    text[PE]=k.once(raw[PE], '\t\tpe_arm_init_interrupts(args);','\t\tplq110_panel_event(PLQ_IRQ_IN,0);\n\t\tpe_arm_init_interrupts(args);\n\t\tplq110_panel_event(PLQ_IRQ_RETURN,0);')
    s=k.once(raw[BSD], 'void\nbsd_init(void)\n{','void\nbsd_init(void)\n{\n\tplq110_panel_event(PLQ_BSD,0);')
    a='\terr = IOFindBSDRoot(rootdevice, sizeof(rootdevice), &rootdev, &flags);'
    s=k.once(s,a,'\tplq110_panel_event(PLQ_FIND,0);\n'+a+'\n\tplq110_panel_event(PLQ_FIND_RETURN,(unsigned)err);')
    s=k.once(s,'        plq110_progress_note(32);','        plq110_panel_event(PLQ_MD0,0);\n        plq110_progress_note(32);')
    a='\t\tif (0 == (err = vfs_mountroot())) {\n\t\t\tbreak;\n\t\t}'
    s=k.once(s,a,'\t\tplq110_panel_event(PLQ_MOUNT,0);\n\t\tif (0 == (err = vfs_mountroot())) {\n\t\t\tplq110_panel_event(PLQ_VFS,0);\n\t\t\tbreak;\n\t\t}\n\t\tplq110_panel_event(PLQ_MOUNT_ERR,(unsigned)err);')
    a='\tif (VFS_ROOT(mountlist.tqh_first, &init_rootvnode, vfs_context_kernel())) {'
    s=k.once(s,a,'\tint plq_root_status=VFS_ROOT(mountlist.tqh_first, &init_rootvnode, vfs_context_kernel());\n\tif (plq_root_status) {\n\t\tplq110_panel_event(PLQ_ROOT_ERR,(unsigned)plq_root_status);')
    s=k.once(s,'if (ok) { plq110_progress_note(64); plq110_progress_show(); }','if (ok) { plq110_panel_event(PLQ_APFS,0); plq110_progress_note(64); plq110_progress_show(); }')
    text[BSD]=s
    a='void\nload_init_program(proc_t p)'
    wrapper='''/* Capture the real exec return. The previous proc may have been replaced
 * after a successful self-exec, so it is inspected only before calling it. */
static __attribute__((noinline)) int
plq110_panel_load(proc_t p, user_addr_t scratch, const char *path)
{
    bool target=p && p==initproc && p==current_proc() && proc_pid(p)==1 && path && strcmp(path,"/sbin/launchd")==0;
    if (target) {plq110_panel_event(PLQ_LAUNCH,0);}
    int result=load_init_program_at_path(p,scratch,path);
    if (target) {plq110_panel_event(PLQ_EXEC_RETURN,(unsigned)result);}
    return result;
}
'''
    s=k.once(raw[EXEC],a,wrapper+'\n'+a)
    s=k.once(s,'static int\nload_init_program_at_path(proc_t p,','static __attribute__((noinline)) int\nload_init_program_at_path(proc_t p,');needle='error = load_init_program_at_path(p, (user_addr_t)scratch_addr, '
    e.require(s.count(needle)==3,'changed init program dispatch');text[EXEC]=s.replace(needle,'error = plq110_panel_load(p, (user_addr_t)scratch_addr, ')
    keeper='plq110_stage0_keep_screen(void)\n{'
    s=k.once(raw[SYS],keeper,keeper+'\n    plq110_panel_repaint();')
    a='plq110_irq_notice(uint32_t phase, uint32_t reason)\n{'
    s=k.once(s,a,a+'\n    if (phase==3 && !reason) {plq110_panel_event(PLQ_GIC_READY,0);}\n    if (phase==0xff && reason>=1 && reason<=20) {plq110_panel_event(PLQ_GIC_STOP,reason);}')
    a='    os_atomic_store(&plq110_stage0_first_svc.state, 2, release);\n    plq110_stage0_screen();'
    s=k.once(s,a,'    os_atomic_store(&plq110_stage0_first_svc.state, 2, release);\n    uint8_t panel_id[8];\n    if (plq110_public_id(panel_id)) { plq110_panel_pid1(panel_id); }\n    plq110_stage0_screen();')
    text[SYS]=s
    v=e.read(out/'src'/k.VIDEO,140000).decode()
    a='static void plq110_entry_native(void);';v=k.once(v,a,a+'\nstatic void plq110_panel_revoke(void);\nstatic void plq110_panel_attach(void);')
    a='\t\t\tif (lastVideoVirt && lastVideoMapSize) {';v=k.once(v,a,a+'\n                plq110_panel_revoke();')
    v=k.once(v,'                plq110_entry_native();','                plq110_entry_native();\n                plq110_panel_attach();')
    v+='\n#include "'+INC+'"\n';text[k.VIDEO]=v
    for rel,s in text.items():
        dest=out/'src'/rel;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(h+s)
    inc=out/'headers';inc.mkdir(exist_ok=True)
    for name in (HEADER,INC):(inc/name).write_bytes(e.read(k.BOARD/name,22000))
    return list(text)


def build(early,token,*,cpu_steps=False,owner_steps=False,spi_steps=False,bank_display=False,proof_display=False,aux_disk=False,aux_board=False,apple_blocks=None,ufs_probe=False,ufs_ro=False):
    e.require(sum((bool(apple_blocks), bool(ufs_probe), bool(ufs_ro))) <= 1,'choose at most one of apple_blocks, ufs_probe, ufs_ro')
    e.require((not apple_blocks and not ufs_probe and not ufs_ro) or aux_board,'original volume or UFS driver needs dual-disc board')
    e.require(not aux_board or aux_disk,'dual disk board needs both descriptors')
    e.require(not aux_disk or proof_display,'dual disk needs the reviewed previous PID1 display')
    e.require(not proof_display or bank_display,'optical ID requires the previous verified panel')
    e.require(not bank_display or spi_steps,'bank display needs the existing SPI reader')
    e.require(not spi_steps or owner_steps,'SPI bank diagnostics require the verified ownership path')
    e.require(not owner_steps or cpu_steps,'ownership markers require the reviewed CPU path')
    import cpu_start_steps as cpu
    os.umask(0o077);early=Path(early).resolve(strict=True);token=Path(token).resolve(strict=True)
    e.require(early.is_relative_to(e.BUILD) and token.is_relative_to(e.BUILD) and token.stat().st_size==8 and not token.stat().st_mode&0o077,'private workspace inputs required')
    run_bytes=e.read(token,8);grant=int.from_bytes(run_bytes,'little');e.require(0<grant<2**64-1,'bad grant')
    old=e.BUILD/'physical-entry-nbs4yzrw'/(k.NAME+'.bin');e.require(e.sha(k.MachO(old).data)==OLD,'different real-board predecessor')
    oldbin=k.MachO(early/(k.NAME+'.bin'));receipt=json.loads(e.read(early/'review.json',16384));geom=k.geometry(oldbin)
    e.require(e.sha(oldbin.data)==receipt['sha256'] and receipt['grant_commitment']==e.sha(run_bytes) and receipt['prior_sha256']==k.BASE_SHA and receipt['geometry']==geom,'uncoupled fresh early kernel')
    from entry_static import audit as early_audit
    early_audit(oldbin,k.MachO(k.BASE/'mach.plq110.board-progress.bin'),geom,early/(k.NAME+'.bin'),grant)
    oldlist=e.read(early/'os.filelist',240000);base=e.read(k.BASE/'os.filelist',240000).decode().splitlines();ls=oldlist.decode().splitlines()
    e.require(len(base)==len(ls)==1167 and {Path(a).name for a,b in zip(ls,base) if a!=b}=={rel.with_suffix('.o').name for rel in k.SOURCE},'unexpected early object list')
    out=Path(tempfile.mkdtemp(prefix=('ufs-ro-board-' if ufs_ro else 'ufs-probe-board-' if ufs_probe else 'apple-block-board-' if apple_blocks else 'aux-board-' if aux_board else 'aux-disk-' if aux_disk else 'proof-display-' if proof_display else 'bank-display-' if bank_display else 'spi-steps-' if spi_steps else 'owner-steps-' if owner_steps else 'cpu-steps-' if cpu_steps else 'bsd-panel-'),dir=e.BUILD));(out/'tmp').mkdir();print(out,flush=True)
    env=dict(os.environ,ZERO_AR_DATE='1',TMPDIR=str(out/'tmp'));dsrc=out/'src';args=int(geom['args'],16)
    with k.ram.source_lock(w.SOURCE):
        rr=k.ck.named_recipes(w.DB.parent);db=json.loads(rr['compile_commands.json']);cc=subprocess.check_output(['/usr/bin/xcrun','--find','clang'],text=True).strip()
        flags=shlex.split(rr['.LDFLAGS'].decode().strip('\0\n'));libs=shlex.split(rr[k.ck.ARCHIVES].decode());e.require(flags[0].endswith('/clang++') and flags[-1]=='-lcc_kext' and libs and '-o' not in flags,'link recipe changed')
        def link(f,name):
            argv=flags[:-1]+['-Wl,-reproducible','-Wl,-oso_prefix,.','-filelist',str(f)]
            argv += [str(w.DB.parent/q) for q in ('lastkerneldataconst.o','lastkernelconstructor.o','nonlto.o','version.o')]
            k.ck.run_logged(argv+['-o',name+'.unstripped']+flags[-1:]+libs,out,env,out/(name+'.link.log'))
            k.ck.run_logged(['/usr/bin/xcrun','strip','-S',name+'.unstripped','-o',name+'.bin'],out,env,out/(name+'.strip.log'));return k.MachO(out/(name+'.bin'))
        k.ck.compare_relink(oldbin.data,link(early/'os.filelist','baseline').data)
        for attempt in range(2):
            rels=changes(early,out,grant,args);new=list(ls)
            if cpu_steps:rels.extend(cpu.sources(out))
            if owner_steps:
                import ownership_steps
                ownership_steps.sources(out)
            if spi_steps:
                import spi_steps as banks
                banks.sources(out)
            if bank_display:
                import bank_display as view
                view.sources(out)
            if proof_display:
                import proof_display as proof
                proof.sources(out)
            if aux_disk:
                import aux_kernel
                rels.extend(aux_kernel.sources(out))
            if apple_blocks:
                import apple_block_kernel as blocks
                blocks.startup_source(out)
            if ufs_probe:
                import ufs_probe_kernel as ufs_probe_mod
                ufs_probe_mod.startup_source(out)
            if ufs_ro:
                import ufs_ro_kernel as ufs_ro_mod
                ufs_ro_mod.startup_source(out)
            if args!=int(geom['args'],16) and k.ASM not in rels:rels.append(k.ASM)
            for rel in rels:
                orig=str(w.SOURCE/rel);entries=[r for r in db if r['file']==orig];e.require(len(entries)==1,'ambiguous source recipe')
                row=entries[0];a=list(row['arguments']);d=Path(row['directory']);name=rel.with_suffix('.o').name
                prior=(early if rel in (k.VIDEO,k.ASM,k.ARM) else cpu.PREVIOUS if rel==cpu.GIC else k.BASE/'progress' if rel==BSD else e.BUILD/'userspace-os-rftt6wj7' if rel==SYS else d)/name
                e.require(a[0]==cc and a.count('-c')==a.count('-o')==a.count(orig)==1 and new.count(str(prior))==1 and
                     not any(t.startswith(('-MF','-MJ','-MD','-MMD','-save-temps','-fprofile','@','-serialize-diagnostics')) for t in a),'untrusted recipe')
                target=out/name;a[a.index(orig)]=str(dsrc/rel);a[a.index('-o')+1]=str(target);a+=['-iquote',str(out/'headers'),'-iquote',str((w.SOURCE/rel).parent),'-fdebug-prefix-map='+str(dsrc)+'=/PLQ110-BSD-PANEL']
                if rel==cpu.GIC:a.append('-DPLQ110_EBS_PPI27_ONLY=1')
                if rel in (k.VIDEO,SYS):a+=['-D'+w.ENABLED+'=1','-D'+k.ck.DEFINE+'=1']
                k.ck.run_logged(a,d,env,out/(name+'.compile.log'));new[new.index(str(prior))]=str(target)
            if aux_board:
                aux_kernel.board_object(out,db,cc,env,new)
            if apple_blocks:blocks.block_object(out,db,cc,env,new,apple_blocks)
            if ufs_probe:ufs_probe_mod.probe_object(out,db,cc,env,new)
            if ufs_ro:ufs_ro_mod.ro_object(out,db,cc,env,new)
            fl=out/'os.filelist';fl.write_text('\n'.join(new)+'\n');m=link(fl,NAME);g=k.geometry(m)
            if args==int(g['args'],16):break
            e.require(attempt==0,'late image layout unstable');args=int(g['args'],16)
        e.require(link(fl,NAME).data==m.data,'unreproducible final kernel')
    return review_link(out,m,oldbin,g,grant,run_bytes,rels,cpu_steps=cpu_steps,owner_steps=owner_steps,
                       spi_steps=spi_steps,bank_display=bank_display,proof_display=proof_display,aux_disk=aux_disk,
                       aux_board=aux_board,apple_blocks=apple_blocks,ufs_probe=ufs_probe,ufs_ro=ufs_ro)


def review_link(out,m,oldbin,g,grant,run_bytes,rels,*,cpu_steps=False,owner_steps=False,spi_steps=False,
                bank_display=False,proof_display=False,aux_disk=False,aux_board=False,apple_blocks=None,ufs_probe=False,ufs_ro=False):
    if apple_blocks:import apple_block_kernel as blocks
    if ufs_probe:import ufs_probe_kernel as ufs_probe_mod
    if ufs_ro:import ufs_ro_kernel as ufs_ro_mod
    from bsd_panel_static import audit
    r=audit(m,oldbin,g,out/(NAME+'.bin'),grant,cpu_steps=cpu_steps,owner_steps=owner_steps,spi_steps=spi_steps,bank_display=bank_display,proof_display=proof_display,aux_board=aux_board,**({'apple_blocks':apple_blocks} if apple_blocks else {}),**({'ufs_probe':True} if ufs_probe else {}),**({'ufs_ro':True} if ufs_ro else {}));r.update(geometry=g,sha256=e.sha(m.data),old_physical_kernel_sha256=OLD,
       fresh_early_kernel_sha256=e.sha(oldbin.data),grant_commitment=e.sha(run_bytes),root_sha256=e.stage0.ROOT_SHA,stage0_sha256=e.stage0.EXEC_SHA,
       changed_objects=[str(x.with_suffix('.o').name) for x in rels],physical_claims=[],device_access=False,guest_execution=False)
    if cpu_steps:
        from cpu_start_static import audit as cpu_audit
        r['cpu_startup']=cpu_audit(m,oldbin,out/(NAME+'.bin'),owner_steps=owner_steps)
    if owner_steps and not spi_steps:
        from ownership_static import audit as owner_audit
        import ownership_steps as owner
        witnessed=owner.CONTROL
        e.require(e.sha(e.read(witnessed,32<<20))==owner.CONTROL_SHA,'different witnessed CPU/GIC kernel')
        r['ownership']=owner_audit(m,k.MachO(witnessed),out/(NAME+'.bin'))
    if proof_display:
        from proof_display_static import audit as proof_audit
        import os_view_package as last
        control=e.BUILD.parent/last.REPORT.parent/(NAME+'.bin')
        e.require(e.sha(e.read(control,32<<20))==last.KERNEL,'different photographed project PID1 kernel')
        fixed=None
        if aux_board:
            import os_aux_package as first
            fixed=e.BUILD.parent/first.KREPORT.parent/(NAME+'.bin')
        r['proof_display']=proof_audit(m,k.MachO(control),out/(NAME+'.bin'),dual_board=fixed,**({'apple_blocks':apple_blocks} if apple_blocks else {}),**({'ufs_probe':True} if ufs_probe else {}),**({'ufs_ro':True} if ufs_ro else {}))
    elif bank_display:
        from bank_display_static import audit as view_audit
        import os_bank_package as last
        control=e.BUILD.parent/last.REPORT.parent/(NAME+'.bin')
        e.require(e.sha(e.read(control,32<<20))==last.KERNEL,'different submitted bank image')
        r['bank_display']=view_audit(m,k.MachO(control),out/(NAME+'.bin'))
    elif spi_steps:
        from spi_static import audit as spi_audit
        import os_owner_package as last
        control=e.BUILD.parent/last.REPORT.parent/(NAME+'.bin')
        e.require(e.sha(e.read(control,32<<20))==last.KERNEL,'different physical SPI BANKS control')
        r['spi_banks']=spi_audit(m,k.MachO(control),out/(NAME+'.bin'))
    if aux_disk:
        import aux_kernel
        import os_proof_package as prev
        previous=e.BUILD.parent/prev.REPORT.parent/(NAME+'.bin')
        e.require(e.sha(e.read(previous,32<<20))==prev.KERNEL,'different board control')
        if aux_board:
            import os_aux_package as first
            previous=e.BUILD.parent/first.KREPORT.parent/(NAME+'.bin')
            e.require(e.sha(e.read(previous,32<<20))==first.KERNEL,'incorrect physical dual-disk predecessor')
            r['aux_board']=aux_kernel.audit_board(m,k.MachO(previous),out/(NAME+'.bin'),**({'apple_blocks':apple_blocks} if apple_blocks else {}),**({'ufs_probe':True} if ufs_probe else {}),**({'ufs_ro':True} if ufs_ro else {}))
            if apple_blocks:
                import os_auxpe_package as passed
                control=e.BUILD.parent/passed.KREPORT.parent/(NAME+'.bin')
                r['apple_blocks']=blocks.audit(m,control,out/(NAME+'.bin'),apple_blocks)
                r['changed_objects'].append('annibale_sparse.o')
            if ufs_probe:
                import os_auxpe_package as passed
                control=e.BUILD.parent/passed.KREPORT.parent/(NAME+'.bin')
                r['ufs_probe']=ufs_probe_mod.audit(m,control,out/(NAME+'.bin'))
                r['changed_objects'].append('annibale_ufs.o')
            if ufs_ro:
                import os_auxpe_package as passed
                control=e.BUILD.parent/passed.KREPORT.parent/(NAME+'.bin')
                r['ufs_ro']=ufs_ro_mod.audit(m,control,out/(NAME+'.bin'))
                r['changed_objects'].append('annibale_ufs.o')
            r['aux_disk']=aux_kernel.inspect(m,out/(NAME+'.bin'),aux=True)
            r['changed_objects'].append('GenericARMPE.cpo')
        else:
            r['aux_disk']=aux_kernel.audit(m,k.MachO(previous),out/(NAME+'.bin'))
        r['geometry']=aux_kernel.geometry(m)
    (out/'review.json').write_text(json.dumps(r,indent=2)+'\n');return out,r

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--entry-dir',required=True,type=Path);p.add_argument('--run-file',required=True,type=Path)
    p.add_argument('--cpu-steps',action='store_true');p.add_argument('--owner-steps',action='store_true');p.add_argument('--spi-steps',action='store_true');p.add_argument('--bank-display',action='store_true');p.add_argument('--proof-display',action='store_true');p.add_argument('--aux-disk',action='store_true');p.add_argument('--aux-board',action='store_true');p.add_argument('--apple-blocks',type=Path);p.add_argument('--ufs-probe',action='store_true');p.add_argument('--ufs-ro',action='store_true');a=p.parse_args()
    if a.apple_blocks or a.ufs_probe or a.ufs_ro:
        a.aux_board=True
    if a.apple_blocks:
        d=a.apple_blocks.resolve(strict=True);e.require(d.is_relative_to(e.BUILD) and not d.stat().st_mode&0o077,'private descriptor required')
        a.apple_blocks=json.loads(e.read(d,8192))
    aux=a.aux_disk or a.aux_board;proof=a.proof_display or aux;view=a.bank_display or proof;spi=a.spi_steps or view;own=a.owner_steps or spi
    out,r=build(a.entry_dir,a.run_file,cpu_steps=a.cpu_steps or own,owner_steps=own,spi_steps=spi,bank_display=view,proof_display=proof,aux_disk=aux,aux_board=a.aux_board,apple_blocks=a.apple_blocks,ufs_probe=a.ufs_probe,ufs_ro=a.ufs_ro);print(json.dumps(dict(directory=str(out),sha256=r['sha256'],geometry=r['geometry']),indent=2))
