"""Build an offline backup kernel with passive native video/BSD progress. No EFI or device action."""
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

import board_expert as board
import board_expert_replay as pairing
import clock_kernel as ck
import run as ram
import userspace_evidence as e
import userspace_evidence_os as old
import userspace_evidence_witness as witness
from verify import MachO

BASE=pairing.KERNEL.parent
LIST='447d585a74646e4f8513591e87f83706b61d558bb301e3873e1a14f5a888703d'
ARM=Path('osfmk/arm/arm_init.c')
VIDEO=Path('osfmk/console/video_console.c')
BSD=Path('bsd/kern/bsd_init.c')
INC=e.ROOT/'devices/ace6/xnu26/plq110-progress-screen.inc'
NAME='mach.plq110.board-progress'
DECL='\nextern void plq110_progress_note(unsigned);\nextern void plq110_progress_show(void);\n'
ROOTCODE = r'''
extern dev_t mdevlookup(int devid);
static __attribute__((noinline)) void
plq110_progress_root(void)
{
    vnode_t root = vfs_rootvnode();
    vnode_t dev;
    mount_t mp;
    dev_t md = mdevlookup(0);
    bool ok = false;
    if (root && md != NODEV && rootdev == md && strcmp(rootdevice,"md0") == 0 &&
        (mp = vnode_mount(root)) != NULL && (dev = vfs_devvp(mp)) != NULLVP &&
        vnode_specrdev(dev) == md && !strcmp(vfs_statfs(mp)->f_fstypename,"apfs") &&
        (vfs_flags(mp) & (MNT_ROOTFS | MNT_RDONLY)) == (MNT_ROOTFS | MNT_RDONLY)) { ok = true; }
    if (root) { vnode_put(root); }
    if (ok) { plq110_progress_note(64); plq110_progress_show(); }
}
'''

def profile():
    cfg=json.loads(e.read(INC.with_name('passive-progress.json'),4096))
    e.require(cfg['version']==1 and cfg['device_launch_authorized'] is False and
              cfg['userspace_claim'] is False and cfg['prior_kernel_sha256']==pairing.PIN and
              cfg['root_sha256']==e.stage0.ROOT_SHA and
              cfg['screen_source_sha256']==e.sha(e.read(INC,18000)), 'unreviewed backup profile')
    return cfg


def classify(line, run_id):
    """Classify an exact progress-grid transcription; its physical origin is separate."""
    e.require(type(run_id) is bytes and len(run_id)==8 and any(run_id) and type(line) is str,
              'invalid public diagnostic inputs')
    prefix='PLQ110 '+run_id.hex()+' XNU '
    e.require(len(line)==52 and line.startswith(prefix),'unmatched progress line')
    labels=('PE','VM','FB','VC','BSD','MD0','APFS')
    fields=line[len(prefix):].split(' ')
    e.require(len(fields)==len(labels) and all(k in (l,'-'*len(l)) for k,l in zip(fields,labels)),
              'unknown progress field')
    events=[v for k,v in zip(fields,labels) if k==v]
    e.require('VC' in events and ('APFS' not in events or 'MD0' in events) and
              ('MD0' not in events or 'BSD' in events),'inconsistent native progress transcription')
    return dict(events=events,challenge_matches=True,physical_origin_verified=False,
                actual_pid1=False,terminal_stage0_receipt=False)


def sources():
    va=e.read(board.PREVIOUS/'src'/VIDEO,120000)
    arm=e.read(witness.SOURCE/ARM,64000)
    e.require(e.sha(va)=='4206df2674141f3ac4415299b09f4969e2cc40ba72d121a5184a09e8245fc245' and
              e.sha(arm)=='809ccaeaad894c038e1c4a7d3277547a29aee5227b6ea92437fcd42dfb4e1ef2','original ARM or video changed')
    _,patched=ram.prepared(witness.SOURCE,ram.profile())
    raw={ARM:arm.decode(),BSD:patched[str(BSD)].decode(),VIDEO:va.decode()}
    s=raw[ARM]
    s=old.one(s,'\tPE_init_platform(FALSE, args); /* Get platform expert set up */',
              '\tPE_init_platform(FALSE, args); /* Get platform expert set up */\n\textern void plq110_progress_note(unsigned);\n\tplq110_progress_note(1);')
    s=old.one(s,'\tarm_vm_init(xmaxmem, args);','\tarm_vm_init(xmaxmem, args);\n\tplq110_progress_note(2);')
    arm=s
    s=old.one(raw[VIDEO],'void\ninitialize_screen(PE_Video * boot_vinfo',DECL+'\nvoid\ninitialize_screen(PE_Video * boot_vinfo')
    p='\t\t\tlastVideoVirt    = newVideoVirt;'
    ind=s.index(p);end=s.index('\n',ind);s=s[:end]+'''
            if (makeMapping && lastVideoVirt && lastVideoMapSize == 0xd98000 &&
                vinfo.v_physaddr == 0xfc800000ULL && vinfo.v_baseaddr == lastVideoVirt &&
                vinfo.v_width == 1272 && vinfo.v_height == 2800 &&
                vinfo.v_rowbytes == 5088 && vinfo.v_depth == 32) {
                plq110_progress_note(4);
            }'''+s[end:]
    a='\t\tgc_enable( !graphics_now );\n\t\tgc_acquired = TRUE;\n\t\tgc_desire_text = FALSE;'
    s=old.one(s,a,a+'\n\t\tplq110_progress_show();')
    a="\t\t\tif (msgbufp->msg_bufc[index] == '\\n') {\n\t\t\t\tvcputc( '\\r' );\n\t\t\t}\n\t\t}"
    s=old.one(s,a,a+'\n\t\tplq110_progress_show();')
    video=s+'\n#include "plq110-progress-screen.inc"\n'
    s=old.one(raw[BSD],'void\nbsd_init(void)\n{',DECL+ROOTCODE+'\nvoid\nbsd_init(void)\n{')
    a='\tthrottle_init();'
    s=old.one(s,a,'\tplq110_progress_note(16);\n\tplq110_progress_show();\n'+a)
    a='\terr = IOFindBSDRoot(rootdevice, sizeof(rootdevice), &rootdev, &flags);'
    s=old.one(s,a,a+'''
    if (!err && rootdev != NODEV && strcmp(rootdevice, "md0") == 0 && mdevlookup(0) == rootdev) {
        plq110_progress_note(32);
        plq110_progress_show();
    }''')
    a="\t/* set initial time; all other resource data is  already zero'ed */"
    s=old.one(s,a,'\tplq110_progress_root();\n'+a)
    a='\t\tdevfs_kernel_mount(mounthere);\n\t\t/* Dedicated PLQ110 RAM boot. devfs and memory disks are generic. */\n\t\tprintf("PLQ110 RAM boot mounted devfs without K90 peripherals.\\n");'
    s=old.one(s,a,'\t\tint devfs_status = devfs_kernel_mount(mounthere);\n\t\tif (devfs_status) { printf("PLQ110 devfs mount failed (%d)\\n", devfs_status); }')
    return raw,{ARM:arm,VIDEO:video,BSD:s}

def build():
    os.umask(0o077)
    b=MachO(pairing.KERNEL);e.require(e.sha(b.data)==pairing.PIN,'old board profile changed')
    listing=e.read(BASE/'os.filelist',240000)
    e.require(e.sha(listing)==LIST,'old object list changed')
    out=Path(tempfile.mkdtemp(dir=e.BUILD,prefix='board-progress-'));(out/'tmp').mkdir()
    print('private backup build '+str(out),file=__import__('sys').stderr,flush=True)
    raw,mod=sources();inc=e.read(INC,18000)
    env=dict(os.environ,ZERO_AR_DATE='1',TMPDIR=str(out/'tmp'))
    with ram.source_lock(witness.SOURCE):
        recipes=ck.named_recipes(witness.DB.parent);db=json.loads(recipes['compile_commands.json'])
        cc=subprocess.check_output(['/usr/bin/xcrun','--find','clang'],text=True).strip()
        lines=listing.decode().splitlines()
        e.require(len(set(lines))==len(lines)==1167,'incorrect original file list')
        for rel in (ARM,VIDEO,BSD):
            original=str(witness.SOURCE/rel)
            rows=[r for r in db if r['file']==original];e.require(len(rows)==1,'unknown compilation input')
            row=rows[0];base=list(row['arguments']);d=Path(row['directory']);name=rel.with_suffix('.o').name
            orig=(board.PREVIOUS/name if rel==VIDEO else d/name)
            e.require(base[0]==cc and base.count(original)==base.count('-c')==base.count('-o')==1 and
                      base[base.index('-o')+1]==name and lines.count(str(orig))==1 and
                      not any(t.startswith(('-MF','-MJ','-MD','-MMD','-save-temps','-fprofile','-serialize-diagnostics','@')) for t in base),
                      'non-private compile recipe')
            for variant,text in (('unchanged',raw[rel]),('progress',mod[rel])):
                dsrc=out/variant/'src';src=dsrc/rel;src.parent.mkdir(parents=True,exist_ok=True);src.write_text(text)
                if rel==VIDEO and variant=='progress':(src.parent/INC.name).write_bytes(inc)
                target=out/variant/name;a=base.copy();a[a.index(original)]=str(src);a[a.index('-o')+1]=str(target)
                if rel==VIDEO:a+=['-D'+witness.ENABLED+'=1','-D'+ck.DEFINE+'=1']
                a+=['-iquote',str((witness.SOURCE/rel).parent),'-fdebug-prefix-map='+str(dsrc)+'=/PLQ110-PROGRESS']
                ck.run_logged(a,d,env,out/(variant+'-'+name+'.log'))
                if variant=='unchanged':
                    e.require(witness.object_text(orig)==witness.object_text(target),'recompiled original instructions differ: '+name)
                else:lines[lines.index(str(orig))]=str(target)
        f=out/'os.filelist';f.write_text('\n'.join(lines)+'\n')
        flags=shlex.split(recipes['.LDFLAGS'].decode().strip('\0\n'));libs=shlex.split(recipes[ck.ARCHIVES].decode())
        e.require(flags[0].endswith('/clang++') and flags[-1]=='-lcc_kext' and libs and '-o' not in flags,'link flags')
        def link(lst,name):
            a=flags[:-1]+['-Wl,-reproducible','-Wl,-oso_prefix,.','-filelist',str(lst)]
            a += [str(witness.DB.parent/n) for n in ('lastkerneldataconst.o','lastkernelconstructor.o','nonlto.o','version.o')]
            ck.run_logged(a+['-o',name+'.unstripped']+flags[-1:]+libs,out,env,out/(name+'.link.log'))
            ck.run_logged(['/usr/bin/xcrun','strip','-S',name+'.unstripped','-o',name+'.bin'],out,env,out/(name+'.strip.log'))
            return e.read(out/(name+'.bin'),32<<20)
        ck.compare_relink(b.data,link(BASE/'os.filelist','baseline'))
        binary=link(f,NAME);e.require(binary==link(f,NAME),'unstable progress kernel')
    m=MachO(out/(NAME+'.bin'))
    cfg=profile(); layout=board.layout(m)
    e.require(e.sha(binary)==cfg['kernel_sha256'] and all(layout[k]==cfg[k] for k in ('slot_va','slot_pa','slot_file_offset','root_pa')) and
              layout['dt_pa']==cfg['tree_pa'],'backup compiler output or geometry changed')
    report=dict(kernel_sha256=e.sha(binary),prior_kernel_sha256=pairing.PIN,root_sha256=e.stage0.ROOT_SHA,
                first_program_sha256=e.stage0.EXEC_SHA,**layout,
                data={n:hex(e.sym(m,n)) for n in ('_plq110_progress_mask','_plq110_progress_last_painted')},
                offline_backup_only=True,paired_efi_exists=False,actual_ebs_observed=False,actual_root=False,actual_pid1=False)
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    return out,report

if __name__=='__main__':
    o,j=build();print(json.dumps(dict(directory=str(o),**j),indent=2))
