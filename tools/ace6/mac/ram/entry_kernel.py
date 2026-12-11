"""Build a separate, nonce-specific XNU with bounded cold-boot screen markers. Static work only."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

import clock_kernel as ck
import run as ram
import userspace_evidence as e
import userspace_evidence_witness as w
from verify import MachO

BASE=e.BUILD/'board-progress-uc5mg0ac'
BOARD=e.ROOT/'devices/ace6/xnu26'
BASE_SHA='4b176aeb09b8188caccf72905f8ac8064f508ade80d6007b4fc0ac052af76592'
LIST_SHA='abb609655efbd2dc7cd288119fda60266b5ad17eabea7186b93cb7c209e4c0e8'
ASM,ARM,VM,VIDEO=map(Path,('osfmk/arm64/start.s','osfmk/arm/arm_init.c','osfmk/arm64/arm_vm_init.c','osfmk/console/video_console.c'))
SOURCE={ASM:'36961a3bf083bd3d2fe26ba289d139dafd737b1cbca2b110e653df09a30f9eb6',
        ARM:'1a6487e7b28cbac02864c4f27db7bead5a7ef574d43729100fad85c512e98c1b',
        VM:'9e17da181e72144d27df4ce256988226bfef0e41c0744fc9ef6466f0844c2a32',
        VIDEO:'c619be9ce87a5f3f5e7cf56491f91d68945e6e27efd3c7cbd66968847c35a266'}
NAME='mach.plq110.physical-entry'
VIRTUAL,PHYS=0xfffffff004000000,0x900000000
ARGS=0x905d50000


def once(s,a,b):
    e.require(s.count(a)==1,'private source anchor mismatch');return s.replace(a,b)


def sources(out,grant,args_pa):
    raw={}
    for rel,digest in SOURCE.items():
        p=((BASE/'progress/src') if rel in (ARM,VIDEO) else w.SOURCE)/rel
        data=e.read(p,128<<10);e.require(e.sha(data)==digest,'unexpected base source '+rel.name);raw[rel]=data.decode()
    s=raw[ASM]
    for anchor,label,after in (('\tmov\t\tx21, #0\n\tLOADER_CHECKPOINT 1','entry','\tLOADER_CHECKPOINT 1'),
                               ('\tLOADER_CHECKPOINT 4\n1:','tables','1:')):
        prefix=anchor[:-len(after)];s=once(s,anchor,prefix+'\tb _plq110_entry_'+('phys' if label=='entry' else 'tables')+'\nLplx_'+label+'_done:\n'+after)
    inc=e.read(BOARD/'plq110-entry.s.inc',18000).decode()
    private='#define PLX_ENTRY_GRANT 0x%016x\n#define PLX_ARGS_PA 0x%x\n'%(grant,args_pa)
    src={ASM:s+'\n'+private+inc}
    src[ARM]=once(raw[ARM],'\tarm_static_if_init(args);','\tarm_static_if_init(args);\n\textern void plq110_entry_arm(void);\n\tplq110_entry_arm();')
    src[ARM]=once(src[ARM],'\tplq110_progress_note(1);','\textern bool plq110_entry_bss(void);\n\tif (plq110_entry_bss()) { plq110_progress_note(1); }')
    src[VM]=once(raw[VM],'\tkva_active = TRUE;','\tkva_active = TRUE;\n\textern void plq110_entry_vm(uint64_t, uint64_t);\n\tplq110_entry_vm(invalid_ttep, cpu_ttep);')
    src[VIDEO]=once(raw[VIDEO],'extern void plq110_progress_show(void);','extern void plq110_progress_show(void);\nstatic void plq110_entry_native(void);')
    src[VIDEO]=once(src[VIDEO],'                plq110_progress_note(4);','                plq110_progress_note(4);\n                plq110_entry_native();')
    src[VIDEO]+='\n'+private+e.read(BOARD/'plq110-entry-native.inc',18000).decode()
    for rel,s in src.items():
        dest=out/'src'/rel;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(s)
    previous=e.read(BASE/'progress/src'/VIDEO.parent/'plq110-progress-screen.inc',8192)
    e.require(previous==e.read(BOARD/'plq110-progress-screen.inc',8192),'previous witnessed console changed')
    (out/'src'/VIDEO.parent/'plq110-progress-screen.inc').write_bytes(previous)


def geometry(m):
    p=32;seg=[];ent=[];n=struct.unpack_from('<I',m.data,16)[0]
    for _ in range(n):
        c,l=struct.unpack_from('<II',m.data,p)
        if c==25:
            v,size,off,dsize=struct.unpack_from('<QQQQ',m.data,p+24)
            if size:seg.append((v,size,off,dsize,struct.unpack_from('<I',m.data,p+60)[0]))
        if c==5:ent.append(struct.unpack_from('<Q',m.data,p+16+32*8)[0]);
        p+=l
    phys=lambda x:x-VIRTUAL+PHYS
    root=(phys(max(a+b for a,b,_,_,_ in seg))+0x3fff)&~0x3fff
    slot=e.sym(m,'_loader_stub_slot'); rows=[(f+slot-a,prot) for a,_,f,d,prot in seg if a<=slot and slot+32<=a+d]
    e.require(len(rows)==len(ent)==1 and e.data_at(m,slot,32)==b'XNULDRST'+bytes(24) and ent[0]==e.sym(m,'__start'),'entry or four-word slot invalid')
    rec=e.sym(m,'_plq110_entry_record');bss=e.sym(m,'_plq110_progress_mask')
    e.require(any(a<=rec and rec+48<=a+d and prot==3 for a,_,_,d,prot in seg) and not rec&7 and
              e.data_at(m,rec,48)==bytes(48) and any(a<=bss and bss+4<=a+l and prot==3 for a,l,_,_,prot in seg),'receipt/BSS not isolated writable kernel data')
    return dict(entry=hex(phys(ent[0])),entry_va=hex(ent[0]),slot=hex(phys(slot)),slot_va=hex(slot),slot_file=hex(rows[0][0]),
                root=hex(root),dt=hex(root+(4<<20)),args=hex(root+(4<<20)+0x10000),top=hex(root+(4<<20)+0x14000),
                record=hex(phys(rec)),record_va=hex(rec),bss_va=hex(bss),bss_pa=hex(phys(bss)))


def build(run_file):
    os.umask(0o077);run_file=Path(run_file).resolve(strict=True);st=run_file.stat()
    e.require(run_file.is_relative_to(e.BUILD) and st.st_mode&0o077==0 and st.st_size==8,'requires a private 8-byte challenge file')
    challenge=e.read(run_file,8);grant=int.from_bytes(challenge,'little');e.require(grant not in (0,2**64-1),'empty or reserved grant')
    old=MachO(BASE/'mach.plq110.board-progress.bin');e.require(e.sha(old.data)==BASE_SHA,'wrong parent kernel')
    listing=e.read(BASE/'os.filelist',240000);e.require(e.sha(listing)==LIST_SHA,'wrong parent list')
    out=Path(tempfile.mkdtemp(prefix='physical-entry-',dir=e.BUILD));(out/'tmp').mkdir(); print(out,flush=True)
    env=dict(os.environ,ZERO_AR_DATE='1',TMPDIR=str(out/'tmp'));dsrc=out/'src'
    with ram.source_lock(w.SOURCE):
        recipe=ck.named_recipes(w.DB.parent);db=json.loads(recipe['compile_commands.json']);cc=subprocess.check_output(['/usr/bin/xcrun','--find','clang'],text=True).strip()
        f=out/'os.filelist';flags=shlex.split(recipe['.LDFLAGS'].decode().strip('\0\n'));libs=shlex.split(recipe[ck.ARCHIVES].decode())
        e.require(flags[0].endswith('/clang++') and flags[-1]=='-lcc_kext' and libs and '-o' not in flags,'linker recipe changed')
        def link(lst,name):
            a=flags[:-1]+['-Wl,-reproducible','-Wl,-oso_prefix,.','-filelist',str(lst)]
            a += [str(w.DB.parent/n) for n in ('lastkerneldataconst.o','lastkernelconstructor.o','nonlto.o','version.o')]
            ck.run_logged(a+['-o',name+'.unstripped']+flags[-1:]+libs,out,env,out/(name+'.link.log'))
            ck.run_logged(['/usr/bin/xcrun','strip','-S',name+'.unstripped','-o',name+'.bin'],out,env,out/(name+'.strip.log'))
            return MachO(out/(name+'.bin'))
        ck.compare_relink(old.data,link(BASE/'os.filelist','parent').data)
        args_pa=ARGS
        for attempt in range(2):
            sources(out,grant,args_pa);ls=listing.decode().splitlines();e.require(len(ls)==len(set(ls))==1167,'wrong link count')
            for rel in SOURCE:
                orig=str(w.SOURCE/rel);rows=[r for r in db if r['file']==orig];e.require(len(rows)==1,'unknown compile row')
                a=list(rows[0]['arguments']);d=Path(rows[0]['directory']);name=rel.with_suffix('.o').name
                prior=(BASE/'progress' if rel in (ARM,VIDEO) else d)/name
                e.require(a[0]==cc and a.count(orig)==a.count('-c')==a.count('-o')==1 and (a[a.index('-o')+1]==name if rel!=ASM else re.fullmatch(r'start-[0-9a-f]{6}\.s',Path(a[a.index('-o')+1]).name) is not None) and
                          ls.count(str(prior))==1 and not any(t.startswith(('-MF','-MJ','-MD','-MMD','-save-temps','-fprofile','@','-serialize-diagnostics')) for t in a),'untrusted compiler recipe')
                target=out/name;a[a.index(orig)]=str(dsrc/rel);a[a.index('-o')+1]=str(target);a+=['-iquote',str((w.SOURCE/rel).parent),'-fdebug-prefix-map='+str(dsrc)+'=/PLQ110-ENTRY']
                if rel==VIDEO:a+=['-D'+w.ENABLED+'=1','-D'+ck.DEFINE+'=1']
                if rel==ASM:
                    check=a.copy();check[check.index(str(dsrc/rel))]=orig;check[check.index('-o')+1]=str(out/'original-start.o')
                    ck.run_logged(check,d,env,out/'original-start.compile.log');e.require(w.object_text(prior)==w.object_text(out/'original-start.o'),'assembler cannot reproduce base code')
                ck.run_logged(a,d,env,out/(name+'.compile.log'));ls[ls.index(str(prior))]=str(target)
            f.write_text('\n'.join(ls)+'\n');m=link(f,NAME);g=geometry(m)
            if int(g['args'],16)==args_pa: break
            e.require(attempt==0,'boot-args placement not stable');args_pa=int(g['args'],16)
        e.require(m.data==link(f,NAME).data,'new linked result differs from second link')
    from entry_static import audit
    result=audit(m,old,g,out/(NAME+'.bin'),grant);result.update(geometry=g,sha256=e.sha(m.data),prior_sha256=BASE_SHA,
        grant_commitment=hashlib.sha256(challenge).hexdigest(),modified_objects=[r.with_suffix('.o').name for r in SOURCE],
        root_sha256=e.stage0.ROOT_SHA,first_program_sha256=e.stage0.EXEC_SHA,device_observation=False,simulated_execution=False)
    (out/'review.json').write_text(json.dumps(result,indent=2)+'\n');return out,result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run-file',type=Path,required=True)
    out,result=build(p.parse_args().run_file);print(json.dumps(dict(directory=str(out),kernel_sha256=result['sha256'],geometry=result['geometry']),indent=2))
