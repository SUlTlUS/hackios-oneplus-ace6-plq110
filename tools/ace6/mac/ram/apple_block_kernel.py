"""Build the dedicated immutable PLQ110 block snapshot. Host operations only."""
from pathlib import Path, PurePosixPath
import hashlib
import importlib
import os
import struct
import sys

import aux_kernel as aux
import entry_kernel as entry
import userspace_evidence as e
import userspace_evidence_witness as witness

BLOCK=4096
SECTOR=512
MAX_IO=128*1024
LOGICAL=9758048256
ORIGINAL='6fd8b6cfea6cdca8b3ef6e6e5847cd12f7a301207cd8c31b1877600d3dfcb2e7'
MAGIC=b'PLQOSRC1'
REL=Path('bsd/dev/annibale/annibale_sparse.c')
BSD=Path('bsd/kern/bsd_init.c')
INC=entry.BOARD/'plq110-source-blocks.inc'
OLD_SRC='1a8d3ed4ed5a68848a647bdab1126c673b236cae784535cc5677a57c97c97a15'
OLD_OBJECT='ec2c7e92b97937fffe2c8d9c90fff6a4788e67e3a5ea06aae1339803d828ab41'
OLD_BSD='edbd98c63f11c230d400fde82698dfe0d0bcc8aebe892e0e0b6bd2f04643d1dc'
HEADER=struct.Struct('<8sIIQII32s')
SRC_MAIN=e.BUILD/'aux-board-mrn_5uwe'
SOURCE_CACHE={}


def req(ok,message):
    e.require(ok,'PLQ110 block source: '+message)


def unpack(raw):
    req(isinstance(raw,bytes) and 64<=len(raw)<=aux.SIZE,'invalid pack length')
    magic,version,bs,sz,n,start,digest=HEADER.unpack_from(raw)
    req((magic,version,bs,sz,digest)==(MAGIC,1,BLOCK,LOGICAL,bytes.fromhex(ORIGINAL)),'incorrect immutable source header')
    req(0<n<aux.SIZE//BLOCK and start==((64+4*n+4095)&~4095) and start+n*BLOCK==len(raw),'incorrect index or data length')
    lbas=tuple(x[0] for x in struct.iter_unpack('<I',raw[64:64+n*4]))
    req(all(0<=v<LOGICAL//BLOCK for v in lbas) and all(a<b for a,b in zip(lbas,lbas[1:])),
        'invalid, duplicate or unsorted original LBA')
    req(not any(raw[64+n*4:start]),'nonzero alignment padding')
    return lbas,start


def inspect_original(path,raw,lbas,start):
    """Hash the exact original once per unchanged opened file, then compare every claimed original block."""
    import stat as st
    path=Path(path)
    req(not path.is_symlink(),'symbolic link in original path')
    with path.open('rb') as f:
        def identity():
            s=os.fstat(f.fileno())
            req(st.S_ISREG(s.st_mode) and s.st_size==LOGICAL,'original source size/type')
            return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        stamp=identity()
        if SOURCE_CACHE.get(str(path.resolve()))!=stamp:
            h=hashlib.sha256()
            for b in iter(lambda:f.read(8<<20),b''):h.update(b)
            req(h.hexdigest()==ORIGINAL and identity()==stamp,'original source hash or identity changed')
            SOURCE_CACHE[str(path.resolve())]=stamp
        for slot,lba in enumerate(lbas):
            block=os.pread(f.fileno(),BLOCK,lba*BLOCK)
            req(len(block)==BLOCK and block==raw[start+slot*BLOCK:start+(slot+1)*BLOCK],'packed LBA differs from original')
        req(identity()==stamp,'original source changed during block comparison')


def descriptor(data):
    """Bind a real regular APFS extent on md1 and the original block bytes, without mounting either volume."""
    import aux_volume as v
    fields={'md1_path','pack_path','file_path','md1_sha256','pack_sha256','offset','source_path'}
    req(isinstance(data,dict) and set(data)==fields,'unexpected descriptor fields')
    md1,pfile=Path(data['md1_path']),Path(data['pack_path'])
    name=data['file_path'];off=data['offset']
    req(isinstance(name,str) and name.startswith('/') and '//' not in name and str(PurePosixPath(name))==name and
        '..' not in PurePosixPath(name).parts and not md1.is_symlink() and not pfile.is_symlink(),'noncanonical path')
    md=e.read(md1,aux.SIZE);raw=e.read(pfile,aux.SIZE)
    req(len(md)==aux.SIZE and e.sha(md)==data['md1_sha256'] and e.sha(raw)==data['pack_sha256'],
        'different snapshot or auxiliary disk')
    req(type(off) is int and off>=BLOCK and off%BLOCK==0 and off<=len(md)-len(raw) and
        md[32:36]==b'NXSB' and struct.unpack_from('<IQ',md,36)==(BLOCK,aux.SIZE//BLOCK) and
        md[off:off+len(raw)]==raw,'out-of-range, wrong geometry, or incorrect source extent')
    for fname in ('apfs_reader.py','apfs_super.py'):
        file=v.APFS/fname
        req(e.sha(e.read(file,80<<10))==v.SOURCES[file],'different APFS parser')
    sys.path.insert(0,str(v.APFS))
    try:reader=importlib.import_module('apfs_reader')
    finally:sys.path.pop(0)
    req(Path(reader.__file__).resolve()==v.APFS/'apfs_reader.py','unexpected APFS reader')
    c=reader.Container(str(md1))
    try:
        volumes=list(c.volumes());req(len(volumes)==1,'ambiguous auxiliary volume')
        vol=volumes[0];got=vol.lookup(name);req(got is not None,'source file missing')
        ino=vol.inode(got[0])
        req(ino.is_reg and ino.mode in (0o100400,0o100444) and (ino.owner,ino.group)==(0,0) and
            ino.size==len(raw) and not ino.is_sparse and ino.decmpfs is None and
            vol.extents(ino.private_id)==[(0,len(raw),off//BLOCK)] and ino.contents()==raw,
            'not a root-owned, read-only, contiguous regular file')
    finally:c.close()
    lbas,start=unpack(raw);inspect_original(data['source_path'],raw,lbas,start)
    return dict(offset=off,length=len(raw),present=len(lbas),data_offset=start,pack_sha256=e.sha(raw),
                md1_sha256=e.sha(md),file_path=name,source_sha256=ORIGINAL,logical_bytes=LOGICAL)


ANCHOR='if (devfs_status) { printf("PLQ110 devfs mount failed (%d)\\n", devfs_status); }'


def startup_source(out):
    """In the generated BSD source, restore only the prior sparse registration and only after successful devfs mount."""
    p=Path(out)/'src'/BSD;s=e.read(p,96<<10)
    req(e.sha(s)==OLD_BSD and s.count(b'annibale_sparse_init();')==0,'unreviewed BSD startup')
    new=entry.once(s.decode(),ANCHOR,ANCHOR+'\n        else { annibale_sparse_init(); }')
    p.write_text(new)
    return p


def _header(info):
    digest=bytes.fromhex(info['pack_sha256'])
    req(len(digest)==32,'pack hash width')
    defs={'OFFSET':info['offset'],'PACK_LEN':info['length'],'COUNT':info['present'],'DATA':info['data_offset']}
    return (''.join(f'#define PLQ_SRC_{k} {v}U\n' for k,v in defs.items())+
            'static const uint8_t plq_src_digest[32]={'+','.join(hex(n) for n in digest)+'};\n').encode()


def _compile(out,db,cc,env,lines,info):
    out=Path(out);obj=witness.DB.parent/'bsd/DEVELOPMENT';old=obj/'annibale_sparse.o';target=out/old.name
    req(out.resolve().is_relative_to(e.BUILD.resolve()) and not out.is_symlink() and
        len(lines)==len(set(lines))==1167 and lines.count(str(old))==1 and e.sha(e.read(old,96<<10))==OLD_OBJECT,
        'unreviewed compiler object')
    orig=witness.SOURCE/REL
    base=e.read(orig,32<<10)
    req(e.sha(base)==OLD_SRC,'different original driver')
    start=base.index(b'#include <kern/clock.h>');end=base.index(b'#define SPARSE_MAGIC')
    impl=e.read(INC,32<<10);p=out/'src'/REL;p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes(base[start:end]+b'#include "plq110-source-blocks.inc"\n')
    p.with_name(INC.name).write_bytes(impl);p.with_name('plq110-source-instance.h').write_bytes(_header(info))
    rows=[r for r in db if r['file']==str(orig) and r['directory']==str(obj)]
    req(len(rows)==1,'ambiguous real compiler recipe')
    a=list(rows[0]['arguments']);req(a[0]==cc and a.count('-c')==a.count('-o')==a.count(str(orig))==1 and
       a[a.index('-o')+1]==old.name and not any(z.startswith(('-MF','-MJ','-MD','-MMD','-save-temps',
       '-fprofile','@','-serialize-diagnostics')) for z in a),'untrusted source recipe')
    a[a.index(str(orig))]=str(p);a[a.index('-o')+1]=str(target)
    a+=['-fdebug-prefix-map='+str(out/'src')+'=/PLQ110-SOURCE-BLOCKS']
    entry.ck.run_logged(a,obj,env,out/'annibale_sparse.compile.log')
    lines[lines.index(str(old))]=str(target)
    return target


def block_object(out,db,cc,env,new,description):
    """Under the regular source lock, verify both images and replace the single BSD block implementation."""
    return _compile(out,db,cc,env,new,descriptor(description))


def audit(m,previous,binpath,description):
    """Check the linked real driver, its entry from successful devfs setup, and the two paired volumes."""
    import entry_static as mach
    import ownership_static as dis
    from verify import MachO
    p=Path(binpath);z=previous if hasattr(previous,'body') else MachO(previous)
    req(e.sha(z.data)=='043c49d25780191e91f50c6cfaa9a87d4f8876b74c002926223c28c3704e31aa','different last good kernel')
    data=descriptor(description);out=p.parent
    main=e.read(witness.SOURCE/REL,32<<10)
    req(e.sha(main)==OLD_SRC,'unreviewed original driver')
    gen=out/'src'/REL
    req(e.read(gen,4096)==main[main.index(b'#include <kern/clock.h>'):main.index(b'#define SPARSE_MAGIC')]+
        b'#include "plq110-source-blocks.inc"\n' and
        e.read(gen.with_name(INC.name),32<<10)==e.read(INC,32<<10) and
        e.read(gen.with_name('plq110-source-instance.h'),4096)==_header(data),'replaced driver inputs')
    src=e.read(out/'src'/BSD,96<<10)
    before=e.read(SRC_MAIN/'src'/BSD,96<<10)
    req(e.sha(before)==OLD_BSD and src==entry.once(before.decode(),ANCHOR,
        ANCHOR+'\n        else { annibale_sparse_init(); }').encode(),'unrelated BSD startup change')
    oq=dis.code(z,SRC_MAIN/aux.FIRST.name,'_bsd_init')
    q=dis.code(m,p,'_bsd_init')
    def calls(image,seq,func):return [(i.va-seq[0].va)//4 for i in dis.edge(image,seq,func)]
    dispatch=['_IOFindBSDRoot','_vfs_mountroot','_devfs_kernel_mount','_annibale_sparse_init','_bsd_utaskbootstrap']
    order=[calls(m,q,n) for n in dispatch]
    req(all(len(a)==1 for a in order) and sorted(a[0] for a in order)==[a[0] for a in order]
        and not calls(z,oq,dispatch[3]) and m.edges('_bsd_init')==z.edges('_bsd_init')|{dispatch[3]},
        'wrong BSD registration, timing or extra dispatch')
    req(m.body('_annibale_ufs_init')[1]==bytes.fromhex('c0035fd6') and
        not any(n in m.syms for n in ('_sparse_strategy','_sparse_open','_sparse_cdevsw')),'unexpected alternative disk route')
    reader='_annibale_sparse_init';allowed={reader,'_plq110_board_profile','_mdevlookup','_mdevgetkernelrange','_kalloc_data',
          '_kalloc_ext','_kalloc_data_external','_memcpy','_memmove','_SHA256_Init','_SHA256_Update','_SHA256_Final',
          '_memcmp','_bcmp','_plq_src_table','_bdevsw_add','_devfs_make_node','_bdevsw_remove','_kfree_data',
          '_kfree_ext','_kfree_type_impl_internal','___stack_chk_fail','___bzero','_bzero'}
    required={'_plq110_board_profile','_mdevlookup','_mdevgetkernelrange','_memcpy','_SHA256_Init','_SHA256_Update',
              '_SHA256_Final','_plq_src_table','_bdevsw_add','_devfs_make_node','_bdevsw_remove'}
    req(required<=m.edges(reader)<=allowed,'unreviewed initialization call')
    init=dis.code(m,p,reader)
    def idx(fname):
        jj=calls(m,init,fname);req(len(jj)==1,'missing or ambiguous '+fname);return jj[0]
    chain=[idx(n) for n in ('_plq110_board_profile','_mdevlookup','_mdevgetkernelrange','_memcpy','_SHA256_Init',
                            '_SHA256_Update','_SHA256_Final','_plq_src_table','_bdevsw_add','_devfs_make_node')]
    req(chain==sorted(chain) and (init[chain[1]-1].op,init[chain[1]-1].arg)==('mov','w0, #0x1'),'incorrect registration or hashing order')
    req(sum(i.op=='stlr' for i in init)==1 and next(j for j,i in enumerate(init) if i.op=='stlr')>chain[-1],
        'snapshot published before successful registration')
    req(all(i.op not in ('mrs','msr','smc','hvc') for f in (
        reader,'_plq_src_table','_plq_src_copy','_plq_src_find','_plq_src_ioctl','_plq_src_open','_plq_src_strategy')
        for i in dis.code(m,p,f)),'non-RAM driver operation')
    copy=dis.code(m,p,'_plq_src_copy');find=calls(m,copy,'_plq_src_find');move=calls(m,copy,'_memcpy')
    req(find and move and max(find)<min(move) and
        m.edges('_plq_src_copy')<=set(('_plq_src_find','_memcpy','_memmove','_bzero','___bzero','___stack_chk_fail')),
        'not a preflight followed by a read-only copy')
    req(m.edges('_plq_src_find')==set(),'LBA lookup has an external data source')
    strategy=m.edges('_plq_src_strategy')
    req({'_buf_device','_buf_flags','_buf_blkno','_buf_count','_buf_dataptr','_plq_src_copy',
         '_buf_setresid','_buf_seterror','_buf_biodone'}==strategy,'unexpected block strategy')
    ops=['_plq_src_open','_plq_src_close','_plq_src_strategy','_plq_src_ioctl','_enodev','_plq_src_size']
    table=e.sym(m,'_plq_src_bdevsw');req(struct.unpack('<6Q',e.data_at(m,table,48))==tuple(e.sym(m,n) for n in ops),
                                         'different BSD driver callbacks')
    # The original signed stage0 and previous CPU/GIC, APFS and exec policy must survive relinking.
    keep=('_gic_irq_handler','_plq_ownership','_plq110_stage0_observe_first_svc','_exec_mach_imgact',
          '_ml_grade_binary','_load_code_signature','_IOFindBSDRoot','_mdevadd','_apfs_mount','_apfs_open_device')
    for name in keep:req(m.edges(name)==z.edges(name),'changed inherited policy or native dispatch '+name)
    return dict(kernel_sha256=e.sha(m.data),previous_kernel_sha256=e.sha(z.data),source=data,
                object_comparison=link_objects(out),linked_branches=driver_instructions(m,p,data),
                sealed_md1_snapshot=True,block_node='/dev/osroot0',node_mode='0400',raw_character_node=False,
                sector_bytes=SECTOR,apfs_original_block_bytes=BLOCK,maximum_request_bytes=MAX_IO,
                missing_block_errno='EIO',partial_data_on_missing=False,devfs_registration_pc=hex(q[order[3][0]].va),
                driver_source_sha256=e.sha(e.read(INC,32<<10)),driver_object_sha256=e.sha(e.read(out/'annibale_sparse.o',1<<20)),
                retained_calls=list(keep),apple_exec_added=False,physical_claims=[],device_access=False,guest_execution=False)

PAIRED_SHA='043c49d25780191e91f50c6cfaa9a87d4f8876b74c002926223c28c3704e31aa'


def paired():
    from verify import MachO
    p=SRC_MAIN/aux.FIRST.name
    z=MachO(p);req(e.sha(z.data)==PAIRED_SHA,'different physical dual-disk control')
    return z,p


def _object_reloc(image,symbol,indices):
    """Read real AArch64 Mach-O relocation records for the named source function."""
    raw=e.read(Path(image),3<<20)
    req(struct.unpack_from('<IIII',raw)[:2]==(0xfeedfacf,0x100000c) and struct.unpack_from('<I',raw,12)[0]==1,'unexpected Mach object')
    pos=32;sects=[None];st=None
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        cmd,n=struct.unpack_from('<II',raw,pos);req(8<=n<=len(raw)-pos,'object command bounds')
        if cmd==25:
            ct=struct.unpack_from('<I',raw,pos+64)[0];req(72+ct*80==n,'object section bounds')
            for j in range(ct):sects.append(struct.unpack_from('<16s16sQQIIIIIIII',raw,pos+72+j*80))
        if cmd==2:st=struct.unpack_from('<IIII',raw,pos+8)
        pos+=n
    off,n,strings,sz=st;req(off+n*16<=len(raw) and strings+sz<=len(raw),'object nlist bounds')
    names=[]
    for si,t,sect,_,va in struct.iter_unpack('<IBBHQ',memoryview(raw)[off:off+n*16]):
        req(si<sz,'object name bounds');end=raw.index(0,strings+si,strings+sz)
        names.append((raw[strings+si:end].decode(),sect,va))
    hits=[(sc,va) for nm,sc,va in names if nm==symbol and sc]
    req(len(hits)==1,'missing object function '+symbol)
    sc,va=hits[0];seg=sects[sc]
    req(seg[0].rstrip(b'\0')==b'__text' and seg[6]+8*seg[7]<=len(raw),'object relocation section')
    ans={}
    for a,s in struct.iter_unpack('<iI',memoryview(raw)[seg[6]:seg[6]+8*seg[7]]):
        j=(a-(va-seg[2]))//4
        if j not in indices:continue
        req(a%4==0 and s>>27&1 and (s>>25&3)==2 and j not in ans,'unsupported object relocation')
        ans[j]=(s>>28,names[s&0xffffff][0])
    return ans


def relocated(m,new,z,old,name):
    """Compare every instruction in an unchanged function of the authenticated 9/2 link.
    A changed immediate must still address the exact same named object/field,
    whole C string, or a fixed-size read of the same read-only literal.
    """
    import bisect,re
    import ownership_static as d
    q,r=new(name),old(name)
    req(len(q)==len(r),'changed instruction count '+name)
    if name=='_plq110_os_reset_after_display':
        req([(j,n.word) for j,n in enumerate(q) if n.op=='smc']==[(j,n.word) for j,n in enumerate(r) if n.op=='smc'] and
            sum(n.op=='smc' for n in q)==3,'changed fixed PSCI reset calls')
    else:req(m.edges(name)==z.edges(name),'changed external calls '+name)
    x,y=d.form(m,q),d.form(z,r)
    def getsections(image):
        if not hasattr(image,'plq_sections'):image.plq_sections=aux._sections(image)
        if not hasattr(image,'plq_sorted'):image.plq_sorted=sorted(image.by_addr)
        return image.plq_sections
    fs,gs=getsections(m),getsections(z)
    accepted={'symbol':0,'cstring':0,'literal':0,'page':0}
    used=set()
    import entry_static as ins
    def predecessors(t):
        ret=[set() for _ in t];locations={v.va:j for j,v in enumerate(t)}
        for j,i in enumerate(t):
            if j+1<len(t) and i.op not in ('b','ret','br','eret'):ret[j+1].add(j)
            if i.op in ('b','cbz','cbnz','tbz','tbnz') or i.op.startswith('b.'):
                to=locations.get(ins.target(i))
                if to is not None:ret[to].add(j)
        return ret
    pre=predecessors(q);req(pre==predecessors(r),'changed local control flow '+name)
    def base(t,j,reg):
        # Reaching definitions across the actual branches. In IOFindBSDRoot,
        # the closer textual ADRP x19 belongs to another control-flow arm.
        walk=[(k,reg) for k in pre[j]];seen=set();defs=set();other=[]
        while walk:
            k,rg=walk.pop()
            if (k,rg) in seen:continue
            seen.add((k,rg));i=t[k];s=i.arg.split(', ')
            if i.op=='adrp' and s[0]==rg:defs.add(k);continue
            if i.op=='mov' and len(s)==2 and s[0]==rg and re.fullmatch(r'x[0-9]+',s[1]):
                walk.extend((v,s[1]) for v in pre[k]);continue
            read_only=(i.op in ('cmp','cmn','tst','ccmp','ccmn','b','bl','blr','br','ret','msr','cbz','cbnz','tbz','tbnz') or
                       i.op.startswith(('st','b.')))
            if not read_only and ((s and s[0] in (rg,'w'+rg[1:])) or
                                  (i.op in ('ldp','ldpsw') and len(s)>1 and s[1] in (rg,'w'+rg[1:]))):
                other.append(k);continue
            if i.op in ('bl','blr') and int(rg[1:])<19:other.append(k);continue
            walk.extend((v,rg) for v in pre[k] if (v,rg) not in seen)
        if other and name=='_IOFindBSDRoot' and j in (367,837):
            nm='__ZZ13IOFindBSDRootE13mountAttempts'
            f=witness.DB.parent/'iokit/DEVELOPMENT/IOKitBSDInit.cpo'
            req(defs=={78} and _object_reloc(f,name,{78,j})=={78:(3,nm),j:(4,nm)} and
                d.page(t[78]) + int(t[j].arg.split('#')[-1][:-1],16)==e.sym(m if t is q else z,nm),
                'not the authenticated mountAttempts relocation')
            other=[]
        req(len(defs)==1 and not other,'ambiguous address register '+name+' '+str(j)+' '+str(sorted(defs))+' '+str(sorted(other)))
        k=defs.pop();return k,d.page(t[k])
    def bind(i,j):
        if i.op=='add':
            mat=re.fullmatch(r'(x[0-9]+), (x[0-9]+), #(0x[0-9a-f]+)',i.arg)
            req(mat and mat[1]==mat[2],'non-address arithmetic '+name+' '+str(j))
            return mat[2],int(mat[3],16),mat[1]+','+mat[2],0
        mat=re.fullmatch(r'([wxqdsbh][0-9]+|[wx]zr), \[(x[0-9]+), #(0x[0-9a-f]+)\]',i.arg)
        req(mat and i.op in ('ldr','ldrb','ldrh','str','strb','strh','ldrsw'),'non-address operand '+name+' '+str(j))
        width=(1 if i.op.endswith('b') else 2 if i.op.endswith('h') else 4 if i.op=='ldrsw' else
                {'w':4,'x':8,'q':16,'d':8,'s':4,'b':1,'h':2}[mat[1][0]])
        return mat[2],int(mat[3],16),mat[1]+','+mat[2],width
    def prefix(image,a,sec):
        arr=image.plq_sorted;k=bisect.bisect_right(arr,a)-1
        if k<0:return set()
        start=arr[k];bounds=next((t for t in image.plq_sections if t[0]<=start<t[1]),None)
        if not bounds or bounds[2:]!=sec[:2] or a-start>65535:return set()
        return {(nm,a-start) for nm in image.by_addr[start] if len(image.syms.get(nm,()))==1}
    for j,(n,o) in enumerate(zip(q,r)):
        if n.op==o.op=='adrp':
            req(n.arg.split(',')[0]==o.arg.split(',')[0],'different address register '+name)
            continue
        must=j>0 and q[j-1].op==r[j-1].op=='adrp' and d.page(q[j-1])!=d.page(r[j-1])
        if x[j]==y[j] and not must:continue
        req(n.op==o.op,'changed native operation '+name+' '+str(j))
        b1,h1,regs1,w=bind(n,j);b2,h2,regs2,w2=bind(o,j)
        req(regs1==regs2 and w==w2,'different native register '+name+' '+str(j))
        k,p1=base(q,j,b1);kk,p2=base(r,j,b2);req(k==kk,'changed address producer '+name)
        used.add(k);a,c=p1+h1,p2+h2
        sn,so=aux._section(fs,a),aux._section(gs,c)
        req(sn and so and sn[:2]==so[:2],'different section '+name+' '+str(j))
        if sn[:2]==(b'__TEXT',b'__cstring'):
            aa=e.data_at(m,a,min(4096,sn[2]-a)).partition(b'\0');bb=e.data_at(z,c,min(4096,so[2]-c)).partition(b'\0')
            req(aa[1] and bb[1] and aa[0]==bb[0],'changed whole C string '+name+' '+str(j))
            accepted['cstring']+=1
        elif (tokens:=prefix(m,a,sn)&prefix(z,c,so)) and (a in m.by_addr and c in z.by_addr or
                                                            sn[0] in (b'__DATA',b'__DATA_CONST',b'__DATA_DIRTY')):
            # Mach-O symbol and byte offset agree. Data object file equivalence is
            # independently checked on the actual two linker lists.
            accepted['symbol']+=1
        elif sn[0] in (b'__TEXT',b'__DATA_CONST') and n.op in ('ldr','ldrh','ldrb','ldrsw') and 0<w<=16:
            req(e.data_at(m,a,w)==e.data_at(z,c,w),'changed fixed read-only value '+name+' '+str(j));accepted['literal']+=1
        else:req(False,'unbound native relocation '+name+' '+str(j)+' '+str(sn[:2]))
    for j in range(len(q)):
        if q[j].op==r[j].op=='adrp' and d.page(q[j])!=d.page(r[j]):
            req(j in used,'orphan address page '+name+' '+str(j));accepted['page']+=1
    return accepted


def link_objects(out):
    """Diff both real linker inputs. Remove only DWARF, then compare complete object bytes."""
    import subprocess,tempfile
    def listing(directory):
        fs=e.read(directory/'os.filelist',256<<10).decode().splitlines()
        req(len(fs)==len(set(fs))==1167,'different link list shape')
        return list(map(Path,fs))
    fs,old=listing(out),listing(SRC_MAIN)
    expect={116:'startup.o',258:'video_console.o',325:'arm_init.o',326:'arm_vm_init.o',337:'start.o',377:'gic_v3_irq.o',
            435:'annibale_sparse.o',699:'bsd_init.o',720:'kern_exec.o',921:'systemcalls.o',1069:'GenericARMPE.cpo',1137:'pe_init.o'}
    req({j:f.name for j,(f,v) in enumerate(zip(fs,old)) if f!=v}==expect and
        all(fs[j].name==old[j].name for j in expect),'changed link membership or order')
    def mask(raw,name,items):
        # The function, section, nlist and each immediate position are checked
        # before masking the 16-bit immediate field in a fixed MOV-wide opcode.
        # All remaining bytes, including addresses, opcodes and relocations,
        # must agree between the two objects.
        raw=bytearray(raw);at=32;sects=[None];tbl=None
        for _ in range(struct.unpack_from('<I',raw,16)[0]):
            cmd,n=struct.unpack_from('<II',raw,at)
            if cmd==25:
                for jj in range(struct.unpack_from('<I',raw,at+64)[0]):sects.append(struct.unpack_from('<16s16sQQI',raw,at+72+80*jj))
            if cmd==2:tbl=struct.unpack_from('<IIII',raw,at+8)
            at+=n
        off,n,strings,sz=tbl;words=[]
        for sym,first in items:
            hits=[]
            for idx,k,sc,_,v in struct.iter_unpack('<IBBHQ',memoryview(raw)[off:off+16*n]):
                if sc and bytes(raw[strings+idx:raw.index(0,strings+idx,strings+sz)])==sym.encode():
                    sec=sects[sc];req(sec[0].rstrip(b'\0')==b'__text','fresh mark outside real code')
                    hits.append(sec[4]+v-sec[2]+first*4)
            req(len(hits)==1,'unbound fresh input in real object '+name)
            jj=hits[0];group=[]
            for t in range(4):
                v=struct.unpack_from('<I',raw,jj+t*4)[0]
                req((v&0x1f800000)==0x12800000,'fresh input uses unexpected instruction')
                group.append(v);struct.pack_into('<I',raw,jj+t*4,v&~0x1fffe0)
            words.append(group)
        return raw
    private_only={'start.o':[('_plq110_entry_phys',1)],
                  'video_console.o':[('_plq110_entry_native',69),('_plq110_panel_attach',17),('_plq110_panel_pid1',7)]}
    seals={};identity=[]
    with tempfile.TemporaryDirectory(prefix='plq-os-src-') as temp:
        for j,n in expect.items():
            pair=fs[j],old[j]
            req(all(v.is_absolute() and not v.is_symlink() and 0<v.stat().st_size<3<<20 and
                    (v.resolve().is_relative_to(e.BUILD) or v.resolve().is_relative_to(witness.DB.parent.resolve()))
                    for v in pair),'unreviewed object origin '+n)
            if n in ('annibale_sparse.o','bsd_init.o'):
                seals[n]=dict(previous=e.sha(e.read(pair[1],1<<20)),current=e.sha(e.read(pair[0],1<<20)));continue
            chunks=[]
            for tag,f in enumerate(pair):
                dst=Path(temp)/(str(tag)+n)
                subprocess.run(['/usr/bin/xcrun','strip','-S','-o',str(dst),str(f)],capture_output=True,check=True,timeout=20)
                v=e.read(dst,3<<20)
                chunks.append(mask(v,n,private_only[n]) if n in private_only else v)
            req(chunks[0]==chunks[1],'unrelated native code/data/relocation in '+n)
            identity.append(n)
    return dict(entries=len(fs),unchanged_paths=len(fs)-len(expect),identical_excluding_debug_or_bound_run_fields=identity,
                driver_and_startup_objects=seals)


def driver_instructions(m,p,info):
    """Verify the real FREAD, full-residual EIO, SHA and register/root-only launch branches."""
    import bank_display_static as b
    import ownership_static as d
    import entry_static as a
    cd=lambda n:d.code(m,p,n)
    q=cd('_annibale_sparse_init');table=cd('_plq_src_table');copy=cd('_plq_src_copy');look=cd('_plq_src_find')
    strategy=cd('_plq_src_strategy');op=cd('_plq_src_open');ctl=cd('_plq_src_ioctl');bsd=cd('_bsd_init')
    def at(v,n,j):req(d.edge(m,v,n)==[v[i] for i in j],'unexpected position of '+n)
    def predicates(v,expected):
        for j,(op,operands) in expected.items():
            req(v[j].op==op and v[j].arg.rpartition('0x')[0]==operands,'inverted or substituted condition at '+str(j))
    def material(v,j):
        x,y=v[j:j+2];req(x.op=='mov' and y.op=='movk' and x.arg.split(',')[0]==y.arg.split(',')[0],'bad constant pair')
        return int(x.arg.split('#')[1],16) | int(y.arg.split('#')[1].split(',')[0],16)<<int(y.arg.split('#')[2])
    n=info['present'];length=info['length'];offset=info['offset'];padding=info['data_offset']
    req(len(q)==114 and all(material(q,j)==length for j in (31,38,47,60,99)) and
        e.data_at(m,b.adr(q,67),32)==bytes.fromhex(info['pack_sha256']) and
        e.data_at(m,b.adr(q,83),8)==b'osroot0\0' and
        b.adr(q,15)==e.sym(m,'_plq_src_pack') and b.adr(q,76)==b.adr(q,93)==e.sym(m,'_plq_src_bdevsw'),'different source, digest or node')
    # LLVM reassociates (md1 base+offset) as (base+length)-(length-offset).
    req(q[44].op=='ldur' and q[44].arg=='x8, [x29, #-0x58]' and
        q[45].arg=='x8, x20, x8' and q[46].op=='sub' and
        q[46].arg==f'x1, x8, #{hex((length-offset)>>12)}, lsl #12' and
        0<offset<length and (length-offset)%4096==0,'wrong md1 source copy')
    for nm,idx in (('_kalloc_ext',[41]),('_memcpy',[49]),('_SHA256_Init',[57]),('_SHA256_Update',[62]),
                   ('_SHA256_Final',[65]),('_memcmp',[70]),('_plq_src_table',[73]),('_bdevsw_add',[78]),
                   ('_devfs_make_node',[88]),('_bdevsw_remove',[95]),('_kfree_ext',[101])):at(q,nm,idx)
    b.rows(q,{12:('mov','w0, #0x1'),16:('ldapr','x8, [x21]'),27:('cmp','x9, #0x400, lsl #12'),29:('cmn','x8, #0x400, lsl #12'),
              69:('mov','w2, #0x20'),81:('lsl','w0, w0, #24'),84:('mov','w1, #0x1'),85:('mov','w2, #0x0'),
              86:('mov','w3, #0x0'),87:('mov','w4, #0x100'),90:('stlr','x19, [x21]')})
    predicates(q,{11:('cbz','w0, '),19:('b.eq',''),23:('cbnz','w0, '),25:('cbz','x8, '),28:('b.ne',''),
              30:('b.hs',''),42:('cbz','x0, '),71:('cbnz','w0, '),74:('cbz','w0, '),79:('tbnz','w0, #0x1f, '),
              89:('cbz','x0, '),91:('b','')})
    b.to(q,{11:102,19:102,23:102,25:102,28:102,30:102,42:102,71:96,74:96,79:96,89:92,91:102})
    req(e.data_at(m,b.adr(table,5),8)==MAGIC and e.data_at(m,b.adr(table,27),32)==bytes.fromhex(ORIGINAL)
        and material(table,16)==LOGICAL and material(table,32)==LOGICAL//BLOCK-1 and
        all((t[i].op,t[i].arg)==(op,arg) for t,i,op,arg in (
           (table,21,'cmp','w8, #'+hex(n)),(table,50,'cmp','x8, #'+hex(64+n*4)),(table,53,'cmp','x8, #'+hex(padding-1)),
           (look,2,'mov','w10, #'+hex(n)),(look,12,'mov','w0, #'+hex(n)),(look,13,'cmp','w8, #'+hex(n-1)),
           (copy,64,'cmp','w0, #'+hex(n)))),'different source table or binary search')
    predicates(table,{8:('cbnz','w0, '),11:('b.ne',''),14:('b.ne',''),19:('b.ne',''),22:('b.ne',''),
                 25:('b.ne',''),31:('cbnz','w0, '),36:('b.ls',''),47:('b.hs',''),51:('b.ne',''),
                 55:('b.eq',''),60:('cbz','w9, ')})
    predicates(look,{11:('b.lo',''),14:('b.hi','')})
    b.to(table,{8:37,11:37,14:37,19:37,22:37,25:37,31:37,47:37,51:43,60:53})
    b.to(look,{11:3,14:18})
    b.rows(copy,{12:('cmp','w2, #0x20, lsl #12'),14:('mov','w0, #0x5'),35:('and','w8, w2, #0x1ff'),
                 37:('lsl','x22, x1, #9'),41:('cmp','x8, w2, uxtw'),67:('str','w0, [x8]')})
    req(material(copy,31)==LOGICAL//SECTOR and material(copy,38)==LOGICAL,'different media bound')
    predicates(copy,{13:('b.ls',''),34:('b.hi',''),36:('cbnz','w8, '),42:('b.lo',''),
               43:('cbz','w2, '),44:('cbz','x3, '),65:('b.eq',''),71:('b.ne',''),113:('b.ne','')})
    b.to(copy,{13:29,34:15,36:15,42:15,43:93,44:15,65:14,71:61,113:101})
    at(copy,'_plq_src_find',[63]);at(copy,'_memcpy',[90,108])
    b.rows(op,{3:('ldapr','x9, [x9]'),5:('tst','w8, #0xffffff'),7:('mov','w8, #0x1e'),
             8:('tst','w1, #0x1'),9:('mov','w10, #0xd'),11:('tst','w1, #0x2'),12:('csel','w8, w8, w10, ne')})
    b.rows(strategy,{7:('ldapr','x21, [x8]'),13:('tst','w0, #0xffffff'),15:('mov','w21, #0x6'),
                     17:('mov','x1, x20'),30:('mov','w21, #0x1e'),46:('cmp','w0, #0x0'),
                     47:('csel','w1, wzr, w20, eq'),52:('mov','w21, #0x5')})
    predicates(strategy,{10:('cbz','x21, '),14:('b.eq',''),29:('tbnz','w0, #0x0, '),31:('b',''),
                   34:('tbnz','x0, #0x3f, '),50:('cbnz','w21, '),51:('b',''),53:('b','')})
    b.to(strategy,{14:27,29:32,31:16,34:52,50:19,51:22,53:16})
    at(strategy,'_buf_setresid',[18,49]);at(strategy,'_buf_seterror',[21]);at(strategy,'_buf_biodone',[26]);at(strategy,'_plq_src_copy',[44])
    b.rows(ctl,{8:('mov','w0, #0x19'),22:('str','wzr, [x2]'),33:('cmp','w8, #0x200'),34:('mov','w8, #0x16'),
                38:('mov','w8, #0x200'),39:('str','w8, [x2]'),44:('str','x8, [x2]')})
    req(material(ctl,42)==LOGICAL//SECTOR,'incorrect DKIOCGETBLOCKCOUNT')
    j=bsd.index(d.edge(m,bsd,'_devfs_kernel_mount')[0]);dest=bsd.index(d.edge(m,bsd,'_annibale_sparse_init')[0])
    req(bsd[j+1].op=='cbz' and bsd[j+1].arg.startswith('w0, ') and a.target(bsd[j+1])==bsd[dest].va and
        bsd[dest-1].op=='b' and a.target(bsd[dest-1])==bsd[dest+1].va,'registration before successful devfs')
    return dict(exact_sha_branch_pc=hex(q[71].va),missing_block_preflight_pc=hex(copy[65].va),
                no_partial_error_residual_pc=hex(strategy[47].va),readonly_open_pc=hex(op[11].va),
                devfs_success_only=True,node_publication_release_pc=hex(q[90].va),block_dump_rejected=True)
