"""Bound a second APFS RAM image to the existing PLQ110 XNU memory-disk and VM paths."""
from pathlib import Path
import struct

import entry_kernel as entry
import userspace_evidence as e

CONTROL=e.BUILD/'proof-display-kgocroeh'/'mach.plq110.bsd-panel.bin'
CONTROL_SHA='c5a71a288091337ff54030ecae8dfdcf2980e3c5dd2a78e785510cbf43e963f7'
FIRST=e.BUILD/'aux-disk-9djpigaq'/'mach.plq110.bsd-panel.bin'
FIRST_SHA='edf7b649fcc2f039797a1f99d7b3983af43acd6f165d477dfe3b9416341cc5a8'
BOARD_BASE=e.BUILD/'board-expert-kt2_u0wz'
BOARD_OBJECT='GenericARMPE.cpo'
BOARD_OBJECT_SHA='fa5b2ddbecf6c0148ebf6f50846609459a3572ce0980e83f7ab84c52b0a1c8e2'
BOARD_MAIN_SHA='98387c35b5510e586f46d523366f380061fc1d98d8d55f2b9bd94d5152017595'
BOARD_HEADER_SHA='79c37bd6691eb653cc077d758771f2e9e93020e07d070d0a497b594de5bb3222'
PAGE=0x4000
SIZE=4<<20
PHYS=0x900000000
RAM_END=0xa80000000
VIRT=0xfffffff004000000
APPROVED_BASE=0x905940000
TEMPLATES={entry.ASM:('plq110-entry.s.inc','e5f06df88bf954ac6eb118915a301e1dde2b341dab6d185534ce7533a170f72e'),
           entry.VIDEO:('plq110-entry-native.inc','5bb9e95b89dd88097e580f0cf72f0cd073c35bf6c0cc182a1c7a22fa4419ea14')}

def require(ok,reason):e.require(ok,'aux RAM disk: '+reason)

def layout(md0=APPROVED_BASE,md1_size=SIZE):
    """Integer PA layout for the exact two fixed-size images. top is exclusive."""
    require(type(md0) is int and md0==APPROVED_BASE and type(md1_size) is int and md1_size==SIZE,'unexpected md0/auxiliary geometry')
    dt=md0+SIZE;ba=dt+0x10000;md1=ba+PAGE;top=md1+SIZE
    require(top%PAGE==0 and PHYS<=md0<dt<ba<md1<top<RAM_END,'out of RAM')
    return dict(md0=md0,md0_size=SIZE,dt=dt,dt_capacity=0x10000,boot_args=ba,boot_args_capacity=PAGE,
                md1=md1,md1_size=SIZE,top=top,ram_end=RAM_END)

def geometry(m):
    """Same public first-disk, ADT and boot-args placement; extend only the upper reservation."""
    g=entry.geometry(m);x=layout(int(g['root'],16))
    require((int(g['dt'],16),int(g['args'],16),int(g['top'],16))==(x['dt'],x['boot_args'],x['md1']),'old boot args geometry')
    return dict(g,md1=hex(x['md1']),md1_size=x['md1_size'],top=hex(x['top']))

def modified_template(rel):
    name,h=TEMPLATES[rel];base=e.read(entry.BOARD/name,64<<10)
    require(e.sha(base)==h,'unreviewed native source '+name)
    edits={entry.ASM:(b'    ldr x9, [x20,#32]\n    add x10, x20, #4, lsl #12\n    cmp x9, x10',
                     b'    ldr x9, [x20,#32]\n    add x10, x20, #0x404, lsl #12\n    cmp x9, x10'),
           entry.VIDEO:(b'low<PLX_ARGS_PA+0x4000 || high<PLX_ARGS_PA+0x4000',
                        b'low<PLX_ARGS_PA+0x404000 || high<PLX_ARGS_PA+0x404000')}
    old,new=edits[rel];require(base.count(old)==1,'geometry instruction anchor')
    return base,base.replace(old,new)

def sources(out):
    """Only change the two existing final-kernel geometry witnesses. VIDEO is already rebuilt."""
    out=Path(out);changes={}
    for rel in TEMPLATES:
        p=out/'src'/rel;whole=e.read(p,256<<10);old,new=modified_template(rel)
        require(whole.count(old)==1,'generated native source differs: '+rel.name)
        changes[p]=whole.replace(old,new)
    for p,data in changes.items():p.write_bytes(data)
    return [entry.ASM]

def validate_handoff(tree,args,md0=APPROVED_BASE):
    """Inspect only the named memory-map properties and bounded fixed fields of boot_args."""
    import os_tree
    x=layout(md0)
    require(isinstance(tree,(bytes,bytearray)) and 8<=len(tree)<=x['dt_capacity'] and
            isinstance(args,(bytes,bytearray)) and 0x6c<=len(args)<=PAGE,'input bounds')
    root=os_tree.decode(tree)
    def one(node,name):
        kids=[v for v in node[1] if v[0].get('name')==name.encode()+b'\0']
        require(len(kids)==1,'missing or duplicate '+name)
        return kids[0]
    chosen=one(root,'chosen')
    require('boot-ramdmg-size' not in chosen[0],'competing ramfile registration')
    n=one(chosen,'memory-map')[0]
    require({k for k in n if k.startswith('RAMDisk')}=={'RAMDisk','RAMDisk1'},'unexpected device set')
    for key,base in (('RAMDisk',x['md0']),('RAMDisk1',x['md1'])):
        require(n[key]==struct.pack('<QQ',base,SIZE),'changed size, alignment, endianness or range of '+key)
    require(struct.unpack_from('<HH',args)==(2,2) and
            struct.unpack_from('<4Q',args,8)==(VIRT,PHYS,RAM_END-PHYS,x['top']),'incorrect boot_args head')
    require(struct.unpack_from('<QI',args,0x60)==(VIRT+x['dt']-PHYS,len(tree)),'incorrect ADT pointer/length')
    return x

def board_sources():
    """Generate a two-disk-only expert from the sealed CPU-only PLQ110 platform source."""
    import board_expert as board
    import userspace_evidence_witness as w
    old=BOARD_BASE/'src'/board.REL
    main=e.read(old,24<<10);inc=e.read(old.with_name(board.INC.name),16<<10)
    require(e.sha(main)==BOARD_MAIN_SHA and main==board.transform(e.read(w.SOURCE/board.REL,32<<10)).encode()
            and e.sha(inc)==BOARD_HEADER_SHA and inc==e.read(board.INC,16<<10),'unreviewed board source')
    s=inc.decode()
    require(s.count('board_single_disk(')==2,'unexpected schema users')
    s=s.replace('board_single_disk(', 'board_dual_disk(')
    s=entry.once(s,'#include <pexpert/device_tree.h>', '#include <pexpert/device_tree.h>\n#include <pexpert/boot.h>')
    s=entry.once(s,'strcmp(key, "RAMDisk") == 0 ? 2U : 0',
                 'strcmp(key, "RAMDisk") == 0 ? 2U :\n\t\t               strcmp(key, "RAMDisk1") == 0 ? 4U : 0')
    s=entry.once(s,'seen != 3 || SecureDTGetProperty','seen != 7 || SecureDTGetProperty')
    x=layout()
    old_end='return rd[1] == (4U << 20) && rd[0] >= 0x904000000ULL &&\n\t       rd[0] <= 0x908000000ULL - rd[1] && !(rd[0] & 0x3fff);'
    new_end=f'''static const uint64_t aux[2] = {{ {x['md1']:#x}ULL, {SIZE:#x}ULL }};
    const boot_args *args = static_cast<const boot_args *>(PE_state.bootArgs);
    return rd[0] == {x['md0']:#x}ULL && rd[1] == {SIZE:#x}ULL &&
           board_property(map, "RAMDisk1", aux, sizeof(aux)) &&
           args && args->topOfKernelData == {x['top']:#x}ULL;'''
    return main,entry.once(s,old_end,new_end).encode()

def board_object(out,db,cc,env,lines):
    """Under the caller's source lock, replace just the fixed board object in lines in place."""
    import board_expert as board
    import userspace_evidence_witness as w
    out=Path(out);src=out/'src'/board.REL;prior=BOARD_BASE/BOARD_OBJECT
    require(out.resolve().is_relative_to(e.BUILD.resolve()) and not out.is_symlink() and
            len(lines)==len(set(lines))==1167 and lines.count(str(prior))==1 and
            e.sha(e.read(prior,512<<10))==BOARD_OBJECT_SHA,'different original board link input')
    main,inc=board_sources();src.parent.mkdir(parents=True,exist_ok=True)
    src.write_bytes(main);src.with_name(board.INC.name).write_bytes(inc)
    old=str(w.SOURCE/board.REL);d=w.DB.parent/'iokit/DEVELOPMENT'
    rows=[r for r in db if r['file']==old and r['directory']==str(d)]
    require(len(rows)==1,'ambiguous platform recipe')
    a=list(rows[0]['arguments']);target=out/BOARD_OBJECT
    require(a[0]==cc and a.count('-c')==a.count('-o')==a.count(old)==1 and a[a.index('-o')+1]==BOARD_OBJECT and
            not any(t.startswith(('-MF','-MJ','-MD','-MMD','-save-temps','-fprofile','@','-serialize-diagnostics'))
                    for t in a),'untrusted platform compile recipe')
    a[a.index(old)]=str(src);a[a.index('-o')+1]=str(target)
    a+=['-fdebug-prefix-map='+str(out/'src')+'=/PLQ110-BOARD']
    entry.ck.run_logged(a,d,env,out/'GenericARMPE.compile.log')
    lines[lines.index(str(prior))]=str(target)
    return target

SOURCE={
'iokit/bsddev/IOKitBSDInit.cpp':'9f0a7d6724f674113b89b00b7c336b08aa2e8af0191d75807a73cd102caf6308',
'bsd/dev/memdev.c':'34f21c5579011ed5435011af242e9cdbc660e0cb823e73d4a47c6a2ae5b190a3',
'osfmk/arm64/arm_vm_init.c':'9e17da181e72144d27df4ce256988226bfef0e41c0744fc9ef6466f0844c2a32',
'bsd/miscfs/apfs/apfs_vfsops_mount.inc':'61cf9810260c7af5f452535c8a3ab7afbcf48c22e46b84efaeeb739a0ad4315e',
'bsd/miscfs/apfs/apfs_vfsops_write.inc':'274793195f994cc34dc4c3ef80de7b9779aada9dbd782b9ae5cb671af22b0a0a'}
INHERITED=('_IOFindBSDRoot','_mdevadd','_mdevlookup','_mdevstrategy','_mdevrw','_mdevopen','_mdevgetkernelrange',
  '_di_root_ramfile','_apfs_mount','_apfs_mountroot','_apfs_open_device','_apfs_mount_common','_apfs_volume_open',
  '_vfs_mountroot','_phystokv','_ml_static_ptovirt','_arm_vm_init','_arm_vm_prot_finalize','_ml_static_mfree','_alloc_ptpage',
  '_gic_irq_handler','_plq_ownership','_plq_spi_read','_plq110_os_reset_after_display','_plq110_stage0_observe_first_svc',
  '_plq110_proof_symbols')

def inspect(m,binpath,aux=True):
    """Inspect the known OS control or finished dual-disk kernel; no guest execution or hardware reads."""
    import bank_display_static as b
    import ownership_static as a
    import entry_static as ins
    import userspace_evidence_witness as w
    p=Path(binpath);g=geometry(m);x=layout()
    for rel,h in SOURCE.items():require(e.sha(e.read(w.SOURCE/rel,160<<10))==h,'different native build source '+rel)
    code=lambda n:a.code(m,p,n)
    def lit(q,j):
        return e.data_at(m,b.adr(q,j),40).split(b'\0',1)[0]
    io=code('_IOFindBSDRoot');md=code('_mdevadd');st=code('_mdevstrategy')
    require([lit(io,j) for j in (230,240,263)]==[b'/chosen/memory-map',b'RAMDisk',b'RAMDisk1'] and
            a.edge(m,io,'_ml_static_ptovirt')==[io[253],io[284]] and
            a.edge(m,io,'_mdevadd')==[io[259],io[290]] and a.edge(m,io,'_mdevlookup')==[io[539]] and
            lit(code('_di_root_ramfile'),8)==b'boot-ramdmg-size','different registration names, order or root minor')
    b.rows(io,{224:('mov','w9, #0x1'),238:('ldr','x8, [x8, #0x118]'),241:('blr','x8'),
               252:('ldr','x0, [x0]'),254:('lsr','x1, x0, #12'),255:('ldr','x8, [x28, #0x8]'),256:('lsr','x2, x8, #12'),
               257:('mov','w0, #-0x1'),258:('mov','w3, #0x0'),261:('ldr','x8, [x8, #0x118]'),265:('blr','x8'),
               269:('ldr','x8, [x8, #0xa0]'),271:('cmp','w0, #0x10'),274:('ldr','x8, [x8, #0xd8]'),
               277:('ldr','x8, [x0, #0x8]'),278:('mov','x9, #0xffffffff000'),279:('cmp','x8, x9'),
               281:('ldr','x8, [x0]'),283:('mov','x0, x8'),285:('lsr','x1, x0, #12'),286:('ldr','x8, [x28, #0x8]'),
               287:('lsr','x2, x8, #12'),288:('mov','w0, #-0x1'),289:('mov','w3, #0x0')})
    b.to(io,{223:295,235:295,242:260,266:291,272:291,280:291})
    require(m.edges('_ml_static_ptovirt')=={'_phystokv'} and
            [lit(md,j) for j in (89,103)]==[b'md%d',b'rmd%d'] and
            a.edge(m,md,'_devfs_make_node')==[md[94],md[108]],'different normal memdev')
    b.rows(md,{41:('csel','w19, w8, w19, lt'),44:('cmp','x8, #0x10'),49:('cmp','x9, x10'),
               51:('ldr','x11, [x0, #0x8]'),54:('cmp','x10, x21'),93:('mov','w4, #0x180'),
               107:('mov','w4, #0x180'),112:('stp','x21, x8, [x24]'),113:('mov','w8, #0x200'),
               117:('csel','w9, w9, w10, eq'),118:('orr','w9, w9, #0x1')})
    b.to(md,{12:33,47:40,50:42,55:42})
    b.rows(st,{39:('ldr','x8, [x21, #0x8]'),40:('lsl','x8, x8, #12'),41:('cmp','x20, x8'),
               45:('add','x9, x20, w0, uxtw'),47:('lsl','x8, x8, #12'),48:('cmp','x9, x8'),
               50:('sub','w1, w8, w20'),59:('add','x20, x20, x8, lsl #12')})
    b.to(st,{42:68,49:53});require(a.edge(m,st,'_buf_setcount')==[st[52]],'memdev EOF trimming')
    vm=code('_arm_vm_init');alloc=code('_alloc_ptpage');free=code('_arm_vm_prot_finalize')
    require(b.adr(vm,100)==e.sym(m,'_avail_start') and b.adr(vm,102)==e.sym(m,'_first_avail_phys') and
            b.adr(alloc,10)==e.sym(m,'_avail_start') and b.adr(vm,118)==e.sym(m,'_invalid_ttep') and
            ins.target(vm[109])==ins.target(vm[130])==e.sym(m,'_phystokv') and
            ins.target(vm[633])==e.sym(m,'_arm_vm_page_granular_prot'),'different allocator or kernel-tail mapping')
    b.rows(vm,{98:('ldr','x0, [x23, #0x20]'),110:('ldr','x8, [x25, #0x138]'),111:('add','x8, x8, #0x1, lsl #12'),
               121:('mov','w1, #0x1000'),129:('ldr','x0, [x25, #0x138]'),132:('add','x8, x8, #0x1, lsl #12'),
               622:('ldr','x0, [x24, #0x20]'),625:('sub','x1, x0, x8'),634:('ldr','x8, [x24, #0x20]')})
    # Every known deferred free here is bounded by the actual Mach-O segments, all ending <= md0.
    require(a.edge(m,free,'_ml_static_mfree')==[free[13],free[30],free[63]] and
            all(b.adr(free,j)==e.sym(m,n) for j,n in ((6,'_gPhysBase'),(9,'_segLOWEST'),(11,'_gVirtBase'),
                    (19,'_segSizePRELINKTEXT'),(28,'_segTEXTB'),(55,'_segBOOTDATAB'),(62,'_segSizeBOOTDATA'))) and
            (free[12].op,free[29].op)==('sub','sub'),'unexpected boot-time free ranges')
    require(a.page(free[23])+ins.imm(free[25].arg.split(', #')[1][:-1])==e.sym(m,'_segPRELINKTEXTB'),
            'unbound PRELINK release')
    # The 2MiB bootstrap loop is checked by the existing entry review. Its complete
    # kernel-alias bounds also cover these exact extra 4MiB and the first two tables.
    header=e.sym(m,'__mh_execute_header')-VIRT+PHYS
    lo=header&~0x1fffff;hi=lo+((RAM_END-header)>>21<<21)
    require(lo<=x['md0']<x['top'] and x['top']+0x2000<=hi,'second disk outside native bootstrap coverage')
    early=code('_plq110_entry_phys');late=code('_plq110_entry_vm');bound=x['top'] if aux else x['md1']
    b.rows(early,{76:('ldr','x9, [x20, #0x20]'),77:('add','x10, x20, #0x404, lsl #12' if aux else 'x10, x20, #0x4, lsl #12'),
                  78:('cmp','x9, x10')});require(early[79].op=='b.ne' and ins.target(early[79])<early[0].va,'fail-open early witness')
    b.rows(late,{52:('mov','x8, #0x4000'),53:('movk',f'x8, #{hex((bound>>16)&65535)}, lsl #16'),
                 54:('movk','x8, #0x9, lsl #32'),55:('cmp','x20, x8'),57:('cmp','x21, x8')})
    b.to(late,{56:41,58:41});require(late[56].op==late[58].op=='b.lo','new tables may overlap auxiliary image')
    vfs=code('_apfs_mount');common=code('_apfs_mount_common')
    require(a.edge(m,vfs,'_vfs_isrdonly')==[vfs[125]] and a.edge(m,vfs,'_apfs_open_device')==[vfs[134]] and
            vfs[143] in a.edge(m,vfs,'_apfs_mount_common') and a.edge(m,common,'_vfs_isrdonly')==[common[31]] and
            {'_vnode_lookup','_vnode_isblk','_VNOP_OPEN'}<=m.edges('_apfs_open_device'),'different VFS access route')
    b.rows(vfs,{126:('cmp','w0, #0x0'),127:('mov','w8, #0x3'),128:('csinc','w24, w8, wzr, eq'),132:('mov','x1, x24')})
    b.to(common,{33:98});require(common[33].op=='cbnz','read-only mount entered write-transaction setup')
    return dict(kernel_sha256=e.sha(m.data),geometry=g if aux else entry.geometry(m),source_sha256=dict(SOURCE),
                memory_map='Apple Secure Device Tree /chosen/memory-map',properties=['RAMDisk','RAMDisk1'],
                auto_minor_order=[0,1],device_sector_size=512,registration_unit_bytes=4096,aux_pages=1024,
                first_available_pa=hex(bound),two_initial_table_pas=[hex(bound),hex(bound+0x1000)],
                physical_window=[hex(lo),hex(hi)],root_mount_device='md0',userspace_mount_device='/dev/md1',
                ramdisk1_get=hex(io[263].va),ramdisk1_ptov=hex(io[284].va),ramdisk1_mdevadd=hex(io[290].va),
                readonly_requires_mount_flag=True,raw_block_device_hardware_readonly=False,
                statfs_source_name_is_not_identity=True,guest_execution=False,device_access=False,physical_claims=[])

def audit(m,previous,binpath):
    """Final gate for the two changed native geometry witnesses and the actual unchanged disk/VM implementation."""
    import userspace_evidence_witness as w
    from verify import MachO
    if not hasattr(previous,'body'):previous=MachO(previous)
    require(e.sha(previous.data)==CONTROL_SHA==e.sha(e.read(CONTROL,32<<20)),'different booted control')
    p=Path(binpath)
    for n in INHERITED:require(m.body(n)==previous.body(n),'different inherited native bytes or address: '+n)
    for rel in TEMPLATES:
        old,new=modified_template(rel);src=e.read(p.parent/'src'/rel,256<<10)
        require(new in src and old not in src,'changed native witness source')
    def objects(path):
        ls=e.read(path/'os.filelist',250000).decode().splitlines();ret={}
        for name in ('IOKitBSDInit.cpo','memdev.o','apfs_vfsops.o','arm_vm_init.o'):
            hits=[Path(q) for q in ls if Path(q).name==name]
            require(len(hits)==1 and (hits[0].resolve().is_relative_to(w.DB.parent.resolve()) or
                    hits[0].resolve().is_relative_to(e.BUILD.resolve())),'untrusted link object '+name)
            ret[name]=e.sha(e.read(hits[0],2<<20))
        return ret
    o=objects(CONTROL.parent);require(objects(p.parent)==o,'unattested IOKit, APFS, memdev or VM object')
    r=inspect(m,p,True)
    return dict(r,previous_kernel_sha256=CONTROL_SHA,unchanged_object_sha256=o,unchanged_linked_functions=list(INHERITED))


def board_memory_map(tree,top):
    """Host-side check of the new board memory-map schema. Does not execute XNU."""
    import os_tree
    x=layout()
    require(isinstance(tree,(bytes,bytearray)) and 8<=len(tree)<=x['dt_capacity'],'tree size')
    root=os_tree.decode(tree)
    def child(n,name):
        p=[q for q in n[1] if q[0].get('name')==name]
        require(len(p)==1,'ambiguous node')
        return p[0]
    m,c=child(child(root,b'chosen\0'),b'memory-map\0')
    require(not c and m=={'name':b'memory-map\0','RAMDisk':struct.pack('<QQ',x['md0'],SIZE),
                           'RAMDisk1':struct.pack('<QQ',x['md1'],SIZE)} and type(top) is int and top==x['top'],
            'incorrect dual-disk board properties or reserved end')
    return tuple(m[k] for k in ('RAMDisk','RAMDisk1'))


def _sections(m):
    pos=32;sections=[]
    for _ in range(struct.unpack_from('<I',m.data,16)[0]):
        cmd,sz=struct.unpack_from('<II',m.data,pos)
        if cmd==25:
            count=struct.unpack_from('<I',m.data,pos+64)[0]
            require(count<=64 and 72+count*80==sz,'invalid section directory')
            for j in range(count):
                name,seg,va,size=struct.unpack_from('<16s16sQQ',m.data,pos+72+80*j)
                sections.append((va,va+size,seg.rstrip(b'\0'),name.rstrip(b'\0')))
        pos+=sz
    return sections


def _section(s,addr):
    return next(((seg,name,end) for start,end,seg,name in s if start<=addr<end),None)


def _compare_board_link(m,p,z,prior,name,base_sections,new_sections):
    """Prove every changed instruction is a bound reference; check complete strings at both targets."""
    import re
    import ownership_static as s
    import bank_display_static as b
    import entry_static as ins
    q,r=s.code(m,p,name),s.code(z,prior,name)
    require(len(q)==len(r),'changed instruction count '+name)
    f,g=s.form(m,q),s.form(z,r);counts={'cstring':0,'literal':0,'schema':0}
    for j,(new,old) in enumerate(zip(q,r)):
        if new.op==old.op=='adrp':
            require(new.arg.split(',')[0]==old.arg.split(',')[0],'changed address register in '+name)
            if new.arg!=old.arg:
                require(j+1<len(q) and q[j+1].op==r[j+1].op and q[j+1].op in ('add','ldr','str')
                        and '#' in q[j+1].arg and '#' in r[j+1].arg and
                        new.arg.split(',')[0] in q[j+1].arg.split(', ',1)[1] and
                        old.arg.split(',')[0] in r[j+1].arg.split(', ',1)[1],'unbound changed ADRP in '+name)
            continue
        is_pair=(j and q[j-1].op==r[j-1].op=='adrp' and new.op==old.op and new.op in ('add','ldr','str') and
                 '#' in new.arg and '#' in old.arg and q[j-1].arg.split(',')[0] in new.arg.split(', ',1)[1] and
                 r[j-1].arg.split(',')[0] in old.arg.split(', ',1)[1])
        if is_pair:
            a,c=b.adr(q,j),b.adr(r,j)
            displaced=a!=c
            if displaced or _section(new_sections,a) and _section(new_sections,a)[1]==b'__cstring':
                sn,so=_section(new_sections,a),_section(base_sections,c)
                require(sn and so and sn[:2]==so[:2] and
                        re.sub(r'#0x[0-9a-f]+','#',new.arg)==re.sub(r'#0x[0-9a-f]+','#',old.arg),
                        'different relocation operands '+name)
                if sn[:2]==(b'__TEXT',b'__cstring'):
                    raw1=e.data_at(m,a,min(sn[2]-a,4096)).partition(b'\0')
                    raw2=e.data_at(z,c,min(so[2]-c,4096)).partition(b'\0')
                    require(raw1[1] and raw2[1] and raw1[0]==raw2[0],'changed referenced text in '+name)
                    counts['cstring']+=int(displaced)
                else:
                    require(name=='_IOFindBSDRoot' and j==352 and sn[:2]==(b'__TEXT',b'__const') and
                            new.op=='ldr' and new.arg.startswith('d8, [x8, #') and e.data_at(m,a,8)==e.data_at(z,c,8),
                            'unbound data relocation in '+name)
                    counts['literal']+=1
                continue
        if f[j]==g[j]:continue
        if name=='_plq110_board_profile' and j==125 and new.op==old.op=='bl' and (
            ins.target(new)==e.sym(m,DUAL_SYM) and ins.target(old)==e.sym(z,SINGLE_SYM)):
            counts['schema']+=1;continue
        require(False,'unexpected compiled change '+name+' at '+str(j))
    return counts


SINGLE_SYM='__ZL17board_single_diskPK13OpaqueDTEntryPy'
DUAL_SYM='__ZL15board_dual_diskPK13OpaqueDTEntryPy'
PROPERTY='__ZL14board_propertyPK13OpaqueDTEntryPKcPKvm'
DOMAINS='__ZL16board_root_nodesPK13OpaqueDTEntry'
NEW_OBJECT_SHA='9df677db69563142a29c3c6ed2c51edb51e71a9ac2fd75180041fd00e95073ff'


def audit_board(m,previous,binpath,*,apple_blocks=None,ufs_probe=False,ufs_ro=False):
    """Audit the genuine two-disk PLQ110 expert against the sealed first two-disk kernel."""
    import bank_display_static as b
    import board_expert as board
    import board_expert_pair_check as dispatch
    import ownership_static as s
    from verify import MachO
    p=Path(binpath)
    if not hasattr(previous,'body'):previous=MachO(previous)
    require(e.sha(previous.data)==FIRST_SHA==e.sha(e.read(FIRST,32<<20)) and
            SINGLE_SYM in previous.syms and DUAL_SYM in m.syms and SINGLE_SYM not in m.syms,'different platform pair')
    x=layout();r=inspect(m,p,True)
    def listing(path):
        ls=e.read(path/'os.filelist',250000).decode().splitlines()
        require(len(ls)==len(set(ls))==1167,'different platform link inputs')
        return ls
    newlist,oldlist=listing(p.parent),listing(FIRST.parent)
    def obj(entries,k):
        paths=[Path(v) for v in entries if Path(v).name==k]
        require(len(paths)==1,'ambiguous object '+k)
        return paths[0]
    require(obj(newlist,BOARD_OBJECT)==p.parent/BOARD_OBJECT and obj(oldlist,BOARD_OBJECT)==BOARD_BASE/BOARD_OBJECT and
            e.sha(e.read(obj(newlist,BOARD_OBJECT),512<<10))==NEW_OBJECT_SHA and
            e.sha(e.read(obj(oldlist,BOARD_OBJECT),512<<10))==BOARD_OBJECT_SHA,'unattested platform object')
    main,inc=board_sources();actual=p.parent/'src'/board.REL
    require(e.read(actual,32<<10)==main and e.read(actual.with_name(board.INC.name),16<<10)==inc,'changed board compilation input')
    objs={}
    for k in ('IOKitBSDInit.cpo','IOPlatformExpert.cpo','memdev.o','apfs_vfsops.o','arm_vm_init.o'):
        v=e.sha(e.read(obj(newlist,k),3<<20))
        require(v==e.sha(e.read(obj(oldlist,k),3<<20)),'unreviewed disk/platform/VM object '+k)
        objs[k]=v
    for rel in TEMPLATES:
        before,after=modified_template(rel)
        file=obj(newlist,rel.with_suffix('.o').name).parent/'src'/rel
        raw=e.read(file,256<<10);require(after in raw and before not in raw,'changed native witness source')
    n=s.code(m,p,DUAL_SYM);o=s.code(previous,FIRST,SINGLE_SYM)
    require(s.pin(previous,o)=='671aacd9718964c7cfee099d0973f3301757344965bba6122ed23d67388a75ea','unreviewed predecessor schema')
    if apple_blocks is None and not ufs_probe and not ufs_ro:
        require(s.pin(m,n)=='c53400fdde97d233c8de463ab3132b30df384c9fe2baab2a95761f728b6f91b3','platform property machine code changed')
    else:
        import apple_block_kernel as bl
        approved,approved_path=bl.paired()
        control=lambda f:s.code(approved,approved_path,f)
        current=lambda f:s.code(m,p,f)
        require(s.pin(approved,control(DUAL_SYM))=='c53400fdde97d233c8de463ab3132b30df384c9fe2baab2a95761f728b6f91b3',
                'changed physical predecessor schema')
        bl.relocated(m,current,approved,control,DUAL_SYM)
    def cstr(image,q,j):return e.data_at(image,b.adr(q,j),16).split(b'\0',1)[0]
    require([cstr(previous,o,j) for j in (40,43)]==[b'name',b'RAMDisk'] and
            [cstr(m,n,j) for j in (40,42,45,85,114)]==[b'name',b'RAMDisk',b'RAMDisk1',b'RAMDisk',b'RAMDisk1'] and
            b.adr(n,116)==e.sym(m,'__ZZL15board_dual_diskPK13OpaqueDTEntryPyE3aux') and
            e.data_at(m,b.adr(n,116),16)==struct.pack('<QQ',x['md1'],SIZE) and b.adr(n,111)==e.sym(m,'_PE_state'),
            'different schema, addresses, byte order or PE state')
    b.rows(n,{43:('mov','w26, #0x4'),47:('mov','w8, #0x1'),50:('and','w9, w8, w25'),51:('orr','w25, w8, w25'),
              71:('csel','w8, w26, wzr, eq'),75:('mov','w8, #0x2'),82:('cmp','w25, #0x7'),
              95:('cmp','w8, #0x10'),97:('mov','x21, #0x4000'),98:('movk','x21, #0x615, lsl #16'),
              99:('movk','x21, #0x9, lsl #32'),104:('sub','x9, x21, #0x814, lsl #12'),105:('cmp','x8, x9'),
              108:('cmp','x8, #0x400, lsl #12'),112:('ldr','x20, [x8, #0xa0]'),118:('mov','w3, #0x10'),
              124:('ldr','x8, [x20, #0x20]'),125:('cmp','x8, x21'),126:('cset','w0, eq')})
    b.to(n,{20:30,25:30,29:38,49:31,52:31,57:79,62:47,66:75,73:50,74:31,81:31,83:31,
            93:31,96:31,106:30,109:30,122:31,123:31,127:31})
    require(s.edge(m,n,'_SecureDTGetProperty')==[n[89]] and s.edge(m,n,PROPERTY)==[n[119]],'different descriptor reader')
    q=s.code(m,p,PROPERTY)
    require(s.edge(m,q,'_SecureDTGetProperty')==[q[10]] and s.edge(m,q,'_memcmp')==[q[20]],'missing exact second disk check')
    b.rows(q,{14:('cmp','w8, #0x1'),15:('ccmp','x19, x9, #0x0, eq'),21:('cmp','w0, #0x0'),22:('cset','w0, eq')})
    b.to(q,{16:23})
    oldsec,newsec=_sections(previous),_sections(m)
    names=list(INHERITED)+[board.GATE,board.PROBE,board.START,PROPERTY,DOMAINS,'_plq110_progress_id',
                          '__ZN15IOPanicPlatform5startEP9IOService']
    if apple_blocks is None and not ufs_probe and not ufs_ro:
        rel={k:_compare_board_link(m,p,previous,FIRST,k,oldsec,newsec) for k in names}
    else:
        # This immediate predecessor already has the full genuine two-disk board
        # schema. First validate its link to 9/1 with the unchanged old criteria.
        audit_board(approved,previous,approved_path)
        rel={k:bl.relocated(m,current,approved,control,k) for k in names}
    gate=s.code(m,p,board.GATE)
    require(s.edge(m,gate,DUAL_SYM)==[gate[125]] and s.edge(m,gate,'_ml_vtophys')==[gate[128]] and
            gate[126].op=='cbz','missing ordinary map and DT physical check')
    expected={10:('E4args',b'debug=0x8 rd=md0 cpus=1 bootcpu=0 -v\0'),
              68:('E5model',b'OnePlus Ace 6 PLQ110\0'),
              86:('E10compatible',b'qcom,sun-mtp\0qcom,sun\0qcom,sunp-mtp\0qcom,sunp\0qcom,mtp\0'),
              104:('E4base',struct.pack('<Q',PHYS)),112:('E4span',struct.pack('<Q',RAM_END-PHYS))}
    for j,(sym,data) in expected.items():
        name='__ZZ20plq110_board_profile'+sym
        require(b.adr(gate,j)==e.sym(m,name) and e.data_at(m,e.sym(m,name),len(data))==
                e.data_at(previous,e.sym(previous,name),len(data))==data,'different platform identity or memory range')
    b.rows(gate,{11:('mov','w2, #0x25'),69:('mov','w2, #0x15'),87:('mov','w3, #0x37'),
                 129:('ldp','x8, x9, [x29, #-0x18]'),130:('add','x8, x9, x8'),131:('cmp','x0, x8')})
    arm,pe=s.code(m,p,'_arm_init'),s.code(m,p,'_PE_init_platform')
    require(b.adr(arm,102)==e.sym(m,'_const_boot_args') and b.adr(arm,108)==e.sym(m,'_BootArgs') and
            s.edge(m,arm,'_PE_init_platform')[0]==arm[117] and b.adr(pe,25)==e.sym(m,'_PE_state'),
            'copied boot args or platform initialization changed')
    b.rows(arm,{103:('mov','x0, x20'),104:('mov','x1, x19'),105:('mov','w2, #0x480'),115:('mov','w0, #0x0'),
                116:('mov','x1, x20')})
    require(arm[106] in s.edge(m,arm,'_memcpy'),'boot args not copied')
    b.rows(pe,{4:('mov','x19, x1'),28:('str','x19, [x8, #0xa0]'),29:('ldr','x9, [x19, #0x60]'),
               31:('ldr','w9, [x19, #0x68]')})
    calls=[dispatch.super_call(m,board.PROBE,40,'__ZN9IOService5probeEPS_Pi'),
           dispatch.super_call(m,board.START,48,'__ZN16IOPlatformExpert5startEP9IOService')]
    return dict(r,previous_kernel_sha256=FIRST_SHA,previous_single_disk_sha256=CONTROL_SHA,
                fixed_board_object_sha256=NEW_OBJECT_SHA,old_board_object_sha256=BOARD_OBJECT_SHA,
                unchanged_object_sha256=objs,source_board_sha256=e.sha(inc),normal_superclass_dispatch=calls,
                compared_linked_functions=rel,required_memory_map_keys=['name','RAMDisk','RAMDisk1'],
                board_memory_map_children=0,boot_args_copy_top_offset=32,first_disk_pa=hex(x['md0']),
                reserved_end=hex(x['top']),former_unknown_property_return=hex(o[68].va),new_schema_check=hex(n[0].va),
                compatible_unchanged=True,panic_fallback_present=True)
