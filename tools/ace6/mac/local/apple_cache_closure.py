"""Inspect the original 23G90 split dyld cache by reading Mach-O headers from its sealed APFS volume."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict, deque
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from uuid import UUID

import apple_boot_inputs as a

HERE=Path(__file__).resolve().parent
ORIGINAL=a.ROOT/a.BUILD/'apple-originals-23g90-c518845962'
REVIEW='428acfddd0c4e728626a0f3f0f9b0a416e83aa701e9ebdc168bb8e0aac43bc9a'
SYSTEM_SHA='48f22bc4e265db11d42f5604f36e77cbac94b5ab372ecf9dceb88079a1aa346d'
SYSTEM_SIZE=5261754368
REQUIRED={'required','reexport','upward'}


def dylib_commands(raw,path,kind_expected=6):
    magic,cpu,subtype,kind,count,length,_,_=struct.unpack('<8I',a.window(raw,0,32))
    a.need(magic==0xfeedfacf and cpu==0x100000c and (subtype&0xffffff)==2 and kind==kind_expected and
           0<count<=1024 and count*8<=length<=96*1024 and 32+length==len(raw),'invalid cached header '+path)
    row={'filetype':kind,'cpu_subtype':hex(subtype),'commands':[],'libraries':{},'dependency_attributes':{}}
    kinds={0xc:'required',0x80000018:'weak',0x8000001f:'reexport',0x80000023:'upward',0x20:'lazy'}
    o=32
    for _ in range(count):
        c,n=struct.unpack('<II',a.window(raw,o,8))
        a.need(n>=8 and n%8==0,'bad cached command '+path)
        part=a.window(raw,o,n);o+=n;row['commands'].append(c)
        if c in kinds or c==0xd:
            off,=struct.unpack('<I',a.window(part,8,4))
            a.need(24<=off<n,'bad cached dylib path')
            target=a.string(part,off,n-off)
            if c==0xd:
                a.need('install_name' not in row,'duplicate dylib identity');row['install_name']=target
            else:
                a.need(target not in row['libraries'],'duplicate edge '+path+' -> '+target)
                stamp,cur,compat=struct.unpack_from('<III',part,12)
                modern=off==28 and stamp==0x1a741800 and c in (0xc,0x80000018)
                flags=struct.unpack_from('<I',part,24)[0] if modern else {0xc:0,0x80000018:1,0x8000001f:2,
                                                                         0x80000023:4,0x20:0}[c]
                a.need(flags&~15==0,'unknown dependency flags '+path)
                weak=bool(flags&1);reexport=bool(flags&2);upward=bool(flags&4)
                kind='weak' if weak else 'reexport' if reexport else 'upward' if upward else 'lazy' if c==0x20 else 'required'
                row['libraries'][target]=kind
                row['dependency_attributes'][target]={'lc':hex(c),'alternate_encoding':modern,'weak_link':weak,
                    'reexport':reexport,'upward':upward,'delayed_init':bool(flags&8),'lazy':c==0x20,
                    'current_version_raw':cur,'compatibility_version_raw':compat}
        elif c==0x1b:
            a.need(n==24 and 'uuid' not in row,'bad cached UUID');row['uuid']=str(UUID(bytes=bytes(part[8:24])))
    a.need(o==len(raw) and 'uuid' in row and (kind_expected!=6 or 'install_name' in row),'incomplete cached commands '+path)
    return row


def whole(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for frag in iter(lambda:f.read(1<<20),b''):h.update(frag)
    return h.hexdigest()


def compile_reader(out):
    src=a.ROOT/'hackios-xnu-kernel/xnu/files/bsd/miscfs/apfs'
    inc=a.ROOT/'hackios-xnu-userland/tools/apfs/host-shim'
    obj=out/'apfs_deflate.o';dylib=out/'reader.dylib'
    sources=[HERE/'apple_cache_reader.c',src/'apfs_lib.c',src/'apfs_lib.h',src/'apfs_format.h',
             src/'apfs_deflate.c',src/'apfs_zbitmap.c']
    identities={p.name:a.digest(a.take(p,512*1024)) for p in sources}
    a.need(identities['apfs_lib.c']=='241e4aceb0ddae4511e0ab0675f3c918d0fa5e376e5cd58e7df58e235fbb968b' and
           identities['apfs_format.h']=='b6133e8d6b022e167f2acc431d565d0a811c7cdf11c5d9e503bfd43d40d64dfb',
           'different APFS decoder')
    cc=subprocess.check_output(['/usr/bin/xcrun','-f','clang'],text=True).strip()
    sdk=subprocess.check_output(['/usr/bin/xcrun','--sdk','macosx','--show-sdk-path'],text=True).strip()
    subprocess.run([cc,'-isysroot',sdk,'-O2','-fvisibility=hidden','-fPIC','-I'+str(inc),'-c',src/'apfs_deflate.c','-o',obj],check=True)
    subprocess.run([cc,'-isysroot',sdk,'-D_DEFAULT_SOURCE','-O2','-dynamiclib','-fvisibility=hidden','-ffunction-sections',
                    '-fdata-sections','-Wl,-dead_strip','-I'+str(inc/'commoncrypto'),'-I'+str(src),sources[0],sources[1],
                    src/'apfs_zbitmap.c',obj,'-lz','-o',dylib],check=True)
    return dylib,identities


class Source:
    def __init__(self,path,dylib):
        self.raw=C.CDLL(str(dylib.resolve(strict=True)))
        self.raw.cache_source_open.argtypes=[C.c_char_p]
        self.raw.cache_member_open.argtypes=[C.c_uint,C.c_char_p,C.c_uint64]
        self.raw.cache_read.argtypes=[C.c_uint,C.c_uint64,C.c_void_p,C.c_size_t]
        self.raw.cache_io.argtypes=[C.POINTER(C.c_uint64)]
        self.opened=set();self.fetched=Counter();self.observed=defaultdict(list)
        a.need(self.raw.cache_source_open(os.fsencode(path))==0,'cannot open verified read-only Cryptex')

    def open(self,idx,suffix,size):
        a.need(idx not in self.opened and self.raw.cache_member_open(idx,suffix.encode(),size)==0,'cannot open '+suffix)
        self.opened.add(idx)

    def read(self,idx,off,n,record=True):
        a.need(idx in self.opened and 0<n<=128*1024,'member read request')
        buf=C.create_string_buffer(n)
        a.need(self.raw.cache_read(idx,off,buf,n)==0,'cache read failed at '+str((idx,off,n)))
        self.fetched[idx]+=n
        data=buf.raw
        if record:self.observed[idx].append((off,n,a.digest(data)))
        return data

    def io(self):
        acc=(C.c_uint64*2)();self.raw.cache_io(acc)
        return {'apfs_volume_pread_calls':acc[0],'apfs_volume_pread_bytes':acc[1],
                'logical_member_bytes_requested':sum(self.fetched.values()),'cache_files_opened_once':len(self.opened)}


def authenticate(source,i,member):
    def read(off,n):
        return b''.join(source.read(i,off+k,min(n-k,96*1024),record=False) for k in range(0,n,96*1024))
    header=read(0,104)
    a.need(str(UUID(bytes=header[88:104]))==member['uuid'],'swapped original cache member')
    off,size=struct.unpack_from('<QQ',header,40)
    a.need(64<=size<=1<<20 and off+size==member['bytes'],'different signature extent')
    head=read(off,64)
    magic,total,count=struct.unpack_from('>III',head)
    a.need(magic==0xfade0cc0 and 1<=count<=6 and 12+8*count<=total<=size,'invalid original signature index')
    slots=dict(struct.unpack_from('>II',head,12+j*8) for j in range(count))
    a.need(len(slots)==count and 0 in slots and 0x10000 in slots,'missing original CodeDirectory')
    co=slots[0]
    a.need(12+8*count<=co<=total-44 and 0<=slots[0x10000]<=total-8,'bad signature slot extent')
    cf=read(off+co,44)
    mg,length,version,flags,hashoff,_,_,ncode,limit=struct.unpack_from('>9I',cf)
    width,htype,_,power=struct.unpack_from('>4B',cf,36)
    page=1<<14
    a.need(mg==0xfade0c02 and version==0x20400 and flags==2 and width==32 and htype==2 and power==14 and
           limit==off and ncode==(limit+page-1)//page and hashoff+ncode*32<=length<=total-co and
           struct.unpack('>II',read(off+slots[0x10000],8))==(0xfade0b01,8),'unexpected original cache signing format')
    cd=read(off+co,length)
    # Match every recorded logical slice against original SHA-256 code slots. The full original
    # main file, including its own signature/padding, has already been matched to its pinned digest.
    seen=source.observed[i];pages=set();by_main_digest=0
    for pos,n,_ in seen:
        if pos+n>limit:
            a.need(i==0 and pos+n<=member['bytes'],'nonsigned bytes used for a cached image')
            by_main_digest+=1
        if pos<limit:pages.update(range(pos//page,(min(limit,pos+n)-1)//page+1))
    data={}
    for j in sorted(pages):
        data[j]=read(j*page,min(page,limit-j*page))
        a.need(hashlib.sha256(data[j]).digest()==a.window(cd,hashoff+j*32,32),'original cache code page mismatch')
    for pos,n,digest in seen:
        if pos+n>limit:continue
        left=n;parts=[]
        while left:
            j,offset=divmod(pos,page);take=min(left,len(data[j])-offset)
            a.need(take>0,'bad authenticated page slice')
            parts.append(data[j][offset:offset+take]);pos+=take;left-=take
        a.need(a.digest(b''.join(parts))==digest,'original slice differs from authenticated code pages')
    return {'member':member['suffix'] or '<main>','source_codedirectory_sha256':a.digest(cd),
            'source_codedirectory_flags':flags,'signature_page_bytes':page,'signed_code_bytes':limit,
            'verified_page_numbers':sorted(pages),'verified_logical_ranges':len(seen)-by_main_digest,
            'main_file_digest_ranges_including_signature':by_main_digest}


class Cache:
    def __init__(self,source,main,prior):
        base,span,parts,_=a.cache_table(main)
        self.source=source;self.base=base;self.span=span;self.maps={};self.samples={}
        self.parts=[dict(suffix='',uuid=a.CACHE_UUID,vm_offset=0,bytes=len(main))]
        old=prior['cache']['runtime_members_in_addition_to_main']
        a.need(len(parts)==len(old),'subcache count differs')
        for new,row in zip(parts,old):
            a.need(all(row[k]==v for k,v in new.items()),'subcache identity differs')
            self.parts.append(dict(new,bytes=row['bytes']))
        self.starts=[base+r['vm_offset'] for r in self.parts]
        self.names={}
        s,n=struct.unpack_from('<II',main,0x1c0)
        for i in range(n):
            address,_,_,off,_=struct.unpack('<QQQII',a.window(main,s+32*i,32))
            path=a.string(main,off,1024)
            a.need(path.startswith('/') and path not in self.names and base<=address<base+span,'invalid image index')
            self.names[path]=address
        self.source.open(0,'',len(main))
        original=b''.join(self.source.read(0,i,min(96*1024,len(main)-i)) for i in range(0,len(main),96*1024))
        a.need(original==main,'current source index differs from original authenticated copy')
        self.maps[0]=self.parse(0,original[:4096])

    def parse(self,i,header):
        p=self.parts[i];off,count=struct.unpack_from('<II',header,16)
        a.need(header[:16]==a.CACHE_MAGIC and str(UUID(bytes=header[88:104]))==p['uuid'] and 0<count<=16,
               'wrong subcache header '+p['suffix'])
        rows=[struct.unpack('<QQQII',a.window(header,off+32*j,32)) for j in range(count)]
        a.need(rows[0][0]==self.starts[i] and all(n and f+n<=p['bytes'] and init&~maxp==0 for _,n,f,maxp,init in rows)
               and all(a0+n0<=a1 for (a0,n0,*_),(a1,*_) in zip(rows,rows[1:])), 'bad member mappings')
        return rows

    def region(self,va):
        i=bisect_right(self.starts,va)-1
        a.need(0<=i<len(self.parts) and va<self.base+self.span,'VA outside shared region')
        if i not in self.maps:
            p=self.parts[i];self.source.open(i,p['suffix'],p['bytes'])
            self.maps[i]=self.parse(i,self.source.read(i,0,4096))
        fits=[r for r in self.maps[i] if r[0]<=va<r[0]+r[1]]
        a.need(len(fits)==1,'unmapped cache VA '+hex(va)+' in '+self.parts[i]['suffix'])
        return i,fits[0]

    def backed(self,va,n):
        rows=[]
        while n:
            i,(addr,size,off,maxprot,prot)=self.region(va)
            grab=min(n,addr+size-va)
            fileoff=off+va-addr
            sample=min(grab,32)
            for pos in (fileoff,fileoff+grab-sample):
                key=(i,pos,sample)
                if key not in self.samples:self.samples[key]=a.digest(self.source.read(i,pos,sample))
            rows.append({'member':self.parts[i]['suffix'] or '<main>','offset':fileoff,'bytes':grab,
                         'va':va,'mapping_initprot':prot,'mapping_maxprot':maxprot,'sample_bytes_each':sample,
                         'first_sample_sha256':self.samples[i,fileoff,sample],
                         'last_sample_sha256':self.samples[i,fileoff+grab-sample,sample]})
            n-=grab;va+=grab
        return rows

    def header(self,path):
        va=self.names[path]
        i,(base,span,off,_,prot)=self.region(va)
        offset=off+va-base
        a.need(prot&4,'dylib header not in executable mapping')
        header=self.source.read(i,offset,32)
        n,=struct.unpack_from('<I',header,20)
        a.need(0<n<=96*1024 and va+32+n<=base+span,'unbounded load commands')
        b=header+self.source.read(i,offset+32,n)
        m=dylib_commands(b,path);canonical=m.get('install_name')
        a.need(m['filetype']==6 and canonical and (canonical==path or self.names.get(canonical)==va),
               'incorrect install name '+path)
        segs=[];o=32
        for cmd in m['commands']:
            c,sz=struct.unpack_from('<II',b,o);p=a.window(b,o,sz);o+=sz
            if c!=0x19:continue
            name=p[8:24].rstrip(b'\0').decode()
            addr,vm,lc_off,fs,mx,init,sects,flags=struct.unpack_from('<4Q4I',p,24)
            a.need(sz==72+80*sects and fs<=vm,'invalid segment '+name)
            zero=[]
            for j in range(sects):
                k=72+j*80
                nm=p[k:k+16].rstrip(b'\0').decode();where=p[k+16:k+32].rstrip(b'\0').decode()
                st,ln=struct.unpack_from('<QQ',p,k+32);sf,=struct.unpack_from('<I',p,k+64)
                a.need(where==name and addr<=st<=addr+vm and ln<=addr+vm-st,'invalid section bounds')
                if sf&255 in (1,12,18) and ln:zero.append({'name':nm,'address':st,'size':ln})
            files=self.backed(addr,fs)
            # dyld's split-cache LC fileoff is member-relative on this build.
            # Check the actual map and report the load command separately.
            a.need(not files or lc_off==files[0]['offset'],'different LC fileoff and mapped file offset '+path+' '+name)
            segs.append({'name':name,'vm_address':addr,'vm_bytes':vm,'lc_fileoff':lc_off,'declared_file_bytes':fs,
                         'vm_tail_without_file_bytes':vm-fs,'declared_zerofill_sections':zero,
                         'mach_maxprot':mx,'mach_initprot':init,'ranges':files})
        return {'install_name':canonical,'uuid':m['uuid'],'cpu':'arm64e','cpu_subtype':m['cpu_subtype'],
                'header_va':va,'member':self.parts[i]['suffix'],'header_offset':offset,
                'header_and_commands_bytes':len(b),'header_sha256':a.digest(b),'libraries':m['libraries'],
                'dependency_attributes':m['dependency_attributes'],'segments':segs}


def collect(cache,launchd):
    edges=[];images={};missing=set();seen=set();queue=deque()
    def add(src,row):
        for dst,binding in row['libraries'].items():
            edges.append({'from':src,'to':dst,'kind':binding,'in_primary_image_index':dst in cache.names,
                          **row['dependency_attributes'][dst]})
            if binding in REQUIRED:
                if dst in cache.names:queue.append(dst)
                else:missing.add(dst)
    add(a.LAUNCH,launchd)
    while queue:
        name=queue.popleft()
        if name in seen:continue
        seen.add(name)
        row=cache.header(name)
        images[name]=row;add(name,row)
    return images,edges,sorted(missing)


def page_ranges(images,granule):
    buckets=defaultdict(list)
    for owner,row in images.items():
        for s in row['segments']:
            seg=s['name'];category='LINKEDIT' if seg=='__LINKEDIT' else 'DATA_AUTH' if ('DATA' in seg or 'AUTH' in seg) else 'TEXT' if seg=='__TEXT' else 'OTHER'
            for piece in s['ranges']:
                left=piece['offset']//granule;right=(piece['offset']+piece['bytes']+granule-1)//granule
                for group in ('ALL',category):
                    buckets[(group,piece['member'])].extend(((left,owner,1),(right,owner,-1)))
    result=defaultdict(lambda:{'unique_units':0,'units_with_multiple_image_owners':0,'max_image_owners':0})
    for (group,member),events in buckets.items():
        changes=defaultdict(Counter)
        for pos,owner,delta in events:changes[pos][owner]+=delta
        refs=Counter();last=0
        for pos,change in sorted(changes.items()):
            if refs and pos>last:
                r=result[group];r['unique_units']+=pos-last
                if len(refs)>1:r['units_with_multiple_image_owners']+=pos-last
                r['max_image_owners']=max(r['max_image_owners'],len(refs))
            refs.update(change)
            for who in change:
                a.need(refs[who]>=0,'bad interval boundary')
                if refs[who]==0:del refs[who]
            last=pos
        a.need(not refs,'unclosed intervals')
    return dict(result)


def save(p,value):
    data=(json.dumps(value,indent=2,sort_keys=True)+'\n').encode()
    with p.open('xb') as f:f.write(data)
    return {'file':p.name,'bytes':len(data),'sha256':a.digest(data)}


def standalone(path,raw):
    identity=a.original(path,raw)
    n,=struct.unpack_from('<I',raw,20)
    commands=dylib_commands(a.window(raw,0,32+n),path,identity['filetype'])
    o=32;rows=[]
    for cmd in commands['commands']:
        _,size=struct.unpack_from('<II',raw,o)
        p=a.window(raw,o,size);o+=size
        if cmd!=0x19:continue
        name=p[8:24].rstrip(b'\0').decode()
        addr,vm,off,fs=struct.unpack_from('<4Q',p,24)
        a.need(off+fs<=len(raw) and fs<=vm,'invalid standalone file range')
        rows.append({'name':name,'vm_address':addr,'vm_bytes':vm,'file_offset':off,'file_bytes':fs,
                     'backing_file':path if fs else None,'vm_tail_without_file_bytes':vm-fs})
    identity['segments']=rows
    return commands,identity


def build(out,rehash=True):
    out=Path(out).resolve()
    a.need(out.parent==a.ROOT/a.BUILD and not out.exists(),'fresh private build directory required')
    out.mkdir(mode=0o700)
    verified=json.loads(a.take(a.ROOT/a.INPUT/'verified-volumes.json',4096,a.VOLUME_RECEIPT))
    system=a.ROOT/a.INPUT/'systemos.dmg'
    a.need(not system.is_symlink() and system.is_file() and system.stat().st_size==SYSTEM_SIZE and
           verified['volumes']['systemos']['sha256']==SYSTEM_SHA and verified['volumes']['systemos']['aea_content_authenticated'],
           'wrong verified Cryptex')
    if rehash:a.need(whole(system)==SYSTEM_SHA,'current full Cryptex digest changed')
    prior=json.loads(a.take(ORIGINAL/'review.json',32768,REVIEW))
    launch,app=standalone(a.LAUNCH,a.take(ORIGINAL/'sbin/launchd',1<<20))
    _,loader=standalone(a.DYLD,a.take(ORIGINAL/'usr/lib/dyld',2<<20))
    main=a.take(ORIGINAL/'cache-index',1<<20,a.CACHE_SHA)
    helper,decoder=compile_reader(out)
    source=Source(system,helper)
    try:
        cache=Cache(source,main,prior)
        images,edges,missing=collect(cache,launch)
        discovery_io=source.io()
        signatures=[authenticate(source,i,cache.parts[i]) for i in sorted(source.opened)]
        io=source.io()
        member_rows=[dict(cache.parts[i],logical_bytes_read=source.fetched[i],mapping_count=len(cache.maps[i]))
                     for i in sorted(source.opened)]
    finally:source.raw.cache_done()
    weak=[r for r in edges if r['kind']=='weak']
    weak_names={r['to'] for r in weak}
    libsystem=images['/usr/lib/libSystem.B.dylib']
    graph={'root':a.LAUNCH,'root_uuid':launch['uuid'],'edges':edges,'missing_required':missing,
           'weak_only_names':sorted(weak_names-set(images)),'weak_target_also_required':sorted(weak_names&set(images)),
           'images':{k:{n:v for n,v in r.items() if n not in ('segments','dependency_attributes')} for k,r in images.items()},
           'standalone_os_files':{a.LAUNCH:app,a.DYLD:loader}}
    maps={k:r['segments'] for k,r in images.items()}
    def count_nondeferred():
        seen=set();q=deque([a.LAUNCH]);by_source=defaultdict(list)
        for e in edges:
            if e['kind'] in REQUIRED and not e['delayed_init']:by_source[e['from']].append(e['to'])
        while q:
            k=q.popleft()
            if k in seen:continue
            seen.add(k);q.extend(by_source[k])
        return len(seen)-1
    summary={'schema':'23g90-launchd-cache-closure-v2','os_build':'23G90','source_sha256':SYSTEM_SHA,
             'source_bytes':SYSTEM_SIZE,'source_fully_rehashed':rehash,'archive_receipt_sha256':a.VOLUME_RECEIPT,
             'root_sha256':app['sha256'],'main_cache_uuid':a.CACHE_UUID,'main_cache_sha256':a.CACHE_SHA,
             'prior_originals_receipt_sha256':REVIEW,'source_decoder':decoder,'source_io':io,
             'source_io_before_independent_page_checks':discovery_io,
             'signed_pages_verified_for_all_inspected_slices':sum(len(s['verified_page_numbers']) for s in signatures),
             'original_code_directories':save(out/'code-pages.json',signatures),
             'indexed_full_runtime_cache_file_count':len(cache.parts),
             'indexed_full_runtime_cache_file_bytes':sum(p['bytes'] for p in cache.parts),
             'member_headers':member_rows,'required_images_excluding_main_and_interpreter':len(images),
             'reachable_if_all_delayed_initialization_edges_are_excluded':count_nondeferred(),
             'unique_required_image_uuids':len({x['uuid'] for x in images.values()}),'missing_required':missing,
             'edge_counts':dict(Counter(e['kind'] for e in edges)),'weak_unique_targets':len(weak_names),
             'alternate_encoding_edges':sum(e['alternate_encoding'] for e in edges),
             'delayed_initialization_edges':sum(e['delayed_init'] for e in edges),
             'distinct_range_boundary_samples':len(cache.samples),
             'distinct_segment_classes':dict(Counter(s['name'] for r in images.values() for s in r['segments'])),
             'zerofill_sections':sum(len(s['declared_zerofill_sections']) for r in images.values() for s in r['segments']),
             'weak_only_targets':len(weak_names-set(images)),'weak_missing_from_primary_index':sorted({e['to'] for e in weak if not e['in_primary_image_index']}),
             'libSystem_immediate_reexports':sum(k=='reexport' for k in libsystem['libraries'].values()),
             'file_range_accounting':{str(n):page_ranges(images,n) for n in (1,4096,16384)},
             'source_notes':['The graph follows required, reexport and upward load commands. Weak and lazy references are recorded separately.',
                             'Only the source volume was opened. Its write and flush callbacks are null. No guest code was executed.',
                             'Every inspected member header, load-command and segment boundary was compared with the original embedded SHA-256 code pages. The main index including its signature was compared with its full pinned digest.',
                             'The reachability count that excludes delayed initialization is a graph variant. It does not predict which code is loaded or touched on launch.',
                             'Ranges describe LC_SEGMENT_64 file bytes translated by each source subcache mapping. Boundary hashes are for the recorded small slices only. Zero-fill sections are tagged.',
                             'Counted page units are aligned intervals in original member files. Shared LINKEDIT can describe the same consolidated pool for many images.',
                             'These are declared mappings, not measured startup pages, a runnable subset, a trace of bindings or proof of successful target exec.',
                             'No flat dylibs were produced. Trust, namespace, prebuilt-loader metadata, page faults, dlopen and actual service activation remain outside this inspection.'],
             'graph':save(out/'graph.json',graph),'segments':save(out/'segments.json',maps),
             'guest_execution':False,'runtime_working_set_measured':False,'cache_members_extracted':0}
    save(out/'review.json',summary)
    return summary


if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path)
    p.add_argument('--use-prior-volume-digest',action='store_true')
    args=p.parse_args();r=build(args.out,not args.use_prior_volume_digest)
    print(r['required_images_excluding_main_and_interpreter'],r['edge_counts'],r['missing_required'],r['source_io'])
