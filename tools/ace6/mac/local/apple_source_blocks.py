"""Record real original 23G90 APFS reads and retain those original 4 KiB blocks only."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import apple_boot_inputs as a

SOURCE = a.ROOT / a.INPUT / 'os.dmg'
BUILD = a.ROOT / a.BUILD
TOOLS = a.ROOT / 'hackios-xnu-userland/tools/apfs'
NATIVE = a.ROOT / 'hackios-xnu-kernel/xnu/files/bsd/miscfs/apfs'
DIGEST = '6fd8b6cfea6cdca8b3ef6e6e5847cd12f7a301207cd8c31b1877600d3dfcb2e7'
SIZE, BS = 9758048256, 4096
HEADER = struct.Struct('<8sIIQII32s')
# All commands address original source files or their actual ancestor directories.
COMMANDS = [('info',)] + [('stat',p) for p in ('/','/sbin','/usr','/usr/lib',*a.FILES)] + [('cat',p) for p in a.FILES]


def verify_source(source):
    a.need(source.is_file() and not source.is_symlink() and source.stat().st_size == SIZE, 'wrong original volume size')
    with source.open('rb') as f:
        h=hashlib.sha256()
        for piece in iter(lambda:f.read(1<<20),b''): h.update(piece)
    a.need(h.hexdigest()==DIGEST,'wrong original OS volume digest')


def read_at(fd, pos, n):
    data=os.pread(fd,n,pos)
    a.need(len(data)==n,'short APFS image read')
    return data


def compile_reader(out):
    a.need(sys.platform=='darwin' and sys.byteorder=='little','requires native little-endian Mac host')
    script=(TOOLS/'build-tool.sh').read_text()
    a.need(a.digest(script.encode())=='5e5cb4dd92dca55650693bd129ff2e269a2875b17fe7c4e94f4529c51cee242a' and
           a.digest((NATIVE/'apfs_lib.c').read_bytes())=='241e4aceb0ddae4511e0ab0675f3c918d0fa5e376e5cd58e7df58e235fbb968b','unexpected APFS host source')
    img=(TOOLS/'img.c').read_text()
    needle='\n\tuint8_t *p = buf;'
    a.need(img.count(needle)==1,'ambiguous image read hook')
    img=img.replace(needle,needle+'\n'+Path(__file__).with_name('apple_source_reader.inc').read_text())
    size='dev.size = (uint64_t)lseek(fd, 0, SEEK_END);'
    a.need(img.count(size)==1,'ambiguous logical disk size')
    # In pack mode the host tool opens only the pack. Original bytes that are absent cannot be consulted.
    img=img.replace(size,size+'\n\tif (getenv("PLQ_INPUT_BLOCKS")) dev.size=UINT64_C(9758048256);')
    (out/'observed-img.c').write_text(img)
    key='HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)'
    a.need(script.count(key)==1 and script.count('"$HERE"/img.c')==1,'unknown build recipe')
    script=script.replace(key,'HERE="$PLQ_TOOLS"').replace('"$HERE"/img.c','"$PLQ_BUILD"/observed-img.c')
    recipe=out/'build-reader.sh';recipe.write_text(script)
    env=dict(PATH='/usr/bin:/bin:/usr/sbin:/sbin',LC_ALL='C',TMPDIR=str(out),PLQ_TOOLS=str(TOOLS),PLQ_BUILD=str(out))
    with (out/'compile.log').open('wb') as log:
        subprocess.run(['/bin/bash',recipe,out/'apfs-read'],cwd=out,env=env,stdout=log,stderr=log,timeout=150,check=True)


def inspect(out,source,pack=None):
    env=dict(PATH='/usr/bin:/bin',LC_ALL='C')
    if pack: env['PLQ_INPUT_BLOCKS']=str(pack)
    observed=set(); rows=[]
    for spec in COMMANDS:
        cmd,*args=spec
        r=subprocess.run([out/'apfs-read',cmd,pack if pack else source,*args],env=env,capture_output=True,timeout=120)
        details=[]; this=set()
        for line in r.stderr.splitlines():
            m=re.fullmatch(rb'PLQREAD (\d+) (\d+)',line)
            if m:
                pos,n=map(int,m.groups());a.need(0<n<=SIZE-pos and pos>=0,'invalid source read')
                this.update(range(pos//BS,(pos+n-1)//BS+1))
            else: details.append(line.decode(errors='replace'))
        a.need(r.returncode==0, 'APFS reader failed '+str(spec)+' '+str(details[-5:]))
        contents=r.stdout
        if cmd=='cat':
            length,h,*_=a.FILES[args[0]]
            a.need((len(r.stdout),a.digest(r.stdout))==(length,h),'different Apple file contents')
        elif cmd=='info':
            prefix=os.fsencode(pack if pack else source)+b': '
            a.need(contents.startswith(prefix+b'APFS container, block size 4096, 2382336 blocks\n'),'wrong original APFS capacity')
            contents=contents[len(prefix):]  # The input file name is not a filesystem property.
        observed.update(this)
        rows.append(dict(command=list(spec),lbas=len(this),bytes=len(contents),sha256=a.digest(contents)))
    return observed,rows


def assemble(source,selected):
    ids=sorted(selected);n=len(ids)
    a.need(0<n<=900 and ids[0]==0 and ids[-1]<SIZE//BS and len(set(ids))==n,'outside md1 working set budget or invalid LBA')
    start=(64+4*n+BS-1)&-BS
    h=HEADER.pack(b'PLQOSRC1',1,BS,SIZE,n,start,bytes.fromhex(DIGEST))
    with source.open('rb') as f:
        data=b''.join(read_at(f.fileno(),i*BS,BS) for i in ids)
    return h+struct.pack('<'+'I'*n,*ids)+bytes(start-64-4*n)+data


def decode(data):
    a.need(len(data)>=BS and len(data)<=4<<20,'wrong block file size')
    magic,v,b,z,n,start,h=HEADER.unpack_from(data)
    a.need((magic,v,b,z,h)==(b'PLQOSRC1',1,BS,SIZE,bytes.fromhex(DIGEST)) and
           0<n<=900 and start==((64+4*n+BS-1)&-BS) and len(data)==start+n*BS,'invalid block file metadata')
    ids=struct.unpack_from('<'+'I'*n,data,64)
    a.need(ids[0]==0 and ids[-1]<SIZE//BS and all(x<y for x,y in zip(ids,ids[1:])) and
           not any(data[64+4*n:start]),'invalid LBA map or nonzero padding')
    return ids,start


def checked_read(data,off,n):
    ids,start=decode(data)
    if off<0 or n<0 or off>SIZE or n>SIZE-off: raise OSError(errno.EIO,'logical range')
    if n==0: return b''
    indices={k:i for i,k in enumerate(ids)}
    keys=range(off//BS,(off+n-1)//BS+1)
    if any(k not in indices for k in keys): raise OSError(errno.EIO,'unavailable source block')
    raw=b''.join(data[start+indices[k]*BS:start+(indices[k]+1)*BS] for k in keys)
    return raw[off%BS:off%BS+n]


def build(out,source=SOURCE):
    os.umask(0o077)
    a.need(out.is_dir() and not any(out.iterdir()) and out.resolve().is_relative_to(BUILD.resolve()),'requires empty private build directory')
    compile_reader(out)
    verify_source(source)
    observed,rows=inspect(out,source)
    (out/'reads.json').write_text(json.dumps(rows,indent=2)+'\n')
    # The device VFS uses the normal container and volume read paths followed above.
    # Keep the actual APFS NX descriptor ring even when individual slots are not visited.
    with source.open('rb') as f: nx=read_at(f.fileno(),0,BS)
    span=struct.unpack_from('<I',nx,104)[0];base=struct.unpack_from('<Q',nx,112)[0]
    a.need((span,base)==(76,18461),'unexpected source descriptor ring')
    selected={first+d for k in observed|set(range(base,base+span)) for first in (k-k%4,) for d in range(4)}
    data=assemble(source,selected);ids,start=decode(data)
    path=out/'ios-root.blocks';path.write_bytes(data)
    with source.open('rb') as f:
        for i,k in enumerate(ids): a.need(read_at(f.fileno(),k*BS,BS)==data[start+i*BS:start+(i+1)*BS],'LBA verification failed')
    _,packed=inspect(out,source,path)
    a.need([(r['bytes'],r['sha256']) for r in rows]==[(r['bytes'],r['sha256']) for r in packed],'packed APFS host read mismatch')
    rec=dict(schema=1,source=str(source),source_bytes=SIZE,source_sha256=DIGEST,present_blocks=len(ids),observed_blocks=len(observed),
             block_bytes=BS,bytes=len(data),data_offset=start,sha256=a.digest(data),source_read_commands=rows,pack_read_commands=packed,
             missing_lba_errno=errno.EIO,complete_store=False,device_access=False,apple_execution=False)
    (out/'source-blocks.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n')
    return rec


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True)
    r=build(p.parse_args().out.resolve());print(r['present_blocks'],r['bytes'],r['sha256'])
