"""Build and inspect the fixed, no-XNU PLQ110 firmware survey on macOS."""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import struct
import sys
from uuid import UUID
import zlib

import host
from layout import ACE, require
from board import REFERENCE,load_module
from hardware import parse_fdt,read_bounded,AFFINITY
from profiles import names
from sources import replace_once

ROOT=host.ROOT
BASE=ROOT/ACE
PROGRAM=ROOT/'devices/ace6/firmware-survey.c'
SUBJECT='a9bcd1dd7fbae1cacadb3bbd99c9a80a0ff1660e20d4dafab10278230efea2f9'
FDT='64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3'
IMAGE='ace6-fw-survey.img'
REFERENCE_FD='c6c1477a8640d43bf07b092e1d61fbce575c72ecfc7a557261f12557a5271ae6'
OLD_FV=BASE/'mu/Build/ace6UsbLog_allocsafe/DEBUG_CLANGPDB/FV'
CONTAINER='4A722F69-090C-4A2D-A29D-3AC2B37E8D7E'
PACKED='reference-assembly/SILICIUM_UEFI.fd'
META=b'PLQ110 survey v2. Mapping inspection only. No StartImage or XNU.\n'+SUBJECT.encode()+b'\n'
RAM=ROOT/'tools/ace6/mac/ram'
sys.path.insert(0,str(RAM))
import par_firmware as fw


def sha(b):
    return hashlib.sha256(b).hexdigest()


def subject(path):
    b=read_bounded(path,200000)
    require(sha(b)==SUBJECT and len(b)==94208,'wrong inspection-only EFI')
    layout,_=fw.locations(b,True)
    _,_,(rva,code)=fw.section(b)
    require(layout['ret']==0x1100 and layout['context']==0x2a080 and layout['ctx_bytes']==392 and
            struct.unpack_from('<II',code,0x54cc-rva)==(0x97ffeecd,0x340017e0),'unexpected compiled EFI layout')
    size=struct.unpack_from('<I',b,struct.unpack_from('<I',b,60)[0]+24+56)[0]
    require(size==0x771000,'unexpected EFI memory size')
    return b,layout,size


def init(tag):
    mu=BASE/'mu'
    v,k=names(False,False,True,tag)
    return mu/'Platforms'/v/'ace6Pkg',mu/'Build'/k/'DEBUG_CLANGPDB/FV',BASE/('survey-'+tag)


def build(tag,path):
    mu=BASE/'mu'
    board,fv,out=init(tag)
    require(tag and not any(p.exists() for p in (board,fv,out)),'use a new private build tag')
    pe,layout,size=subject(path)
    token=sha(META+read_bounded(PROGRAM,20000))[:16].upper()
    with host.firmware_tools() as (tools,run):
        shared=('--mu',mu,'--usb-log','--build-tag',tag)
        run('stage.py',*shared,'--common',BASE/'common','--allocation6')
        d=board/'Diagnostic'
        # Keep the exact memory layout and USB-only transport of the safe
        # standalone reference. Replace the entire allocation entry point.
        (d/'Diagnostic.c').write_bytes(read_bounded(PROGRAM,20000))
        (d/'SurveySubject.h').write_text(
            '#define SUBJECT_SIZE 0x%xU\n#define SUBJECT_FILE_BYTES %dU\n#define SUBJECT_CRC 0x%xU\n'
            '#define SUBJECT_STUB 0x%xU\n#define SUBJECT_CALLER 0x54d0U\n#define SUBJECT_CTX 0x%xU\n'
            '#define SUBJECT_CTX_BYTES %dU\nSTATIC CONST UINT8 SubjectMetadata[] = {%s};\n' %
            (size,len(pe),zlib.crc32(pe),layout['ret'],layout['context'],layout['ctx_bytes'],','.join(map(str,META))))
        assets=board/'Assets';assets.mkdir()
        (assets/'survey.efi').write_bytes(pe);(assets/'survey-data.bin').write_bytes(META)
        marker='\n[FV.FVMAIN_COMPACT]'
        files='''
FILE FREEFORM = 6761479B-9B11-4A3C-BC80-AFC55FC2E632 {
  SECTION RAW = ace6Pkg/Assets/survey.efi
}
FILE FREEFORM = D7E389F2-245D-4E69-991F-C5A1F7C205D6 {
  SECTION RAW = ace6Pkg/Assets/survey-data.bin
}
'''
        replace_once(board/'ace6.fdf',marker,files+marker)
        (d/'LogId.h').write_text(f'#define PLQ110_LOG_ID "{token}"\n#define PLQ110_LOG_SERIAL "AC6L{token}"\n')
        info=dict(format='AC6LOG1',id=token,serial='AC6L'+token,limit=16384,timeout_seconds=40)
        (board/'usb-log.json').write_text(json.dumps(info,indent=2)+'\n')
        p=board/'stage1-layout.json';details=json.loads(read_bounded(p,256<<10))
        details.update(ram_alloc_probe=False,ram_map_probe=False,firmware_survey=True,
                       post_allocation_usb_log=None,survey_usb_log=info,starts_child=False)
        p.write_text(json.dumps(details,indent=2)+'\n')
        run('build-fd.py',*shared,'--basetools-bin',host.SOURCE/'bin','--make-dir',tools)
        out.mkdir(mode=0o700)
        assemble(fv,out)
        run(REFERENCE/'package-stage1.py','--mu',mu,'--fd',out/PACKED,
            '--fdt',BASE/'private/runtime.dtb','--output',out/IMAGE,'--purpose','diagnostic')
    result=inspect(tag)
    with (out/'review.json').open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(result))


def unpack(v,fd):
    outer=v.files(fd); container,=[c for typ,c in outer.values() if typ==0x0b]
    wrapped,=[raw for t,_,raw in v.sections(container) if t==2]
    off,flags=struct.unpack_from('<HH',wrapped,20)
    require(flags==1 and v.guid(wrapped[4:20])==v.LZMA and 24<=off<len(wrapped),'wrong FV compression')
    dec=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=64<<20)
    plain=dec.decompress(wrapped[off:],max_length=(4<<20)+1)
    require(dec.eof and not dec.unused_data and len(plain)<=4<<20,'unbounded nested FV')
    return v.only_section(outer[v.SEC][1],0x12),v.files(v.only_section(plain,0x17))


def inspect(tag):
    board,fv,out=init(tag)
    data=read_bounded(out/IMAGE,20<<20)
    fd=read_bounded(out/PACKED,4<<20)
    dtb=read_bounded(BASE/'private/runtime.dtb',16<<20)
    require(sha(dtb)==FDT,'different runtime board')
    nodes,_=parse_fdt(dtb)
    cpu=sorted(int.from_bytes(x['reg'],'big') for k,x in nodes.items() if k.startswith('/cpus/cpu@')
               and k.count('/')==2 and x.get('enable-method')==b'psci\0')
    require(cpu==AFFINITY and nodes['/soc/psci']['method']==b'smc\0' and
            nodes['/soc/psci']['compatible']==b'arm,psci-1.0\0','different PSCI conduit or cores')
    pe,layout,size=subject(board/'Assets/survey.efi')
    require(read_bounded(board/'Assets/survey-data.bin',1024)==META and
            read_bounded(board/'Diagnostic/Diagnostic.c',20000)==read_bounded(PROGRAM,20000),'staged source mismatch')
    token=sha(META+read_bounded(PROGRAM,20000))[:16].upper()
    usb=json.loads(read_bounded(board/'usb-log.json',1024))
    require(usb==dict(format='AC6LOG1',id=token,serial='AC6L'+token,limit=16384,timeout_seconds=40),'wrong survey USB configuration')
    details=json.loads(read_bounded(board/'stage1-layout.json',256<<10))
    require(details.get('firmware_survey') and not any(details[k] for k in ('ram_alloc_probe','ram_map_probe','high_ram_launch',
            'ram_root_boot','touch_state_probe','framebuffer_probe','starts_child')) and
            details['no_storage_bds_variable_drivers'] and details['no_vendor_binaries'],'incorrect diagnostic profile')
    baseline=BASE/'allocation6-allocsafe'
    prev=json.loads(read_bounded(baseline/'manifest.json',32768))
    old=read_bounded(OLD_FV/'SILICIUM_UEFI.fd',4<<20)
    require(sha(old)==prev['sha256']['fd']==REFERENCE_FD and prev['geometry']==details['allocation_geometry'],'different safe reference geometry')
    shim=read_bounded(out/'ace6-fw-survey-packaging/BootShim.bin',4096)
    require(sha(shim)==prev['sha256']['shim']=='4d4d174ba39a0ac7ba413c3d998b09650ea6d805df08e9fa9572d62e79f723e7','boot shim differs from the tested standalone image')
    entry=load_module(REFERENCE/'package-stage1.py').verify(data,shim,fd,dtb)
    size_z=struct.unpack_from('<I',data,8)[0]
    gz=zlib.decompressobj(31)
    plain=gz.decompress(data[4096:4096+size_z],len(shim)+len(fd)+1)
    require(plain==shim+fd and gz.eof and gz.unused_data==dtb,'unexpected tail or boot container')
    v=load_module(REFERENCE/'verify-stage1-dispatch.py')
    dispatch=v.verify(fd,early_loader=pe,early_payload=META)
    sec,inner=unpack(v,fd);old_sec,old_inner=unpack(v,old)
    # Compare the entire original SEC and every unchanged FFS, with its
    # dependencies, data, unwind metadata and executable bytes.
    off=old.index(UUID(CONTAINER).bytes_le)
    require(fd.index(UUID(CONTAINER).bytes_le)==off and fd[:off]==old[:off] and
            sec==old_sec and set(old_inner)<=set(inner) and
            all(inner[k]==old_inner[k] for k in old_inner if k!=v.DIAG),
            'original boot infrastructure differs from returned hardware image')
    diag=v.only_section(inner[v.DIAG][1],0x10)
    require(all(x in diag for x in (b'PLQ110 firmware survey v2',b'VM SOURCE stage=',b'VM INPUT loaded=',b'VM SCOPE xnu=0',
            b'PLQ110 VMSURVEY RESULT %a',b'getvar:ace6-log',b'FAILread-only diagnostic',usb['serial'].encode())) and
            not any(x in diag for x in (b'ACE6WIN1',b'ACE6TGT1',b'ADD HIGH=',b'ACE6 HIGH-RAM ALLOCATION PASS',b'XNULDRST')),
            'incorrect diagnostic executable')
    return dict(kind='firmware-survey',token=token,serial=usb['serial'],image=IMAGE,sha256=sha(data),
                fd_sha256=sha(fd),driver_sha256=sha(diag),board_sha256=FDT,subject_sha256=sha(pe),
                image_memory_bytes=size,subject_entry_returns_unsupported=True,
                original_dispatch_modules_match=True,contains_xnu=False,starts_child=False,
                writes_storage=False,cp20_authorized=False,dispatch=dispatch,container=entry)


def assemble(fv,out):
    """Use the returned image's original FFS files, changing just the driver and its inputs."""
    old=read_bounded(OLD_FV/'SILICIUM_UEFI.fd',4<<20)
    require(sha(old)==REFERENCE_FD,'wrong reference FD')
    work=out/'reference-assembly';work.mkdir(mode=0o700)
    v=load_module(REFERENCE/'verify-stage1-dispatch.py')
    fresh={str(x).upper() for x in (v.DIAG,v.EARLY_LOADER,v.EARLY_PAYLOAD)}
    tools=host.SOURCE/'bin'
    def execute(name,*args):
        subprocess.run([str(tools/name),*map(str,args)],cwd=work,check=True)
    def inf(name,outer=False):
        lines=read_bounded(fv/(name+'.inf'),8192).decode('ascii').splitlines()
        count=0
        for n,line in enumerate(lines):
            if not line.startswith('EFI_FILE_NAME = '):continue
            source=Path(line.partition(' = ')[2])
            rel=source.relative_to(fv)
            require(len(rel.parts)==3 and rel.parts[0]=='Ffs','unexpected FFS input')
            guid=rel.parts[1][:36].upper()
            if outer and guid==CONTAINER:
                dst=work/'container.ffs'
            else:
                src=source if guid in fresh else OLD_FV/rel
                dst=work/(guid+'.ffs')
                if outer and guid==str(v.SEC).upper():
                    # The original FV contains the stripped, already rebased SEC.
                    # Convert its one FFS state byte back to standalone polarity.
                    sec=v.files(old)[v.SEC][1]
                    at=(struct.unpack_from('<H',old,48)[0]+7)&~7
                    h=bytearray(old[at:at+24])
                    require(h[:16]==v.SEC.bytes_le and h[23]==0xf8 and
                            old[at+24:at+24+len(sec)]==sec,'original SEC position')
                    h[23]^=255
                    blob=bytes(h)+sec
                else:blob=read_bounded(src,2<<20)
                with dst.open('xb') as f:f.write(blob)
            lines[n]='EFI_FILE_NAME = '+str(dst);count+=1
        require(count==(2 if outer else 8),'different dispatch input count')
        path=work/(name+'.inf');path.write_text('\n'.join(lines)+'\n');return path
    execute('GenFv','-i',inf('FVMAIN'),'-o','inner.fv')
    execute('GenSec','-s','EFI_SECTION_FIRMWARE_VOLUME_IMAGE','-o','fv.sec','inner.fv')
    execute('GenSec','--sectionalign','8','-o','aligned.sec','fv.sec')
    execute('LzmaCompress','-e','-o','inner.lzma','aligned.sec')
    execute('GenSec','-s','EFI_SECTION_GUID_DEFINED','-g',str(v.LZMA),'-r','PROCESSING_REQUIRED',
            '-o','compressed.sec','inner.lzma')
    execute('GenFfs','-t','EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE','-g',CONTAINER,'-o','container.ffs','-i','compressed.sec')
    execute('GenFv','-i',inf('FVMAIN_COMPACT',True),'-F','FALSE','-o','outer.fv')
    new=read_bounded(work/'outer.fv',4<<20)
    # GenFv with rebase disabled leaves the AArch64 reset branch unset.
    # Retain the entire returned volume through SEC, including reset vector,
    # original FV alignment and checksum. Only the compressed FFS is new.
    c=UUID(CONTAINER).bytes_le
    at=old.index(c); hdr=struct.unpack_from('<H',old,48)[0]
    require(hdr==72 and len(old)==len(new)==4<<20 and new.index(c)==at and
            old[hdr:at]==new[hdr:at] and old[16:44]==new[16:44] and
            v.files(old)[v.SEC]==v.files(new)[v.SEC],'outer shell mismatch')
    (work/'SILICIUM_UEFI.fd').write_bytes(old[:at]+new[at:])


if __name__=='__main__':
    os.umask(0o077)
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action',choices=['build','inspect'])
    cli.add_argument('--tag',required=True)
    cli.add_argument('--subject',type=Path)
    args=cli.parse_args()
    if args.action=='build':build(args.tag,args.subject)
    else:print(json.dumps(inspect(args.tag),indent=2))
