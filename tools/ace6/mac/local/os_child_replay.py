"""Run a fixed PLQ110 child PE from efi_main to the first kernel instruction on the host.

Only EFI services, PSCI queries and privileged CPU state are modelled. The exit
trace can write its fixed tile in simulated RAM. No device interface is used.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path
import pefile
import unicorn as uc
from unicorn import arm64_const as ar

from hardware import read_bounded
from layout import require

PE_BASE = 0xc5c00000
SCR = 0xbe400000
CODE = SCR + 0x20000
PAYLOAD = 0xc0000000
HIGH = 0x900000000
ERR = 1 << 63
STAMP = 0x3153424536514c50
PINS = {
    "b7a60f009a8870aa5783ec61412ccf95d47aada8c6592a4fc4ad96e430730d85": "8a3a2e43c16796282baa52c198836dbe2262c8e55563e9e4ca39735502071c5a",
    "7a462aa55c930e0cb0a03b8d515216f9a0553cfccaab9eacf139079a55a308c6": "86526052785c26adf9ddc53b11082ae19582091faf4c455aae49c5410086223b",
    "0e637c566d40bcc79a6147b542dfe2b8ef2c94f15955040691623530e4550ac4": "ee362f07a85d160599584cad48c0afec528c63343b7c148b37ca7ad885926f0d",
}
XNUP = "86e9b1b149caf0845e9415bcb362d1a29310e01e0fb9da888b260b8558c60e9c"
KPIN = "0386362aa542604451416cc354d35d27a0c22febda524156757edd1f6aa0ee2a"
BOARD_CHILD="0e637c566d40bcc79a6147b542dfe2b8ef2c94f15955040691623530e4550ac4"
BOARD_XNUP="316e25f4879d013f8d51ead3815317469412ea3c9601066eb3d687ef26eb8428"
BOARD_KERN="94e79871b41b126c2f73594681de2033a5484c305bcf4ecee9d939944586f045"
TRACE_CHILD="75b7bdf6b03673deb41d6aa0047311efa2abfd3056bcad01ec89103f0115f3b7"
TRACE_BASE="9dfc9ba1b8684db4aee327ca51cd9b2dae7f43881b8a38c32635bdf331044ea9"
TRACE_XNUP="916371b40e0d8c034c67ba9ab72f558dcef1a05ef5acb0081e141723052b6c73"
TRACE_KERN="4b176aeb09b8188caccf72905f8ac8064f508ade80d6007b4fc0ac052af76592"
TRACE_TREE="d909031197da347ab41c8fa1a4f1013cf90698a0ab03641d61cbec490f51005c"
PINS.update({TRACE_CHILD:TRACE_TREE,TRACE_BASE:TRACE_TREE})
FB=0xfc800000
CASES=('handoff','bad-owner','bad-root','stale-key','partial','bad-final-owner','denied-display')
EFI_METHODS = ((0x98,"handle"),(0x140,"locate"),(0x38,"map"),(0xe8,"exit"))
HW = dict(CPACR_EL1=0x300000,ICC_SRE_EL1=7,ID_AA64MMFR0_EL1=0,MIDR_EL1=0x514f0014,
          MPIDR_EL1=0x80000000,CURRENTEL=4,DAIF=0x2c0,CTR_EL0=0x40004,PAR_EL1=0x818000,SCTLR_EL1=0x1005)
hashdata = lambda data: hashlib.sha256(data).hexdigest()

def inputs(folder):
    meta=json.loads(read_bounded(folder/'profile.json',8192))
    image=read_bounded(folder/'os-stage0.efi',256<<10)
    tree=read_bounded(folder/'os-stage0.tree',65536)
    carrier=read_bounded(folder/'os-stage0.xnup',26<<20)
    progress=meta['efi_sha256'] in (TRACE_BASE,TRACE_CHILD)
    cp,kp=(TRACE_XNUP,TRACE_KERN) if progress else (BOARD_XNUP,BOARD_KERN) if meta['efi_sha256']==BOARD_CHILD else (XNUP,KPIN)
    require(hashdata(image)==meta['efi_sha256'] and PINS.get(meta['efi_sha256'])==hashdata(tree)==meta['tree_sha256']
            and meta['abi']==5 and meta['selector']==0x31534f36 and meta['carrier_sha256']==hashdata(carrier)==cp
            and meta['kernel_sha256']==kp, 'unreviewed normal OS pair')
    g={k:int(v,16) for k,v in meta['geometry'].items()}
    require((g['root'],g['dt'],g['ba'],g['top'],g['entry'],g['slot'])==
            (0x905940000,0x905d40000,0x905d50000,0x905d54000,
             0x9035454a8 if progress else 0x9035444a8,0x9035467f0 if progress else 0x9035457f0),'unknown test geometry')
    return meta,g,image,tree,carrier

def run(folder,case='handoff',at_entry=None):
    require(case in CASES,'unknown child case')
    meta,g,image,tree,carrier=inputs(folder)
    trace=meta['efi_sha256']==TRACE_CHILD
    require(trace or case not in ('bad-final-owner','denied-display'),'case needs the exit-trace child')
    pe=pefile.PE(data=image)
    require(pe.FILE_HEADER.Machine==0xaa64 and pe.OPTIONAL_HEADER.ImageBase==0 and
            pe.OPTIONAL_HEADER.AddressOfEntryPoint==0x2140,'different executable')
    emu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    emu.mem_map(PE_BASE,pe.OPTIONAL_HEADER.SizeOfImage)
    for s in pe.sections: emu.mem_write(PE_BASE+s.VirtualAddress,s.get_data())
    emu.mem_map(SCR,0x30000); emu.mem_map(PAYLOAD,64<<20);emu.mem_map(HIGH,g['top']-HIGH)
    marks=[];pixelwrites=[0];ticks=[0x67890000]
    if trace:
        low=(FB+48*5088+944*4)&~4095
        high=(FB+87*5088+(944+128)*4+4095)&~4095
        emu.mem_map(low,high-low)
        def pixel(u,kind,va,n,value,_):
            row,x=divmod(va-FB,5088)
            require(48<=row<88 and 944*4<=x and x+n<=(944+128)*4,'exit trace pixel out of bounds')
            pixelwrites[0]+=1
        emu.hook_add(uc.UC_HOOK_MEM_WRITE,pixel,begin=low,end=high-1)
    emu.mem_write(PAYLOAD,carrier)
    if case=='bad-root':
        n=PAYLOAD+meta['offsets']['ramdisk']+9216
        emu.mem_write(n,bytes([emu.mem_read(n,1)[0]^1]))
    def wr(addr,val,n=8):emu.mem_write(addr,val.to_bytes(n,'little'))
    def rd(addr,n=8):return int.from_bytes(emu.mem_read(addr,n),'little')
    def rnum(name):return getattr(ar,'UC_ARM64_REG_'+name.upper())
    def r(name):return emu.reg_read(rnum(name))
    def w(name,x):emu.reg_write(rnum(name),x)
    def hook(addr,fn):
        def cb(u,a,n,data):fn()
        emu.hook_add(uc.UC_HOOK_CODE,cb,begin=addr,end=addr)
    def resume():w('pc',r('pc')+4)
    def service(result):w('x0',result);w('pc',r('lr'))
    reads=[];calls=[];notes=bytearray();key=0;exits=0;released=False;reset=False;arrived=False
    st,bs,loaded,opts,gop,mode,info=[SCR+i*0x1000 for i in range(1,8)]
    dummy=SCR+0x9000;last=CODE+0x100;note=CODE+0x200
    wr(st+96,bs); wr(loaded+48,64,4);wr(loaded+56,opts)
    emu.mem_write(opts,struct.pack('<QII6Q',int.from_bytes(b'A6OSLD05','little'),5,64,
                  PAYLOAD,len(carrier),64<<20,0x31534f36,note,0))
    wr(gop+24,mode);wr(mode+8,info);wr(mode+16,36);wr(mode+24,0xfc800000);wr(mode+32,14246400)
    emu.mem_write(info,struct.pack('<9I',0,1272,2800,1,0,0,0,0,1272))
    desc=[(PE_BASE,pe.OPTIONAL_HEADER.SizeOfImage,1),(SCR,0x30000,3),(PAYLOAD,64<<20,2),(HIGH,6<<30,2)]
    if case=='bad-owner': desc[2]=(PAYLOAD,64<<20,7)
    table=b''.join(struct.pack('<II4Q',kind,0,a,0,size//4096,8)+bytes(8) for a,size,kind in desc)
    def firmware(name):
        nonlocal key,exits,released
        require(not released,'firmware service used after exit')
        calls.append(name)
        if name=='handle':
            require(r('x0')==dummy and bytes(emu.mem_read(r('x1'),16))==bytes.fromhex('a1311b5b6295d2118e3f00a0c969723b'),'wrong loaded image request')
            wr(r('x2'),loaded)
        elif name=='locate':
            require(r('x1')==0 and bytes(emu.mem_read(r('x0'),16))==bytes.fromhex('dea94290dc23384a96fb7aded080516a'),'wrong GOP request')
            wr(r('x2'),gop)
        elif name=='map':
            require(rd(r('x0'))>=len(table),'map buffer too small')
            buf=bytearray(table)
            if case=='bad-final-owner' and calls.count('map')==3:
                struct.pack_into('<I',buf,2*48,7)
            key+=1;wr(r('x0'),len(buf));emu.mem_write(r('x1'),bytes(buf))
            wr(r('x2'),key);wr(r('x3'),48);wr(r('x4'),1,4)
        elif name=='exit':
            require(r('x0')==dummy and r('x1')==key,'wrong handoff request')
            exits+=1
            if case=='stale-key' and exits==1:return service(ERR+2)
            if case=='partial':return service(ERR+3)
            released=True
        service(0)
    for i,(offset,name) in enumerate(EFI_METHODS):
        target=CODE+4*i;wr(bs+offset,target);hook(target,lambda name=name:firmware(name))
    def putc():
        require(not released and len(notes)<4096,'unexpected console use');notes.append(r('x0')&255);service(0)
    hook(note,putc)
    if trace:
        hook(PE_BASE+0x4f5c,lambda:marks.append((r('x0')&255,r('x1')&255,r('x2'))))
    hw=dict(HW)
    def instruction(op,args):
        nonlocal reset
        if op=='mrs':
            reg,kind=args;kind=kind.upper()
            if kind=='CNTVCT_EL0':ticks[0]+=19200000;value=ticks[0]
            elif kind=='CNTFRQ_EL0':value=19200000
            else:value=hw[kind]
            w(reg,value);reads.append(kind)
        elif op=='at':
            method,operand=args
            va=r(operand)
            if trace and low<=va<high:
                require(method=='s1e1w','unexpected pixel translation')
                hw['PAR_EL1']=1 if case=='denied-display' else 0xbb00000000000000|(va&~4095)
            else:
                require(method in ('s1e1r','s1e1w') and PE_BASE<=va<PE_BASE+pe.OPTIONAL_HEADER.SizeOfImage,'unknown CPU translation')
                hw['PAR_EL1']=va&~4095
        elif op=='msr':
            kind,value=args;kind=kind.upper()
            if kind=='DAIFSET':hw['DAIF']|=int(value[1:],0)<<6
            else:
                require(kind in ('PAR_EL1','SCTLR_EL1'),'unknown control write');hw[kind]=r(value)
        elif op=='smc':
            fid,x=r('x0'),r('x1')
            require(r('x2')==r('x3')==0,'unexpected PSCI arguments')
            if fid==0x84000000:w('x0',0x10001)
            elif fid==0x8400000a:
                require(x in (0x84000004,0x84000009),'unexpected PSCI feature');w('x0',0)
            elif fid==0x84000004:
                require(x in (0,0x100,0x200,0x300,0x400,0x500,0x10000,0x10100),'wrong affinity');w('x0',int(x!=0))
            elif fid==0x84000009:
                require(case=='partial' and exits==1,'unexpected reset');reset=True;emu.emu_stop();return
            else:raise ValueError('unexpected PSCI call')
        resume()
    lines=subprocess.check_output(['/usr/bin/xcrun','llvm-objdump','-d','--no-show-raw-insn',
              '--start-address=0x2140','--stop-address=0x6000',str(folder/'os-stage0.efi')],text=True)
    for line in lines.splitlines():
        m=re.match(r'^\s*([0-9a-f]+):\s+(mrs|msr|at|smc|hvc)\s+([^/]+)$',line)
        if m:
            a,op,args=m.groups();require(op!='hvc','unexpected PSCI method')
            hook(PE_BASE+int(a,16),lambda op=op,args=args:instruction(op,[x.strip() for x in args.split(',')]))
    def enter():
        nonlocal arrived
        require(released and r('x0')==g['ba'] and rd(g['slot']+16)==STAMP and hw['SCTLR_EL1']&0x1005==0,'incorrect jump')
        arrived=True;emu.emu_stop()
    hook(g['entry'],enter)
    w('sp',SCR+0x1fff0);w('lr',last);w('x0',dummy);w('x1',st)
    try:emu.emu_start(PE_BASE+pe.OPTIONAL_HEADER.AddressOfEntryPoint,last,timeout=75_000_000)
    except Exception as exc:
        raise ValueError(f'child model failed at pc={r("pc"):#x} after {calls}, console_bytes={len(notes)}') from exc
    if case in ('handoff','stale-key','denied-display'):
        require(arrived and exits==(2 if case=='stale-key' else 1) and hw['PAR_EL1']==HW['PAR_EL1'] and
                meta['public_run_id'].encode()+b' preparing ExitBootServices.' in notes,'failed to transfer to kernel')
        require(bytes(emu.mem_read(g['dt'],len(tree)))==tree and
                hashdata(emu.mem_read(g['root'],4<<20))==meta['root_sha256'] and
                rd(g['slot']+8)==0 and rd(g['slot']+24)==0x18fc000000,'transferred inputs changed')
        if at_entry is not None:at_entry(bytes(emu.mem_read(g['ba'],0x480)))
    elif case=='partial':
        require(reset and not released and not arrived and rd(g['slot']+16)==0,'partial shutdown escaped')
    else:
        require(r('pc')==last and r('x0')==ERR+2 and exits==0 and not arrived,'invalid input accepted')
    if trace:
        expected={'handoff':[16,17,18,48],'denied-display':[16,17,18,48],'stale-key':[16,17,18,17,18,48],
                  'bad-root':[],'bad-owner':[],'bad-final-owner':[16,17,0xa2],'partial':[16,17,18,0xb5]}[case]
        require([v[1] for v in marks]==expected and all(v[0]==1 for v in marks),'unexpected compiled trace sequence')
        require((pixelwrites[0]>0)==bool(expected and case!='denied-display'),'wrong trace framebuffer side effect')
    return dict(case=case,efi_sha256=meta['efi_sha256'],carrier_sha256=meta['carrier_sha256'],services=calls,
                actual_trace_stages=[v[1] for v in marks],model_pixel_writes=pixelwrites[0],
                cpu_reads=sorted(set(reads)),reached_kernel_entry=arrived,standard_reset_requested=reset,
                firmware_console_bytes=len(notes),physical_hardware=False,userspace_observed=False)

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('pair',type=Path)
    cli.add_argument('--case',choices=CASES,default='handoff')
    o=cli.parse_args();print(json.dumps(run(o.pair,o.case),indent=2))
