"""Statically inspect one compiled PLQ110 live GOP probe. Never runs the target image."""
import argparse,hashlib,json,re,subprocess,sys
from pathlib import Path

import pefile
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from hardware import read_bounded
from layout import require

ROOT=Path(__file__).resolve().parents[4]
HEADER=ROOT/'devices/ace6/os-live-probe.h'
SOURCE_SHA='964fd9c74c0dc693664aa0c89f289e096814cec30eb84a87e8785cb299bb22a4'
NAMES=('PlxLiveProbe','PlxMark','PlxlPages','PlxlPaint','PlxlPage')
def digest(b):return hashlib.sha256(b).hexdigest()
def review(pe_path,map_path):
    header=read_bounded(HEADER,16384);require(digest(header)==SOURCE_SHA,'different reviewed probe source')
    raw=read_bounded(pe_path,2<<20);m=read_bounded(map_path,1<<20).decode();pe=pefile.PE(data=raw)
    require(pe.FILE_HEADER.Machine==0xaa64 and pe.OPTIONAL_HEADER.ImageBase==0,'unknown PE machine/base')
    syms={v[1]:int(v[2],16) for line in m.splitlines() if (v:=line.split()) and len(v)>=4 and
          re.fullmatch(r'[0-9a-fA-F]{4}:[0-9a-fA-F]{8}',v[0]) and re.fullmatch('[0-9a-fA-F]{16}',v[2])}
    require(all(n in syms for n in NAMES),'missing real function in ARM64 linker map')
    wanted={'PlxLiveProbe':{'PlxlPages','PlxlPaint'},'PlxMark':{'PlxlPages','PlxlPaint'},
            'PlxlPages':{'PlxlPage'},'PlxlPaint':set(),'PlxlPage':set()}
    methods={}
    for n in NAMES:
        a=syms[n];sec=pe.get_section_by_rva(a);require(sec and sec.Characteristics&0x20000000,'helper outside executable section')
        end=min([sec.VirtualAddress+sec.Misc_VirtualSize]+[v for v in syms.values() if v>a])
        require(a<end<=a+4096,'unbounded symbol span')
        text=subprocess.check_output(['/usr/bin/xcrun','llvm-objdump','-d','--no-show-raw-insn',
                                     f'--start-address={a}',f'--stop-address={end}',str(pe_path)],text=True)
        instructions=[(int(q[1],16),q[2],q[3].strip()) for l in text.splitlines() if
                     (q:=re.match(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*)',l))]
        calls=[];indirect=[];sys=[];branches=[]
        for pc,op,arg in instructions:
            if op in ('bl','b'):
                aim=re.match(r'0x([0-9a-f]+)',arg)
                require(aim is not None,'unrecognized branch target')
                dst=int(aim[1],16)
                if op=='bl' or dst<a or dst>=end:
                    sy=[k for k in NAMES if syms[k]==dst]
                    require(len(sy)==1,'external call from '+n+' at '+hex(pc));calls.append(sy[0])
            if op in ('blr','br','blraa','blrab','braa','brab'):indirect.append(hex(pc))
            if op in ('mrs','msr','at','dc','dsb','isb','smc','hvc','wfe','wfi'):
                sys.append(op+' '+arg.split('//')[0].strip())
            if op in ('bl','blr','br'):branches.append(hex(pc))
        require(set(calls)==wanted[n] and len(indirect)==(2 if n=='PlxLiveProbe' else 0),'unexpected call graph in '+n)
        require(not any(t.startswith(('smc','hvc','wfe','wfi')) for t in sys),'unapproved monitor call or wait')
        methods[n]=dict(rva=hex(a),native_bytes=end-a,code_sha256=digest(pe.get_data(a,end-a)),
                        callees=sorted(set(calls)),indirect_sites=indirect,architectural_instructions=sys)
    arch=lambda n:[x.lower() for x in methods[n]['architectural_instructions']]
    require([v.split(',')[0] for v in arch('PlxlPage') if v.startswith('at ')]==['at s1e1r','at s1e1w'],'changed translations')
    require(sum(v.startswith('msr par_el1,') for v in arch('PlxlPages'))==1 and
            all(not t.lower().startswith('msr ') or t.lower().startswith('msr par_el1,')
                for val in methods.values() for t in val['architectural_instructions']),'unreviewed system register write')
    require(any(v.startswith('dc cvac,') for v in arch('PlxlPaint')) and 'dsb sy' in arch('PlxlPaint'),
            'no bounded-write clean to PoC and final barrier')
    return dict(pe_sha256=digest(raw),header_sha256=SOURCE_SHA,rect_xywh=[144,832,256,80],
               program='compiled ARM64 COFF disassembly only',methods=methods,target_executed=False,
               physical_pixel_readback_observed=False,device_access=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('pe',type=Path);p.add_argument('map',type=Path)
    args=p.parse_args();print(json.dumps(review(args.pe,args.map),indent=2))
