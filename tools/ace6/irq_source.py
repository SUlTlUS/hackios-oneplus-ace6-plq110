"""Look up a physical GIC INTID in the captured PLQ110 firmware tree. No device or network API."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct

from hardware import parse_fdt, read_bounded, regs

CAPTURE_SHA='64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3'
DEFAULT=Path(__file__).resolve().parents[2]/'out/ace6/private/runtime.dtb'
GIC='/soc/interrupt-controller@16000000'

def require(ok,msg):
    if not ok:raise ValueError(msg)

def cells(data):
    require(len(data)%4==0 and len(data)<=1<<18,'invalid interrupt cell array')
    return tuple(v for v, in struct.iter_unpack('>I',data))

def words(data):
    if not data:return ()
    require(data.endswith(b'\0'),'invalid DT string list')
    return tuple(s.decode('ascii') for s in data[:-1].split(b'\0'))

def number(props,name):
    require(name in props and len(props[name])==4,'missing or malformed '+name)
    return int.from_bytes(props[name],'big')

def parent(path):
    return path.rsplit('/',1)[0] if path else None

def decode_gic(args):
    """The extra fourth GIC cell, when present, is a PPI affinity phandle."""
    if len(args) not in (3,4):return None
    t,n,flags=args[:3]
    for code,kind,base,size in ((0,'SPI',32,988),(1,'PPI',16,16),(2,'ESPI',4096,1024),(3,'EPPI',1056,64)):
        if t==code and n<size:return (kind,base+n,flags)
    return None

class Tree:
    def __init__(self,nodes,gic):
        self.nodes=nodes;self.gic=gic;self.handles={};self.unresolved=[]
        for p,v in nodes.items():
            hs=[number(v,k) for k in ('phandle','linux,phandle') if k in v]
            if hs:
                ref=hs[0];require(ref not in (0,0xffffffff) and all(x==ref for x in hs) and ref not in self.handles,
                                  'invalid or duplicated phandle');self.handles[ref]=p
        require(gic in nodes and b'arm,gic-v3' in nodes[gic].get('compatible',b'').split(b'\0') and
                'interrupt-controller' in nodes[gic] and self.width(gic) in (3,4),'invalid GIC domain')

    def width(self,p):
        n=number(self.nodes[p],'#interrupt-cells');require(0<n<=16,'invalid #interrupt-cells');return n

    def reference(self,ref):
        require(ref in self.handles,'unresolved interrupt phandle');return self.handles[ref]

    def provider(self,p):
        seen=set()
        while p is not None:
            require(p not in seen,'cyclic interrupt-parent');seen.add(p);v=self.nodes[p]
            p=self.reference(number(v,'interrupt-parent')) if 'interrupt-parent' in v else parent(p)
            if p is not None and '#interrupt-cells' in self.nodes[p]:return p
        raise ValueError('no interrupt parent')

    def specs(self,p):
        v=self.nodes[p]
        if 'interrupts-extended' in v:
            # Each tuple uses the referenced controller's own width. A zero
            # phandle is an empty entry and still occupies an interrupt-name index.
            a=cells(v['interrupts-extended']);i=index=0;out=[]
            while i<len(a):
                ref=a[i];i+=1
                if ref:
                    who=self.reference(ref);n=self.width(who)
                    require(i+n<=len(a),'short interrupts-extended entry')
                    out.append((index,who,a[i:i+n],'interrupts-extended'));i+=n
                index+=1
            return out
        if 'interrupts' not in v:return []
        who=self.provider(p);n=self.width(who);a=cells(v['interrupts'])
        require(len(a)%n==0,'short interrupts entry')
        return [(i//n,who,a[i:i+n],'interrupts') for i in range(0,len(a),n)]

    def declared_available(self,p):
        while p is not None:
            status=words(self.nodes[p].get('status',b'okay\0'))
            if status not in (('okay',),('ok',)):return False
            p=parent(p)
        return True

    def gated_path(self,dev,who,spec):
        """Match an explicit interrupt-map and mask. Never guess a cascade or vendor translation."""
        chain=[];addr=None;seen=set()
        while who!=self.gic:
            v=self.nodes[who]
            if 'interrupt-map' not in v:return None
            require(who not in seen,'cyclic interrupt-map');seen.add(who)
            require('interrupt-map-pass-thru' not in v,'unsupported interrupt-map-pass-thru')
            ac=number(v,'#address-cells')
            require(ac<=4 and len(spec)==self.width(who),'invalid interrupt-map key')
            if addr is None:
                child=cells(self.nodes[dev].get('reg',b''))
                require(len(child)>=ac,'missing interrupt-map child address');addr=child[:ac]
            require(len(addr)==ac,'wrong remapped child address')
            key=tuple(addr)+tuple(spec);raw=cells(v['interrupt-map']);mask=cells(v['interrupt-map-mask']) if 'interrupt-map-mask' in v else (0xffffffff,)*len(key)
            require(len(mask)==len(key),'invalid interrupt-map mask')
            i=0;matches=[]
            while i<len(raw):
                require(i+len(key)<len(raw),'short interrupt-map child')
                given=raw[i:i+len(key)];i+=len(key);up=self.reference(raw[i]);i+=1;pr=self.nodes[up]
                pac=number(pr,'#address-cells') if '#address-cells' in pr else 0
                n=self.width(up);require(pac<=4 and i+pac+n<=len(raw),'short interrupt-map parent')
                if all((a&m)==(b&m) for a,b,m in zip(given,key,mask)):
                    matches.append((up,raw[i:i+pac],raw[i+pac:i+pac+n]))
                i+=pac+n
            require(len(matches)==1,'missing or ambiguous interrupt-map row')
            chain.append(who);who,addr,spec=matches[0]
        return (tuple(spec),chain)

    def inventory(self):
        rows=[];problems=Counter();others=Counter();uses=Counter();self.unresolved=[]
        def note(path,why):
            problems[why]+=1;self.unresolved.append(dict(path=path or '/',problem=why))
        for p,v in self.nodes.items():
            if not ('interrupts' in v or 'interrupts-extended' in v):continue
            try:specs=self.specs(p);names=words(v.get('interrupt-names',b''))
            except (ValueError,UnicodeError) as ex:note(p,str(ex));continue
            for i,who,spec,origin in specs:
                uses[who]+=1
                try:
                    final=self.gated_path(p,who,spec)
                    if final is None:others[who]+=1;continue
                    resolved,chain=final;line=decode_gic(resolved)
                    if line is None:note(p,'untranslated GIC specifier');continue
                    kind,intid,flags=line;rows.append(dict(path=p or '/',interrupt_name=names[i] if i<len(names) else None,
                        index=i,property=origin,controller=who,interrupt_map_chain=chain,kind=kind,intid=intid,
                        gic_relative_number=resolved[1],flags=hex(flags),available_in_tree=self.declared_available(p),
                        is_interrupt_controller='interrupt-controller' in v))
                except (ValueError,UnicodeError) as ex:note(p,str(ex))
        for row in rows:row['child_declarations_in_its_own_domain']=uses[row['path']] if row['is_interrupt_controller'] else 0
        return rows,dict(sorted(problems.items())),dict(sorted(others.items()))

def query(nodes,intid,gic=GIC):
    require(32<=intid<=1019 or 4096<=intid<=5119,'expected physical SPI 32..1019 or ESPI 4096..5119')
    tree=Tree(nodes,gic);rows,problems,others=tree.inventory()
    kind='SPI' if intid<4096 else 'ESPI';base=32 if kind=='SPI' else 4096
    return dict(intid=intid,kind=kind,gic_dt_number=intid-base,
                gic_register_bank=(intid if kind=='SPI' else intid-4096)//32,register_bit=intid%32,
                gic=gic,gic_interrupt_cells=tree.width(gic),matches=[r for r in rows if r['intid']==intid],
                unresolved=problems,unresolved_nodes=tree.unresolved,other_domain_specifiers=sum(others.values()),
                interrupt_map_nodes=sum('interrupt-map' in v for v in nodes.values()),
                coverage='Static interrupt declarations only. Non-GIC child domains, vendor wiring and MSI allocations do not imply a physical SPI source.',
                evidence='No Linux virq, runtime enable, pending state, affinity, handler, owner or exclusivity is established.')

def captured(intid,path=DEFAULT):
    d=read_bounded(Path(path),4<<20);require(sha256(d).hexdigest()==CAPTURE_SHA,'different captured PLQ110 FDT')
    ns,_=parse_fdt(d);require(regs(ns,GIC)==[(0x16000000,0x10000),(0x16080000,0x200000)] and
                      number(ns[GIC],'#interrupt-cells')==3,'different physical GIC')
    result=query(ns,intid);result['capture_sha256']=CAPTURE_SHA;return result

def intid_arg(s):
    return int(s,16 if s.lower().startswith('0x') else 10)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('intid',type=intid_arg,help='decimal display ID or a 0x-prefixed architectural INTID')
    p.add_argument('--dtb',type=Path,default=DEFAULT,help='exact previously captured PLQ110 FDT')
    a=p.parse_args();print(json.dumps(captured(a.intid,a.dtb),indent=2))
