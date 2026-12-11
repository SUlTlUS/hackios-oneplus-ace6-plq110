"""Build an Apple-format hardware tree for the actual PLQ110, without vendor identity claims."""
import struct
from pathlib import Path
from hardware import read_bounded,parse_fdt
from layout import require
import rooted_loader as paired

OLD_TREE=paired.BASE/'mac-build/host-adt-ok-qqwm63bx/dt-root-0.bin'
OLD_SHA='9da3d4702fa95dc0d234144bb52127ced131a8d5258a4b5cd75a1b69b1990bec'
FDT_SHA='64dc0f24aaf181a6c9ec8a979755275534da49149315693dddb3b535139614d3'
WANT_NODES={'device-tree','chosen','memory-map','defaults','options','pram','cpus','cpu0','arm-io','gic'}


def decode(tree):
    at=0
    def node(depth):
        nonlocal at
        require(depth<12 and at+8<=len(tree),'truncated hardware tree')
        n,k=struct.unpack_from('<II',tree,at);at+=8
        require(1<=n<=128 and k<=32,'invalid node dimensions')
        props={}
        for i in range(n):
            require(at+36<=len(tree),'truncated property header')
            raw,length=struct.unpack_from('<32sI',tree,at);at+=36
            tag=raw.rstrip(b'\0').decode('ascii')
            require(tag and raw==tag.encode().ljust(32,b'\0') and tag not in props and at+length<=len(tree),'invalid property')
            props[tag]=tree[at:at+length];at+=(length+3)&~3
            require(at<=len(tree),'truncated property padding')
        require(next(iter(props))=='name' and props['name'].endswith(b'\0'),'missing node name')
        return props,[node(depth+1) for _ in range(k)]
    result=node(0);require(at==len(tree),'trailing hardware tree bytes');return result


def encode(root):
    out=bytearray()
    def node(item):
        p,k=item;out.extend(struct.pack('<II',len(p),len(k)))
        for name,data in p.items():
            require(len(name)<=31,'property name too long')
            out.extend(struct.pack('<32sI',name.encode(),len(data))+data+bytes(-len(data)%4))
        for c in k:node(c)
    node(root);return bytes(out)


def make(md0,run_id,seed,*,md1=None):
    require(len(run_id)==8 and any(run_id) and len(seed)==64 and any(seed),'missing independent run inputs')
    require(0x904000000<=md0<=0x908000000 and not (md0&0x3fff),'unexpected root placement')
    old=paired.checked(OLD_TREE,OLD_SHA,0x10000)
    fdt=paired.checked(paired.BASE/'private/runtime.dtb',FDT_SHA,4<<20)
    stock,_=parse_fdt(fdt)
    compat=stock['']['compatible']
    require(b'qcom,sun' in compat.split(b'\0') and len(compat)<=192,'different board SOC')
    def convert(node):
        p,children=node;name=p['name'].rstrip(b'\0').decode()
        require(name in WANT_NODES,'unexpected retained node')
        if name=='device-tree':
            p={'name':p['name'],'device_type':p['device_type'],'model':b'OnePlus Ace 6 PLQ110\0',
               'compatible':compat,'platform-name':b'sun\0','#address-cells':p['#address-cells'],
               '#size-cells':p['#size-cells']}
            children=[c for c in children if c[0]['name']!=b'product\0']
        elif name=='chosen':
            keep=('name','random-seed','dram-base','dram-size','display-scale','display-rotation','psci-method',
                  'psci-require-off','embedded-panic-log-size','nvram-bank-size','nvram-bank-count',
                  'nvram-current-bank','nvram-proxy-data')
            p={k:p[k] for k in keep}
            p['random-seed']=seed;p['plq110-run-id']=run_id
            require(p['psci-method']==b'smc\0' and int.from_bytes(p['dram-size'],'little')==6<<30,'wrong board boot parameters')
        elif name=='memory-map':
            require(set(p)=={'name','RAMDisk'},'unexpected disks')
            p={**p,'RAMDisk':struct.pack('<QQ',md0,4<<20)}
            if md1 is not None:
                from aux_kernel import layout
                x=layout(md0)
                require(md1==x['md1'],'unexpected auxiliary RAM disk placement')
                p['RAMDisk1']=struct.pack('<QQ',md1,x['md1_size'])
        return p,[convert(c) for c in children]
    root=convert(decode(old));raw=encode(root)
    require(len(raw)<=0x10000 and decode(raw)==root and raw.count(seed)==raw.count(run_id)==1,'ambiguous boot tree')
    return raw
