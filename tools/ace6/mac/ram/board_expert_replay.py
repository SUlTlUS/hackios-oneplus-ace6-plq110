"""Run the actual isolated PLQ110 platform selector against a bounded Apple tree on a host."""
from pathlib import Path
import struct
import sys

import board_expert as b
import userspace_evidence as e
from irq_replay import segments

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"local"))
import os_tree

KERNEL = e.BUILD/"board-expert-kt2_u0wz"/(b.NAME+".bin")
PIN = "94e79871b41b126c2f73594681de2033a5484c305bcf4ecee9d939944586f045"
TREE = e.BUILD/"rooted-cp20-lMF82VCj/os-board-final-UMV7CVka/pair/os-stage0.tree"
TREE_PIN = "ee362f07a85d160599584cad48c0afec528c63343b7c148b37ca7ad885926f0d"
CMD = b"debug=0x8 rd=md0 cpus=1 bootcpu=0 -v\0"

def read_tree(path=TREE):
    t=e.read(path,32768)
    e.require(e.sha(t)==TREE_PIN,"unreviewed paired board tree")
    return t

def change_tree(raw,case):
    root=os_tree.decode(raw)
    def child(node,name):
        return next(n for n in node[1] if n[0]["name"]==name.encode()+b'\0')
    ch=child(root,"chosen")
    cp=child(root,"cpus"); cpu=child(cp,"cpu0")
    mp=child(ch,"memory-map")
    if case=="wrong-model":root[0]["model"]=b"unknown board\0"
    if case=="other-compatible":root[0]["compatible"]=b"qcom,sun\0"
    if case=="extra-domain":root[1].append(({"name":b"unported-device\0"},[]))
    if case=="wrong-ram": ch[0]["dram-size"]=(1<<30).to_bytes(8,"little")
    if case=="missing-disk": del mp[0]["RAMDisk"]
    if case=="extra-disk":mp[0]["RAMDisk1"]=mp[0]["RAMDisk"]
    if case=="wrong-disk-size":mp[0]["RAMDisk"]=struct.pack("<QQ",0x905940000,8192)
    if case=="disk-unaligned":mp[0]["RAMDisk"]=struct.pack("<QQ",0x905940001,4<<20)
    if case=="extra-cpu":cp[1].append((dict(cpu[0],name=b"cpu1\0"),[]))
    if case=="cpu-state":cpu[0]["state"]=b"off\0"
    if case=="cpu-id":cpu[0]["cpu-id"]=(1).to_bytes(4,"little")
    return os_tree.encode(root)

CASES=("valid","wrong-model","other-compatible","extra-domain","wrong-ram","missing-disk","extra-disk",
       "wrong-disk-size","disk-unaligned","extra-cpu","cpu-state","cpu-id","wrong-args","bad-token",
       "live-efi","bad-slide","cpu-count","boot-processor","wrong-dt-translation")

def run(m,raw,case):
    import unicorn as u
    from unicorn import arm64_const as a
    e.require(u.__version__=='2.1.4' and case in CASES and e.sha(m.data)==PIN,"wrong board replay inputs")
    original=os_tree.decode(raw)
    target=next(c for c in original[1] if c[0]['name']==b'chosen\0')
    mem=next(c for c in target[1] if c[0]['name']==b'memory-map\0')[0]
    disk,sz=struct.unpack('<QQ',mem['RAMDisk'])
    e.require((disk,sz)==(0x905940000,4<<20),"unbound host root geometry")
    typed_pa=disk+sz
    tree_va=0xfffffff004000000+typed_pa-0x900000000
    tree=change_tree(raw,case)
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    c.ctl_set_cpu_model(a.UC_CPU_ARM64_MAX);c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    seg=list(segments(m))
    for va,n,off,fs in seg:
        c.mem_map(va,n)
        if fs:c.mem_write(va,m.data[off:off+fs])
    for va,n in [(tree_va,0x4000),(0x410000,0x10000),(0x510000,0x4000)]:c.mem_map(va,n)
    c.mem_write(tree_va,tree)
    stop=0x517000
    regs=[getattr(a,'UC_ARM64_REG_X'+str(i)) for i in range(31)]
    def put(loc,x,fmt='Q'):
        c.mem_write(loc,struct.pack('<'+fmt,x))
    # Unit inputs after earlier platform/CPU initialization. The selector itself
    # reads the actual PE_boot_args, ml_get_cpu_count and boot CPU functions.
    bootargs=0x510000;topocpu=0x512000
    pe=e.sym(m,'_PE_state')
    put(pe+0xa0,bootargs); c.mem_write(bootargs+0x6c,(b'rd=md1\0' if case=='wrong-args' else CMD))
    def adrp(word,pc):
        disp=(word>>29&3)|((word>>5&0x7ffff)<<2)
        if disp&(1<<20):disp-=1<<21
        return (pc&~4095)+(disp<<12)
    f,code=m.body('_ml_get_cpu_count');x,y,z=struct.unpack('<3I',code)
    e.require(x&0x9f00001f==0x90000008 and y&0xffc003ff==0xb9400100,'different cached count layout')
    put(adrp(x,f)+4*(y>>10&4095),2 if case=='cpu-count' else 1,'I')
    f,code=m.body('_ml_get_boot_cpu_number');x,y,z,r=struct.unpack('<4I',code)
    e.require(x&0x9f00001f==0x90000008 and y&0xffc003ff==0xf9400108 and z==0xb9400100,'different boot CPU layout')
    put(adrp(x,f)+8*(y>>10&4095),topocpu);put(topocpu,1 if case=='boot-processor' else 0,'I')
    s=e.sym(m,'_loader_stub_slot'); put(s+8,0x1000 if case=='live-efi' else 0)
    put(s+16,0 if case=='bad-token' else 0x3153424536514c50); put(s+24,0 if case=='bad-slide' else 0x18fc000000)
    named=(b.GATE,'__ZL16board_root_nodesPK13OpaqueDTEntry','__ZL17board_single_diskPK13OpaqueDTEntryPy',
           '__ZL14board_propertyPK13OpaqueDTEntryPKcPKvm','_PE_boot_args','_ml_get_cpu_count','_ml_get_boot_cpu_number',
           '_SecureDTInit','_SecureDTLookupEntry','_SecureDTGetProperty','_SecureDTGetPropertyInternal',
           '_SecureDTInitEntryIterator','_SecureDTIterateEntries','_SecureDTInitPropertyIterator','_SecureDTIterateProperties',
           '_skipProperties','_skipTree','_memcmp','_strcmp','_strncmp','_strlen','_ml_vtophys','_kvtophys','_mmu_kvtop')
    intervals=[(addr,addr+len(buf)) for addr,buf in (m.body(n) for n in named)]
    permitted_writes=[(0x410000,0x420000)]+[(e.sym(m,n),e.sym(m,n)+z) for n,z in
                      (('_DTRootNode',8),('_DTEnd',8),('_DTSize',8),('_DTInitialized',4))]
    def write(uc,k,addr,n,v,_):
        e.require(any(lo<=addr and addr+n<=hi for lo,hi in permitted_writes),'unexpected model write '+hex(addr))
    def block(uc,pc,n,_):
        e.require(any(lo<=pc<hi for lo,hi in intervals),'unexpected block '+hex(pc))
    c.hook_add(u.UC_HOOK_BLOCK,block);c.hook_add(u.UC_HOOK_MEM_WRITE,write)
    at,words=m.body('_mmu_kvtop')
    e.require(struct.unpack_from('<I',words,8)[0]==0xd5087800 and struct.unpack_from('<I',words,16)[0]==0xd5387401,
              'unknown supervisor read translation')
    translations=[]
    def arch(uc,pc,n,_):
        if pc==at+8:
            va=uc.reg_read(regs[0]);e.require(va==tree_va,'translation requested outside tree')
            translations.append(va);uc.reg_write(a.UC_ARM64_REG_PC,pc+4)
        elif pc==at+16:
            e.require(translations==[tree_va],'unexpected PAR_EL1 read')
            pa=typed_pa+(0x4000 if case=='wrong-dt-translation' else 0)
            uc.reg_write(regs[1],pa);uc.reg_write(a.UC_ARM64_REG_PC,pc+4)
    for pc in (at+8,at+16):c.hook_add(u.UC_HOOK_CODE,arch,begin=pc,end=pc)
    c.reg_write(a.UC_ARM64_REG_PSTATE,0x3c5)
    def call(n,args):
        c.reg_write(a.UC_ARM64_REG_SP,0x41fff0);c.reg_write(regs[30],stop)
        for i,v in enumerate(args):c.reg_write(regs[i],v)
        c.emu_start(e.sym(m,n),stop,count=300000)
        e.require(c.reg_read(a.UC_ARM64_REG_PC)==stop,'bound hit before return')
        return c.reg_read(regs[0])
    call('_SecureDTInit',[tree_va,len(tree)])
    actual=call(b.GATE,[])
    e.require(actual==int(case=='valid'),case+': wrong native board selection '+str(actual))
    return dict(accepted=bool(actual),typed_tree_translation_queries=len(translations),
                device_access=False,hardware_boot=False)

def suite(m,raw):
    return {k:run(m,raw,k) for k in CASES}

if __name__=='__main__':
    import argparse,json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=KERNEL)
    p.add_argument('--tree',type=Path,default=TREE);p.add_argument('--tree-sha256',default=TREE_PIN)
    a=p.parse_args()
    t=e.read(a.tree,32768)
    e.require(e.sha(t)==a.tree_sha256,'wrong supplied tree')
    print(json.dumps(dict(kernel_sha256=PIN,tree_sha256=e.sha(t),cases=suite(b.MachO(a.kernel),t),
          basis='native selector, SecureDT and string functions plus explicit only-tree AT/CPU/boot inputs'),indent=2))
