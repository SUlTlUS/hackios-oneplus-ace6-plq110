"""Read back the single-disk carrier and qualify the linked CPU/BSD path. No device use."""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import board_expert as b
import board_expert_replay as replay
import userspace_evidence as e

PAIR = e.BUILD/"rooted-cp20-lMF82VCj/os-board-final-UMV7CVka/pair"
TREE = "ee362f07a85d160599584cad48c0afec528c63343b7c148b37ca7ad885926f0d"
CARRIER = "316e25f4879d013f8d51ead3815317469412ea3c9601066eb3d687ef26eb8428"
EFI = "0e637c566d40bcc79a6147b542dfe2b8ef2c94f15955040691623530e4550ac4"

def super_call(m,symbol,offset,expected):
    va,code=m.body(symbol)
    p=va+offset
    x,y,z=struct.unpack_from('<3I',code,offset)
    e.require(x&0x9f00001f==0x90000008 and y&0xffc003ff==0x91000108 and z&0xffc003ff==0xf9400108,
              'changed class method address calculation')
    page=(x>>29&3)|((x>>5&0x7ffff)<<2)
    if page&(1<<20):page-=1<<21
    ptr=(p&~4095)+(page<<12)+((y>>10)&4095)+8*((z>>10)&4095)
    e.require(e.data_at(m,ptr,8)==struct.pack('<Q',e.sym(m,expected)) and
              struct.pack('<I',0xd63f0100) in code[offset+12:offset+28+4],
              'ordinary IOKit superclass no longer reached')
    return expected

def object_imports(path):
    e.require(0<path.stat().st_size<1<<20 and not path.is_symlink(),'invalid platform object')
    s=subprocess.check_output(['/usr/bin/xcrun','nm','-u',str(path)],text=True,timeout=10)
    names=[n.strip() for n in s.splitlines() if n.strip()]
    bad=re.compile(r'Mini[A-Z]|annibale|loader_return|ml_io_map|psci_smp|hv_wdt')
    e.require(not any(bad.search(n) for n in names),'former peripheral API retained in platform object')
    must=('_ml_processor_register','_ml_set_max_cpus','_processor_start','_plq110_os_reset_after_display')
    e.require(all(x in names for x in must),'missing real CPU lifecycle or owned reset')
    return dict(import_count=len(names),normal_cpu_imports=list(must),unported_imports=[])

def cpu_lifecycle(m, number, boot):
    """Run IOCPU's native virtual calls on one host RAM object with its actual vtable."""
    import unicorn as u
    from unicorn import arm64_const as a
    e.require(u.__version__=='2.1.4' and number in (0,1) and type(boot) is bool,'unexpected CPU test')
    methods=('__ZN13GenericARMCPU7initCPUEb','__ZN5IOCPU12getCPUNumberEv','__ZN5IOCPU11setCPUStateEj')
    cold=e.sym(m,methods[0]+'.cold.1')
    vt=e.sym(m,'__ZTV13GenericARMCPU')+16
    e.require(tuple(int.from_bytes(e.data_at(m,vt+k,8),'little') for k in (0x590,0x548)) ==
              tuple(e.sym(m,n) for n in methods[1:]),'nonstandard CPU vtable')
    c=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    c.ctl_set_tlb_mode(u.UC_TLB_VIRTUAL)
    spans=[m.body(n) for n in methods]
    obj,stack,end=0x210000,0x410000,0x510000
    pages={}
    def alloc(start,n,prot):
        for page in range(start&~4095,(start+n+4095)&~4095,4096):
            pages[page]=pages.get(page,0)|prot
    for v,raw in spans:alloc(v,len(raw),u.UC_PROT_READ|u.UC_PROT_EXEC)
    alloc(cold,4,u.UC_PROT_READ|u.UC_PROT_EXEC);alloc(vt,0x598,u.UC_PROT_READ)
    for addr in (obj,stack):alloc(addr,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for va,prot in pages.items():c.mem_map(va,4096,prot)
    for va,raw in spans:c.mem_write(va,raw)
    c.mem_write(vt,e.data_at(m,vt,0x598));c.mem_write(obj,struct.pack('<Q',vt))
    c.mem_write(obj+0x90,struct.pack('<II',number,0));c.reg_write(a.UC_ARM64_REG_SP,stack+4096)
    c.reg_write(a.UC_ARM64_REG_LR,end);c.reg_write(a.UC_ARM64_REG_X0,obj);c.reg_write(a.UC_ARM64_REG_X1,int(boot))
    writes=[]
    def ins(uc,pc,n,_):
        if pc==cold:uc.emu_stop();return
        e.require(any(lo<=pc<lo+len(raw) for lo,raw in spans),'CPU method left native functions')
    def mem(uc,kind,addr,n,v,_):
        if stack<=addr and addr+n<=stack+4096:return
        if kind==u.UC_MEM_WRITE:
            e.require((addr,n,v)==(obj+0x94,4,3),'unexpected CPU object or hardware write')
            writes.append(v);return
        e.require((addr,n) in ((obj,8),(obj+0x90,4),(vt+0x590,8),(vt+0x548,8)), 'unexpected CPU object read')
    c.hook_add(u.UC_HOOK_CODE,ins);c.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,mem)
    c.emu_start(spans[0][0],end,count=80)
    e.require(c.reg_read(a.UC_ARM64_REG_PC)==(end if number==0 else cold) and
              writes==([3] if number==0 else []),'unexpected CPU initialize/foreign selector result')
    return dict(cpu_number=number,first_boot=boot,actual_iocpu_state_store=writes,stopped_at_reject=number!=0,
                host_object_only=True,real_scheduler_executed=False)


def routes(m):
    expected={b.START:('_ml_set_max_cpus','_processor_start'),
              '__ZN13GenericARMCPU5startEP9IOService':('_ml_processor_register',),
              '_ml_processor_register':('_processor_boot',),'_processor_boot':('_idle_thread_create',),
              '_IOFindBSDRoot':('_mdevadd','_mdevlookup'),'_bsd_init':('_IOFindBSDRoot','_vfs_mountroot','_VFS_ROOT','_bsd_utaskbootstrap'),
              '_apfs_mountroot':('_apfs_mount_common',),'_apfs_mount_common':('_apfs_volume_open',),
              '_bsd_utaskbootstrap':('_cloneproc','_task_clear_return_wait'),'_bsd_ast':('_bsdinit_task',),
              '_bsdinit_task':('_load_init_program',),'_load_init_program':('_load_init_program_at_path',),
              '_load_init_program_at_path':('___mac_execve',),'___mac_execve':('_exec_activate_image',),
              '_exec_activate_image':('_exec_mach_imgact',),'_exec_mach_imgact':('_load_machfile',),
              '_load_machfile':('_parse_machfile',),'_parse_machfile':('_load_code_signature',),
              '_load_code_signature':('_ubc_cs_blob_add',),'_ubc_cs_blob_add':('_cs_blob_init_validated','_mac_vnode_check_signature'),
              '_sleh_synchronous':('_unix_syscall',),'_unix_syscall':('_plq110_stage0_observe_first_svc',),
              '_plq110_stage0_observe_first_svc':('_mdevlookup','_proc_getexecutablevnode','_plq110_stage0_screen')}
    for k,want in expected.items():
        e.require(set(want)<=m.edges(k),'missing linked CPU/BSD path '+k)
    return {k:list(v) for k,v in expected.items()}

def check(kernel=replay.KERNEL,pair=PAIR):
    m=b.MachO(kernel)
    e.require(e.sha(m.data)==replay.PIN,'different board profile')
    root=e.read(e.DISK,4<<20); c=e.read(pair/'os-stage0.xnup',26<<20)
    efi=e.read(pair/'os-stage0.efi',256<<10); dt=e.read(pair/'os-stage0.tree',32768)
    pf=json.loads(e.read(pair/'profile.json',8192))
    e.require((e.sha(root),e.sha(c),e.sha(efi),e.sha(dt))==(e.stage0.ROOT_SHA,CARRIER,EFI,TREE) and
              pf['offsets']==dict(kernel=32,ramdisk=20715464,cmdline=24909792,checkpoint=24909848) and
              (pf['kernel_sha256'],pf['carrier_sha256'],pf['efi_sha256'],pf['tree_sha256'])==
              (replay.PIN,CARRIER,EFI,TREE),'changed board pair')
    ko,ro=pf['offsets']['kernel'],pf['offsets']['ramdisk']
    e.require(len(c)==24909888 and c[ko:ko+len(m.data)]==m.data and c[ro:ro+len(root)]==root,
              'standalone artifacts do not equal the embedded kernel and memory disk')
    sig=e.stage0.executable(e.DISK)
    signed=e.signature(sig)
    with tempfile.TemporaryDirectory(prefix='plq110-stage0-cs-') as tmp:
        f=Path(tmp)/'stage0';f.write_bytes(sig)
        subprocess.run(['/usr/bin/codesign','--verify','--strict',str(f)],check=True,
                       timeout=10,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    bad=bytearray(root[:4096]);bad[400]^=1
    checksum=[e.checksum_leaf(m,root[:4096]),e.checksum_leaf(m,bad)]
    proof=routes(m)
    halt=sorted(m.edges('_halt_all_cpus'))
    e.require(set(halt)=={'_plq110_stage0_keep_screen','_plq110_os_reset_after_display'},'unexpected final halt route')
    return dict(kernel_sha256=replay.PIN,carrier_sha256=CARRIER,efi_sha256=EFI,tree_sha256=TREE,
                root_sha256=e.sha(root),stage0_sha256=e.sha(sig),signature=signed,strict_codesign=True,
                board_selection=replay.run(m,dt,'valid'),embedded_kernel_and_disk_equal=True,
                supervisor_registration=[super_call(m,b.PROBE,0x28,'__ZN9IOService5probeEPS_Pi'),
                    super_call(m,b.START,0x30,'__ZN16IOPlatformExpert5startEP9IOService')],
                object_imports=object_imports(kernel.parent/'GenericARMPE.cpo'),linked_cpu_and_bsd_routes=proof,
                cpu_callback=[cpu_lifecycle(m,i,v) for i,v in ((0,True),(0,False),(1,True))],
                vfs=b.review(m,b.MachO(b.coverage.KERNEL))['root_filesystems'],
                apfs_nxsb_and_corrupt_copy=checksum,
                linked_halt_targets=halt,
                actual_kernel_scheduler_execution=False,actual_apfs_mount=False,actual_pid1=False,
                actual_display=False,device_access=False)

if __name__=='__main__':
    os.umask(0o077);print(json.dumps(check(),indent=2))
