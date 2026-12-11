"""Read the sealed PLQ110 kernel, its inputs and paired ADT. No device or guest execution."""
from pathlib import Path
import argparse
import json
import os
import sys

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'local'),str(HERE.parents[1])]
import aux_kernel as aux
import bank_display_static as asm
import board_expert as expert
import os_tree
import ownership_static as dis
import userspace_evidence as e
import userspace_evidence_witness as witness
from verify import MachO

KERNEL=e.BUILD/'aux-board-mrn_5uwe'/aux.FIRST.name
KERNEL_SHA='043c49d25780191e91f50c6cfaa9a87d4f8876b74c002926223c28c3704e31aa'
TREE=e.BUILD/'rooted-cp20-lMF82VCj/os-auxpe-SHsh1qov/pair/os-stage0.tree'
TREE_SHA='518480bdd7de488c0d2a46efe1531a97f9a469280c364ecaf6c1ca0acb1492d5'
SOURCES={
    'bsd/kern/mach_loader.c':'234fe095dd92cbea6135d56781619b44ccf17fe6ffd95c9c8fa06f7bb1fd4e30',
    'bsd/dev/arm/kern_machdep.c':'4f75797ad48f5d36d7c8860459477a2417ddf4702517ac3647ed33dc57dc1c42',
    'osfmk/arm/cpuid.c':'3d8bb4b39a6cbf8cf28a4f4b1f7301e07c4138a8f8477aac241f053e7df993cc',
    'pexpert/pexpert/arm64/BCM2837.h':'64e68c44f74ee0be621ff8b4bc83942df04233c91ec4cb66fdc598d01dccf7da',
    'osfmk/vm/vm_shared_region.c':'c18b8bd1db57c6c57eb6b471c661f8fa204f2ccf81316e067a27aefc08ddff0c',
    'bsd/dev/annibale/annibale_sparse.c':'1a8d3ed4ed5a68848a647bdab1126c673b236cae784535cc5677a57c97c97a15',
    'bsd/dev/annibale/annibale_virtio_blk.c':'d17605d932ba764345bbd7cbeb11390a73057cc168f7a291df982fdde7f7fd78',
    'iokit/bsddev/DINetBootHook.cpp':'b5b8aad2a42659054bb47d334cb9049429111e1db48843725ad6af157684c4c3'}


def audit(kernel=KERNEL,tree=TREE):
    kernel,tree=Path(kernel),Path(tree)
    m=MachO(kernel);raw=e.read(tree,65536)
    e.require(e.sha(m.data)==KERNEL_SHA and e.sha(raw)==TREE_SHA,'different kernel or paired tree')
    for name,h in SOURCES.items():
        e.require(e.sha(e.read(witness.SOURCE/name,320<<10))==h,'different recorded source '+name)
    listing=e.read(kernel.parent/'os.filelist',250000)
    e.require(e.sha(listing)=='410053599e7265aa155c44cb4886b214881368ab1bab705b18c11374789d0c26','different link inputs')
    def walk(node,prefix):
        name=node[0]['name'].decode('ascii').rstrip('\0')
        path=prefix+'/'+name
        return [path]+[v for child in node[1] for v in walk(child,path)]
    paths=walk(os_tree.decode(raw),'')
    e.require(sorted(paths)==sorted('/device-tree'+s for s in ('','/chosen','/chosen/memory-map','/defaults',
              '/options','/pram','/cpus','/cpus/cpu0','/arm-io','/arm-io/gic')),'different board nodes')
    aux.board_memory_map(raw,aux.layout()['top'])
    def need(name,*callee):
        e.require(set(callee)<=m.edges(name),'missing normal path '+name)
    def rows(name):return dis.code(m,kernel,name)
    def call(name,index,target):
        q=rows(name);e.require(q[index] in dis.edge(m,q,target),'different call '+name)
        return hex(q[index].va)
    def string(d,name,i,expected):
        e.require(e.data_at(d,asm.adr(rows(name),i),len(expected)+1)==expected+b'\0','wrong compiled literal in '+name)
    bind=expert.GATE
    string(m,bind,10,b'debug=0x8 rd=md0 cpus=1 bootcpu=0 -v')
    need(expert.START,bind,'_ml_set_max_cpus','_processor_start_from_kext')
    need('_IOFindBSDRoot','_mdevadd','_mdevlookup');need('_apfs_open_device','_vnode_lookup','_vnode_isblk','_VNOP_OPEN')
    e.require(m.body('_annibale_ufs_init')[1]==bytes.fromhex('c0035fd6'),'UFS registration changed')
    e.require(not {'_annibale_sparse_init','_annibale_ufs_init','_annibale_virtio_blk_init','_annibale_virtio_net_init'}
              &m.edges('_bsd_init'),'unqualified peripheral initialization')
    need('_annibale_sparse_init','_PE_parse_boot_argn','_mdevlookup','_mdevgetkernelrange','_devfs_make_node')
    sparse_miss=call('_sparse_strategy',53,'_bzero')
    need('_annibale_virtio_blk_init','_ml_io_map'); need('_annibale_virtio_net_init','_ml_io_map')
    string(m,'__ZL18di_load_controllerv',16,b'IOHDIXController')
    e.require(not any('IOHDIXController' in n for n in m.syms) and '_nfs_vfsops' not in m.syms,'new local provider')
    need('_bsd_init','_loopattach','_netboot_setup')
    e.require(not any(b'usb' in Path(v.decode()).name.lower().encode() for v in listing.splitlines()),'unreviewed USB object')
    # A supported slice, successful image activation, and actual user execution are distinct.
    need('_load_code_signature','_ubc_cs_blob_add','_ubc_cs_blob_revalidate')
    need('_load_dylinker','_namei','_vnode_authorize','_VNOP_OPEN','_parse_machfile')
    calls={name:call(fn,index,target) for name,fn,index,target in (
        ('grade','_exec_mach_imgact',140,'_grade_binary'),('load_main_image','_exec_mach_imgact',175,'_load_machfile'),
        ('signature','_parse_machfile',612,'_load_code_signature'),('load_dyld','_parse_machfile',992,'_load_dylinker'),
        ('parse_dyld','_load_dylinker',240,'_parse_machfile'),('initial_thread_state','_exec_mach_imgact',405,'_activate_exec_state'),
        ('set_entry','_activate_exec_state',64,'_thread_setentrypoint'),
        ('existing_stage0_observer','_unix_syscall',30,'_plq110_stage0_observe_first_svc'))}
    e.require(dis.pin(m,rows('_ml_grade_binary'))=='4bc2ba7dc1492c14470ac6ed6d3484783f6467b93607ae6048a53880bb47f2bf'
              and dis.pin(m,rows('_do_cpuid'))=='fb183ac783e1350c443e112ad24ac47bcc78ed7a9db4f0202ee3c679d337f8aa',
              'different advertised architecture or slice grading')
    for name in ('_vm_shared_region_slide_page','_rebase_chain'):
        e.require(all(not i.op.startswith(('pac','aut')) for i in rows(name)) and
                  m.edges(name)<=set(('_printf','_current_task','_rebase_chain')),'different shared-cache authentication code')
    need('_plq110_stage0_observe_first_svc','_csproc_get_blob','_csblob_get_cdhash','_proc_getexecutablevnode','_vnode_getattr','_mdevlookup')
    return {'kernel_sha256':KERNEL_SHA,'tree_sha256':TREE_SHA,'source_sha256':dict(SOURCES),
            'compatible':'qcom,sun-mtp','registered_disk_contract':['md0','md1'],'each_disk_bytes':aux.SIZE,
            'hardware_children':['cpu0','gic'],'generic_network_code_linked':True,'external_transport_qualified':False,
            'controller_class_required_for_disk_images':'IOHDIXController','controller_implementation_in_kernel':False,
            'sparse_contents':'preloaded md0 extent map, zero on a missing block','sparse_miss_zero_pc':sparse_miss,
            'apfs_requires_block_vnode':True,'ufs_registration_returns_immediately':True,
            'mach_o_calls':calls,'versioned_arm64e_slice_recognized':True,'normal_arm64e_user_authentication_proven':False,
            'existing_first_svc_identity':'signed project stage0 on md0','apple_dyld_el0_observed':False,
            'apple_launchd_entry_observed':False,'device_access':False,'guest_execution':False}

if __name__=='__main__':
    os.umask(0o077)
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--kernel',type=Path,default=KERNEL)
    ap.add_argument('--tree',type=Path,default=TREE);args=ap.parse_args()
    print(json.dumps(audit(args.kernel,args.tree),indent=2))
