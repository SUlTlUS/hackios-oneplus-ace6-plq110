"""Build the OS-only stage1 around the reviewed PLQ110 child, XNUP and DXE core."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from uuid import UUID

import os_stage1 as st
from hardware import parse_fdt, read_bounded
import irq_observe
import rooted_package as cp
from layout import require

D=cp.BASE
CORE_TAG="oscg"
CORE_SHA="d55304868551e160aac4b5b464de521f5cdc389026cbc38caf5e77e542df65b3"
PARENT=D/"usb-log-rooted20b/rooted-cp20.fd"
PARENT_SHA="8ed0a602e181ade29e87598a1a19a37cc3ecb9c1b286b1ed4e6b6650776b7931"
PAIR=D/"mac-build/rooted-cp20-lMF82VCj/os-final-iWQ3k5UI"
CHILD="b7a60f009a8870aa5783ec61412ccf95d47aada8c6592a4fc4ad96e430730d85"
CARRIER="86e9b1b149caf0845e9415bcb362d1a29310e01e0fb9da888b260b8558c60e9c"
KERNEL="0386362aa542604451416cc354d35d27a0c22febda524156757edd1f6aa0ee2a"
TREE="8a3a2e43c16796282baa52c198836dbe2262c8e55563e9e4ca39735502071c5a"
HEADS={"early-loader-contract.h":"afed72732b8fa977d156c8d0ef78058ce837ede499a01436ade7ed2600932592",
       "ram-root-profile.h":"fb77a8327664ac85b103ff4e1256eb5c594d6a240f5186ef8fd604737cd38cdf"}
N=24909456
AUX_SHA=None
SELECT=0x31534f36
DRIVER="ace6Pkg/OsLauncher/OsLauncher.inf"
DIR=st.TIMER.parent
IMAGE="ace6-os-stage0.img"
FD="stage1-os.fd"
def take(path,lim,want):
    data=read_bounded(path,lim);require(cp.digest(data)==want,"unexpected fixed input "+path.name);return data

def pair_inputs():
    limit=(32<<20)-cp.package.FD_SIZE-288 if AUX_SHA else 26<<20
    child=take(PAIR/"os-stage0.efi",256<<10,CHILD);carrier=take(PAIR/"os-stage0.xnup",limit,CARRIER)
    take(PAIR/"os-stage0.tree",1<<16,TREE)
    heads={k:take(PAIR/"source/devices/ace6"/k,16384,v) for k,v in HEADS.items()}
    p=json.loads(read_bounded(PAIR/"profile.json",8192))
    require((p["abi"],p["launch_magic"],p["selector"],p["carrier_bytes"],p["carrier_sha256"],p["efi_sha256"],
             p["kernel_sha256"],p["root_sha256"],p["tree_sha256"])==(5,"A6OSLD05",SELECT,N,CARRIER,CHILD,KERNEL,cp.ROOT_SHA256,TREE),
            "wrong paired OS contract")
    require(len(carrier)==N and struct.unpack_from("<4sI",carrier)==(b"XNUP",N-8),"wrong XNUP")
    lens={};at=8
    disks=("ramdisk","ramdisk1") if AUX_SHA else ("ramdisk",)
    for name in ("kernel",*disks,"cmdline","checkpoint"):
        raw,n,flags=struct.unpack_from("<16sII",carrier,at)
        start=at+24;at=start+((n+15)&~15)
        require(n>0 and raw==name.encode().ljust(16,b"\0") and flags==0 and at<=N and not any(carrier[start+n:at])
                and p["offsets"][name]==start,"bad OS carrier member")
        data=memoryview(carrier)[start:start+n];lens[name]=n
        if name in ("kernel","ramdisk"):require(cp.digest(data)==(KERNEL if name=="kernel" else cp.ROOT_SHA256),"wrong packed "+name)
        elif name=="ramdisk1":require(n==4<<20 and p['aux_sha256']==AUX_SHA==cp.digest(data) and
                AUX_SHA!=cp.ROOT_SHA256 and bytes(data[32:36])==b'NXSB',"wrong auxiliary RAM disk")
        else:require(data==(b"cpus=1 bootcpu=0 -v\0" if name=="cmdline" else b"1\0"),"wrong fallback setting")
    require(carrier[at:]==bytes(24) and lens["ramdisk"]==4<<20,"wrong RAM root or end")
    return child,carrier,heads,p

def current_core():
    out=D/"mac-build"/("os-core-"+CORE_TAG)
    core=take(out/"DxeCore.efi",1<<20,CORE_SHA)
    result=json.loads(read_bounded(out/"ebs-replay.json",8192))
    require(result["core_sha256"]==CORE_SHA and result["actual_linked_ebs"] and result["bad_map_key_then_good_retry"]
            and result["gic_writes"]==0 and result["deadline_unchanged"] and len(result["negative_cases"])>=5,"OS Core unreviewed")
    return core

def shim():
    old=cp.verified_shim();expected=bytearray(old)
    for at,prior,new in ((16,288+cp.package.FD_SIZE+24892464,288+cp.package.FD_SIZE+N),(256,24892464,N)):
        require(struct.unpack_from("<Q",old,at)[0]==prior,"wrong rooted20b shim field");struct.pack_into("<Q",expected,at,new)
    actual=cp.package.build_shim(N);require(actual==expected,"BootShim changed outside its length fields");return actual

def ids(tag):
    require(re.fullmatch("os[a-z0-9]{2,9}",tag) is not None,"invalid OS-only package tag")
    name="osc"+tag
    return name,D/"mu/Platforms"/("PLQ110OsCore_"+name)/"ace6Pkg",D/"mu/Build"/("PLQ110OsCore_"+name),D/("os-image-"+tag)

def target_header(child):
    def arr(n,h):
        return "STATIC CONST UINT8 "+n+"[32] = {"+",".join(f"0x{x:02x}" for x in bytes.fromhex(h))+"};\n"
    return ("#define PLQ110_OS_CHILD_BYTES "+str(len(child))+"U\n"+arr("OsChildSha",CHILD)+arr("OsCarrierSha",CARRIER)).encode()

def stages(tag):
    child,carrier,heads,profile=pair_inputs();current_core();name,board,build,out=ids(tag)
    require(not out.exists(),"new OS package output required");out.mkdir(mode=0o700)
    board,build,tech,audit=st.stage(name)
    dst=board/"OsLauncher";dst.mkdir(mode=0o700)
    for p,data in {**heads,"OsTarget.h":target_header(child),"OsLauncher.c":read_bounded(DIR/"os-stage1-driver.c",32768),
                   "OsLauncher.inf":read_bounded(DIR/"os-stage1-driver.inf",8192)}.items():st.save(dst/p,data)
    dsc=board/"ace6.dsc";text=read_bounded(dsc,8192).decode()
    text+="  "+DRIVER+" {\n    <LibraryClasses>\n      SerialPortLib|MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf\n  }\n"
    dsc.write_text(text)
    st.compile_module(board,tech,DRIVER)
    return out

def launcher_output(tag):
    _,board,build,out=ids(tag)
    return build/"DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsLauncher/OsLauncher/OUTPUT"

def dispatch():
    v=cp.load_module(cp.REFERENCE/"verify-stage1-dispatch.py")
    parent=take(PARENT,cp.package.FD_SIZE,PARENT_SHA)
    sec,mods=cp.unpack(v,parent[:cp.package.MAILBOX])
    return v,parent,sec,mods

def assemble_fd(tag):
    _,_,_,out=ids(tag);driver=read_bounded(launcher_output(tag)/"OsLauncher.efi",1<<20)
    child,_,_,_=pair_inputs();core=current_core();v,parent,sec,mods=dispatch()
    work=out/"assembly";work.mkdir(mode=0o700)
    def tool(n,*args):subprocess.run([str(st.host.SOURCE/"bin"/n),*map(str,args)],cwd=work,check=True,stdout=subprocess.DEVNULL)
    repl={}
    for guid,label,new,kind,ffs in ((v.CORE,"core",core,16,"DXE_CORE"),(v.DIAG,"launcher",driver,16,"DRIVER"),
                                    (v.EARLY_LOADER,"child",child,25,"FREEFORM")):
        args=[]; seen=set()
        for i,(t,raw,full) in enumerate(v.sections(mods[guid][1])):
            require(t not in seen,"ambiguous parent module structure");seen.add(t)
            rawfile=work/f"{label}-{i}.bin";section=work/f"{label}-{i}.sec"
            if t==kind:
                st.save(rawfile,new);tool("GenSec","-s","EFI_SECTION_PE32" if kind==16 else "EFI_SECTION_RAW","-o",section,rawfile)
            elif guid==v.DIAG and t==0x15:tool("GenSec","-s","EFI_SECTION_USER_INTERFACE","-n","OsLauncher","-o",section)
            elif guid==v.DIAG and t==0x13:
                dep=read_bounded(launcher_output(tag)/"OsLauncher.depex",512)
                st.save(rawfile,dep);tool("GenSec","-s","EFI_SECTION_DXE_DEPEX","-o",section,rawfile)
            else:st.save(section,full)
            args+=["-i",str(section)]
        require(kind in seen,"parent module lacks required PE or raw section")
        replacement=work/(label+".ffs");tool("GenFfs","-t","EFI_FV_FILETYPE_"+ffs,"-g",str(guid),"-o",replacement,*args)
        repl[guid]=replacement
    spec=read_bounded(cp.PARENT_FV/"FVMAIN.inf",8192).decode().splitlines();seen=set()
    for i,line in enumerate(spec):
        if not line.startswith("EFI_FILE_NAME = "):continue
        actual=Path(line.partition(" = ")[2]);rel=actual.relative_to(cp.PARENT_FV);g=UUID(rel.parts[1][:36])
        require(len(rel.parts)==3 and rel.parts[0]=="Ffs" and g not in seen,"bad parent layout");seen.add(g)
        if g in repl:spec[i]="EFI_FILE_NAME = "+str(repl[g])
    require(seen==set(mods),"incomplete FFS set")
    st.save(work/"inner.inf",("\n".join(spec)+"\n").encode())
    tool("GenFv","-i","inner.inf","-o","inner.fv")
    tool("GenSec","-s","EFI_SECTION_FIRMWARE_VOLUME_IMAGE","-o","fv.sec","inner.fv")
    tool("GenSec","--sectionalign","8","-o","aligned.sec","fv.sec");tool("LzmaCompress","-e","-o","inner.lzma","aligned.sec")
    tool("GenSec","-s","EFI_SECTION_GUID_DEFINED","-g",str(v.LZMA),"-r","PROCESSING_REQUIRED","-o","compressed.sec","inner.lzma")
    tool("GenFfs","-t","EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE","-g",str(cp.CONTAINER),"-o","container.ffs","-i","compressed.sec")
    return cp.replace_container(parent,read_bounded(work/"container.ffs",2<<20))

def verify_fd(fd,child,core,driver):
    v,parent,oldsec,old=dispatch()
    require(cp.outer_container(fd)==cp.outer_container(parent) and fd[:cp.outer_container(fd)]==parent[:cp.outer_container(parent)] and
            fd[cp.package.MAILBOX:]==parent[cp.package.MAILBOX:],"original SEC/AC6TAIL1 differs")
    sec,m=cp.unpack(v,fd[:cp.package.MAILBOX])
    require(sec==oldsec and set(m)==set(old) and {g for g in m if m[g]!=old[g]}=={v.CORE,v.DIAG,v.EARLY_LOADER},
            "unexpected changed OS firmware modules")
    for g,t,part in ((v.CORE,16,core),(v.DIAG,16,driver),(v.EARLY_LOADER,25,child)):
        require(v.only_section(m[g][1],t)==part,"different packaged OS module")
    require(cp.digest(core)==CORE_SHA and cp.digest(child)==CHILD,"wrong OS core or child")
    stamp=struct.pack("<8s8Q",b"PLQ1OS01",SELECT,0xc0000000,64<<20,0x900000000,6<<30,4<<20,cp.ROOT_FNV1A64,N)
    for p in (child,driver):
        require(p.count(stamp+bytes.fromhex(CARRIER+KERNEL+cp.ROOT_SHA256))==1 and p.count(b"AC6OSDT1")==1 and b"PLQ1R20A" not in p,"different paired ABI5 contract")
        if AUX_SHA:
            import os_aux_loader as dual
            profile=json.loads(read_bounded(PAIR/'profile.json',8192))
            g={n:int(x,16) for n,x in profile['geometry'].items()}
            require(p.count(dual.stamp(g,profile['offsets']['ramdisk1'],AUX_SHA))==1,"wrong paired auxiliary disk contract")
    require(struct.pack("<3Q",0x314c534f36514c50,0x3530444c534f3641,SELECT) in driver and bytes.fromhex(CHILD) in driver and
            all(x not in driver for x in (b"AC6LOG1",b"getvar:ace6-log",b"RESULT PASS",b"STOPPED AT CHECKPOINT",b"PLQ110 CP20 RESULT")),
            "not an OS-only launcher")
    return cp.digest(sec)

def inspect(tag):
    _,board,_,out=ids(tag);child,carrier,heads,p=pair_inputs();core=current_core()
    b=launcher_output(tag)
    driver=read_bounded(b/"OsLauncher.efi",1<<20)
    require(all(read_bounded(board/"OsLauncher"/n,16384)==v for n,v in heads.items()),"OS driver inputs changed")
    require(read_bounded(board/"OsLauncher/OsTarget.h",8192)==target_header(child) and
            read_bounded(board/"OsLauncher/OsLauncher.c",32768)==read_bounded(DIR/"os-stage1-driver.c",32768) and
            read_bounded(board/"OsLauncher/OsLauncher.inf",8192)==read_bounded(DIR/"os-stage1-driver.inf",8192),"OS driver source differs")
    fd=read_bounded(out/FD,cp.package.FD_SIZE);sec=verify_fd(fd,child,core,driver)
    dtb=take(D/"private/runtime.dtb",2<<20,cp.RUNTIME_DTB)
    layout=json.loads(read_bounded(st.PARENT/"stage1-layout.json",16384));gic=irq_observe.board_inputs(parse_fdt(dtb)[0],layout["regions"])
    require(gic==layout["irq_observe"] and layout["allocation_geometry"]==dict(heap_start=0xbe360000,heap_end=0xc8400000,
            payload_base=0xc0000000,payload_bytes=64<<20,high_base=0x900000000,high_bytes=6<<30),"unexpected PLQ110 geometry")
    bootshim=shim();image=read_bounded(out/IMAGE,16<<20);cp.package.verify_image(image,bootshim,fd,carrier,dtb)
    return dict(model="PLQ110",abi=5,selector=SELECT,image=IMAGE,bytes=len(image),public_run_id=p["public_run_id"],
                sha256=dict(image=cp.digest(image),fd=cp.digest(fd),shim=cp.digest(bootshim),core=CORE_SHA,driver=cp.digest(driver),
                            child=CHILD,carrier=CARRIER,kernel=KERNEL,apfs=cp.ROOT_SHA256,dtb=cp.RUNTIME_DTB,sec=sec,
                            **({'aux_apfs':AUX_SHA} if AUX_SHA else {})),
                headers=HEADS,tree_sha256=TREE,parent_fd_sha256=PARENT_SHA,unchanged=["SEC","PCD","ArmCpuDxe","SimpleFb","APRIORI","AC6TAIL1"],
                fallback_checkpoint=1,checkpoint_mode_enabled=False,only_os_selector=True,correct_ebs_required=True,usb_result_protocol=False,
                gic=gic,geometry=layout["allocation_geometry"],on_any_child_return="PSCI SYSTEM_RESET",physical_userland_attested=False)

def build(tag):
    out=stages(tag);fd=assemble_fd(tag);st.save(out/FD,fd)
    _,carrier,_,_=pair_inputs();dtb=take(D/"private/runtime.dtb",2<<20,cp.RUNTIME_DTB)
    st.save(out/IMAGE,cp.package.assemble(shim()+fd+carrier,dtb));m=inspect(tag)
    st.save(out/"manifest.json",(json.dumps(m,indent=2)+"\n").encode());return m

if __name__=="__main__":
    os.umask(0o077);os.environ["PATH"]=str(D/"mac-tools/bin")+os.pathsep+os.environ["PATH"]
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument("action",choices=("build","inspect"));cli.add_argument("--tag",required=True)
    a=cli.parse_args();print(json.dumps((build if a.action=="build" else inspect)(a.tag),indent=2))
