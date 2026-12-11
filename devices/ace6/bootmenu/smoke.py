"""Build / verify a standalone RAM-only PLQ110 board menu. No OS payload or disk writes on phone."""
import argparse, gzip, hashlib, json, os, re, secrets, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
from uuid import UUID
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]; TOOLS=ROOT/"tools/ace6"; BASE=ROOT/"out/ace6"
sys.path[:0]=[str(TOOLS/"mac/local"),str(TOOLS)]
import device, fw_survey as fw, os_stage1 as st
from layout import require
from watch_log import query,collect_stream,decode_transport
V=fw.load_module(fw.REFERENCE/"verify-stage1-dispatch.py")
P=fw.load_module(fw.REFERENCE/"package-stage1.py")
def digest(b):return hashlib.sha256(b).hexdigest()
def pinned(path,sha):
    b=path.read_bytes();require(digest(b)==sha,"unexpected source: "+path.name);return b
def section(s,a,b):
    require(s.count(a)==1 and s.count(b)==1 and s.index(a)<s.index(b),"UI boundary changed")
    return s[s.index(a):s.index(b)]
def ui_sources():
    k=ROOT/"hackios-xnu-kernel/xnuloader"
    p=pinned(k/"ui_font_private.h","eecb3681616adb004061d61b5509514b80969805c71852142496e429276d70dd").decode()
    c=pinned(k/"loader_06a_screen_ui.inc","ed7505158dfc317b5b70f4be63e797cc60364d9b313fe99d18cb47d692e35565").decode()
    keys=pinned(ROOT/"devices/ace6/reference/input/Ace6Buttons.h","a8efe7d1aa12b6502c2634fa81efa653be2111dd8842074088d04ba7ec721a61")
    return {"Pixels.h":section(p,"#define UI_BLACK","static void\nui_draw_spinner_ring").encode(),
            "Cards.h":section(c,"static void\nui_draw_menu_card","static void\nui_draw_menu_footer").encode(),
            "Keys.h":keys.replace(b"#include <stdint.h>",b"/* fixed-width EDK2 aliases provided by smoke.c */"),
            "Diagnostic.c":(HERE/"smoke.c").read_bytes()}
def token(src):
    return digest(b"plq110-menu1\0"+b"".join(src[k] for k in sorted(src)))[:16].upper()
def assemble(work,driver):
    old=pinned(fw.OLD_FV/"SILICIUM_UEFI.fd",fw.REFERENCE_FD);V.verify(old)
    _,m=fw.unpack(V,old)
    def tool(n,*args):
        subprocess.run([str(st.host.SOURCE/"bin"/n),*map(str,args)],cwd=work,check=True,stdout=subprocess.DEVNULL)
    parts=[]
    for i,(kind,body,raw) in enumerate(V.sections(m[V.DIAG][1])):
        name=f"part{i}.sec";parts.extend(("-i",name))
        if kind==16:
            (work/"driver.efi").write_bytes(driver);tool("GenSec","-s","EFI_SECTION_PE32","-o",name,"driver.efi")
        else:(work/name).write_bytes(raw)
    tool("GenFfs","-t","EFI_FV_FILETYPE_DRIVER","-g",str(V.DIAG),"-o","menu.ffs",*parts)
    spec=(fw.OLD_FV/"FVMAIN.inf").read_text().splitlines()
    ids=[]
    for i,s in enumerate(spec):
        if not s.startswith("EFI_FILE_NAME = "):continue
        f=Path(s.partition(" = ")[2]);g=UUID(f.relative_to(fw.OLD_FV).parts[1][:36]);ids.append(g)
        if g==V.DIAG:spec[i]="EFI_FILE_NAME = "+str(work/"menu.ffs")
    require(len(ids)==6 and set(ids)==set(m),"unexpected installed FFS inputs")
    (work/"inner.inf").write_text("\n".join(spec)+"\n")
    tool("GenFv","-i","inner.inf","-o","inner.fv")
    tool("GenSec","-s","EFI_SECTION_FIRMWARE_VOLUME_IMAGE","-o","fv.sec","inner.fv")
    tool("GenSec","--sectionalign","8","-o","aligned.sec","fv.sec")
    tool("LzmaCompress","-e","-o","inner.lzma","aligned.sec")
    tool("GenSec","-s","EFI_SECTION_GUID_DEFINED","-g",str(V.LZMA),"-r","PROCESSING_REQUIRED","-o","wrapped.sec","inner.lzma")
    tool("GenFfs","-t","EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE","-g",fw.CONTAINER,"-o","new.ffs","-i","wrapped.sec")
    c=UUID(fw.CONTAINER).bytes_le;at=old.index(c);h=bytearray((work/"new.ffs").read_bytes())
    n=int.from_bytes(old[at+20:at+23],"little")
    require(old.count(c)==1 and old[at+23]==0xf8 and not old[at+n:].strip(b"\xff") and
            h[:16]==c and h[18]==11 and h[23]==7 and at+len(h)<len(old),"wrong outer FFS geometry")
    h[23]^=255
    return old[:at]+h+b"\xff"*(len(old)-at-len(h))
def envelope(folder):
    image=(folder/"menu.img").read_bytes();fd=(folder/"menu.fd").read_bytes();driver=(folder/"driver.efi").read_bytes()
    old=pinned(fw.OLD_FV/"SILICIUM_UEFI.fd",fw.REFERENCE_FD)
    shim=pinned(BASE/"allocation6-allocsafe/ace6-efi-allocation6-packaging/BootShim.bin",device.ALLOC_SHIM_SHA)
    dtb=pinned(BASE/"private/runtime.dtb",fw.FDT)
    result=P.verify(image,shim,fd,dtb);d=V.verify(fd);oldsec,oldm=fw.unpack(V,old);sec,m=fw.unpack(V,fd)
    require(sec==oldsec and set(m)==set(oldm) and {k for k in m if m[k]!=oldm[k]}=={V.DIAG}
            and V.only_section(m[V.DIAG][1],16)==driver,"unexpected firmware behavior included")
    return {"image_sha256":digest(image),"fd_sha256":digest(fd),"driver_sha256":digest(driver),
            "dispatch_modules":d["executable_modules"],"image_bytes":len(image),
            "ramdisk_bytes":result["ramdisk_bytes"],"changed_module":"Ace6Diagnostic"}
def verify(folder):
    info=envelope(folder);driver=(folder/"driver.efi").read_bytes();uid=token(ui_sources())
    require(b"FAILread-only diagnostic" in driver and b"PLQ110 MENU 1 gop=" in driver and
            (b"AC6L"+uid.encode()) in driver,"unexpected logging identity")
    return {**info,"token":uid}
def build(src_factory=ui_sources, verifier=verify, prefix="menu"):
    tag=prefix+secrets.token_hex(4);name="PLQ110UsbLog_"+tag
    folder=Path(tempfile.mkdtemp(prefix=tag+"-",dir=BASE/"mac-build"))
    board=BASE/"mu/Platforms"/name/"ace6Pkg";builddir=BASE/"mu/Build"/("ace6UsbLog_"+tag)
    src=src_factory();uid=token(src)
    with st.host.firmware_tools() as (_,run):
        run("stage.py","--mu",BASE/"mu","--usb-log","--build-tag",tag,"--common",BASE/"common","--allocation6")
    diag=board/"Diagnostic"
    # Only the read-only, already returned diagnostic USB implementation may accompany the menu.
    previous=BASE/"mu/Platforms/PLQ110UsbLog_allocsafe/ace6Pkg/Diagnostic"
    usb=("Diagnostic.inf","LogUsb.c","LogUsb.h","UsbfnDwc3Dxe.c","PlatformUsbfnLib.c","Dwc3Core.c",
         "Dwc3Endpoint.c","LogDescriptors.inc","UsbReport.h","LogDma.h","UsbContext.h","UsbCoreReset.h",
         "UsbGate.h","UsbWrapper.h","UsbfnDwc3Dxe.h","Library/PlatformUsbfnLib.h","Device/Dwc3.h","trace.h")
    require(all((diag/n).read_bytes()==(previous/n).read_bytes() for n in usb),"USB source differs from reference")
    for n,b in src.items():(diag/n).write_bytes(b)
    (diag/"LogId.h").write_text(f'#define PLQ110_LOG_ID "{uid}"\n#define PLQ110_LOG_SERIAL "AC6L{uid}"\n')
    st.compile_module(board,folder,"ace6Pkg/Diagnostic/Diagnostic.inf")
    driver=(builddir/"DEBUG_CLANGPDB/AARCH64/ace6Pkg/Diagnostic/Diagnostic/OUTPUT/Ace6Diagnostic.efi").read_bytes()
    fd=assemble(folder,driver);(folder/"menu.fd").write_bytes(fd)
    shim=pinned(BASE/"allocation6-allocsafe/ace6-efi-allocation6-packaging/BootShim.bin",device.ALLOC_SHIM_SHA)
    dtb=pinned(BASE/"private/runtime.dtb",fw.FDT)
    kernel=gzip.compress(shim+fd,mtime=0)+dtb;header=bytearray(4096);header[:8]=b"ANDROID!"
    struct.pack_into("<4I",header,8,len(kernel),0,0,1584);struct.pack_into("<I",header,40,4)
    (folder/"menu.img").write_bytes(header+kernel+bytes(-len(kernel)%4096))
    report=verifier(folder);(folder/"review.json").write_text(json.dumps(report,indent=2)+"\n");print(folder,report);return folder
def decode(rows,uid):
    b,p=decode_transport(rows,uid)
    m=re.fullmatch(rb"PLQ110 MENU 1 gop=([01]) pixels=([01]) keys=([01]) code=(\d+) polls=(\d+) edges=(\d+) moves=(\d+) choice=([012]) confirm=([01])\r?\n",b)
    require(p["complete"] and m,"incomplete board report")
    facts=dict(zip(("gop","pixels","keys","code","polls","edges","moves","choice","confirm"),map(int,m.groups())))
    require((p["result"]=="PASS")==bool(facts["gop"] and facts["pixels"] and facts["keys"] and facts["polls"]),"inconsistent board result")
    return b,{**p,**facts}
def test_phone(folder,expected):
    m=verify(folder);require(m==json.loads((folder/"review.json").read_bytes()) and m["image_sha256"]==expected,"not the reviewed menu")
    uid=m["token"]
    dest=Path(tempfile.mkdtemp(prefix="menu-usb-",dir=BASE/"observations"))/"round"
    print("Evidence:",dest,flush=True)
    binding=json.loads((BASE/"mac-transfer/macos-device-binding.json").read_bytes())
    os.environ["PATH"]=str(BASE/"mac-tools/platform-tools")+os.pathsep+os.environ["PATH"]
    device._roundtrip(folder/"menu.img",expected,dest,binding,query,device.until,
        lambda:collect_stream(dest/"usb","fastboot",100,query,"AC6L"+uid,expected,lambda rows:decode(rows,uid)),check_image=True)
    print((dest/"usb/result.json").read_text())
if __name__=="__main__":
    os.umask(0o077);os.environ["PATH"]=str(BASE/"mac-tools/bin")+os.pathsep+os.environ["PATH"]
    cli=argparse.ArgumentParser(description=__doc__);sub=cli.add_subparsers(dest="action",required=True)
    sub.add_parser("build");p=sub.add_parser("verify");p.add_argument("folder",type=Path)
    p=sub.add_parser("ram-test");p.add_argument("folder",type=Path);p.add_argument("--sha256",required=True)
    a=cli.parse_args()
    if a.action=="build":build()
    elif a.action=="verify":print(json.dumps(verify(a.folder),indent=2))
    else:test_phone(a.folder,a.sha256)
