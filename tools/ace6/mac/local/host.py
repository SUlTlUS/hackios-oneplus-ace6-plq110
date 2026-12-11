#!/usr/bin/env python3
"""Mac host preflight, native Mu tools, offline evidence replay and tagged early images."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

from layout import ACE, BASE, CORE, GOLD, MU, OBS, require, sha

ROOT=Path(__file__).resolve().parents[4]
TOOLS=ROOT/"tools/ace6"
sys.path.insert(0,str(TOOLS))
from board import report
from profiles import names
from watch_log import clean_lines, decode, image_profile

EDK=("GenFw","GenFfs","GenFv","GenSec","GenCrc32","LzmaCompress","TianoCompress","BrotliCompress","VfrCompile")
LLVM=("clang","llvm-lib","llvm-rc","llvm-objcopy","lld-link")
SOURCE=ROOT/CORE/"BaseTools/Source/C"


def offline(root=ROOT):
    b=root/ACE
    _,board=report(b/"private")
    require(board==json.loads((b/"board/board.json").read_bytes()),"captured board data differ")
    token,_,image,cp=image_profile(b/GOLD)
    obs=b/OBS
    evidence=json.loads((obs/"verified.json").read_bytes())
    raw=obs/"usb-capture/getvar-001.raw.log"
    text,proof=decode(clean_lines(raw.read_bytes()),token,cp)
    require(sha(raw)==evidence["raw_usb_sha256"] and text==(obs/"usb-capture/firmware.log").read_bytes() and
            dict(image_sha256=image,**proof)==json.loads((obs/"usb-capture/result.json").read_bytes()) and
            evidence["independent_decode"]==proof and sha(b/BASE/"ace6-xnu26-candidate.bin")==evidence["kernel_sha256"] and
            (cp,image,proof["bytes"],proof["crc32"])==(5,"6cba90cad4caa42c676b2b24dabdc8106af110e4a6d1d6e4b3ffcca316d336a4",1812,"219bcedc"),
            "recorded checkpoint 5 failed independent verification")
    stage=json.loads((b/"ram-stage0/manifest.json").read_bytes())
    require(sha(b/"ram-stage0/ace6-stage0.apfs")==stage["root_sha256"]=="83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb",
            "stage0 volume differs")
    print("Verified captured board, prior kernel, CP5 image, original USB transcript and stage0 volume. No device accessed.")


def locate(name,paths):
    found=shutil.which(name,path=paths)
    require(found,"missing tool on Mac: "+name)
    return os.path.abspath(found)


def native():
    require(platform.system()=="Darwin","run this command on the Mac")
    dirs=[]
    if shutil.which("brew"):
        for formula in ("llvm","lld","make"):
            p=subprocess.run(["brew","--prefix",formula],capture_output=True,text=True)
            if p.returncode==0 and (Path(p.stdout.strip())/"bin").is_dir():
                dirs.append(str(Path(p.stdout.strip())/"bin"))
    sdk=Path(os.environ.get("ANDROID_HOME",str(Path.home()/"Library/Android/sdk")))/"platform-tools"
    # Explicit PATH takes priority, including a user-selected LLVM version.
    paths=os.pathsep.join([os.environ["PATH"],*dirs,str(sdk)])
    versions=subprocess.check_output(["xcodebuild","-version"],text=True)
    require(versions.splitlines()[0].startswith("Xcode 26."),"select the previously working Xcode 26.x")
    sdkver=subprocess.check_output(["xcrun","--sdk","iphoneos","--show-sdk-version"],text=True).strip()
    require(sdkver.startswith("26."),"iPhoneOS 26 SDK not selected")
    cmds={n:locate(n,paths) for n in (*LLVM,"gmake")}
    require("GNU Make" in subprocess.check_output([cmds["gmake"],"--version"],text=True),"GNU make is required")
    return cmds,paths,sdkver


def smoke(cmds):
    with tempfile.TemporaryDirectory() as td:
        d=Path(td); src=d/"probe.c"; src.write_text("int efi_main(void){return 0;}\n",encoding="ascii")
        obj=d/"probe.obj"; efi=d/"probe.efi"
        subprocess.run([cmds["clang"],"--target=aarch64-unknown-windows","-ffreestanding","-c",str(src),"-o",str(obj)],check=True)
        subprocess.run([cmds["lld-link"],"/entry:efi_main","/subsystem:efi_application","/nodefaultlib","/out:"+str(efi),str(obj)],check=True)
        data=efi.read_bytes(); pe=int.from_bytes(data[60:64],"little")
        require(data[pe:pe+6]==b"PE\0\0\x64\xaa" and int.from_bytes(data[pe+92:pe+94],"little")==10,"AArch64 EFI link failed")
        subprocess.run([cmds["clang"],"--target=aarch64-linux-gnu","-ffreestanding","-c",str(src),"-o",str(d/"arm.o")],check=True)
        subprocess.run([cmds["llvm-objcopy"],"-j",".text","-O","binary",str(d/"arm.o"),str(d/"arm.bin")],check=True)
        require((d/"arm.bin").stat().st_size>=4,"AArch64 ELF extraction failed")


def doctor():
    cmds,paths,sdk=native(); smoke(cmds)
    for n,opt in (("adb","version"),("fastboot","--version")):
        subprocess.run([locate(n,paths),opt],check=True,stdout=subprocess.DEVNULL)
    import unicorn
    require(unicorn.__version__=="2.1.4","install unicorn==2.1.4 in this Python environment")
    print("Mac Xcode / iPhoneOS",sdk,"; ARM64 EFI + ELF, adb, fastboot and Unicorn ready. No device queried.")


def basetools():
    cmds,_,_=native()
    primary=ROOT/"out/ace6"
    with tempfile.NamedTemporaryFile(prefix="mac-basetools-",suffix=".log",dir=primary,delete=False) as log:
        print("Native Mu build log:",log.name,flush=True)
        # Build the host utilities against the macOS SDK with the real Darwin host compiler.
        env=dict(os.environ)
        for v in ("CLANG_BIN","CLANG_HOST_BIN","GCC_PREFIX","HOST_ARCH","CFLAGS","LDFLAGS"):
            env.pop(v,None)
        env["SDKROOT"]=subprocess.check_output(["xcrun","--sdk","macosx","--show-sdk-path"],text=True).strip()
        args=[cmds["gmake"],"-C",str(SOURCE),"-j4","CC="+subprocess.check_output(["xcrun","--sdk","macosx","--find","clang"],text=True).strip(),
              "CXX="+subprocess.check_output(["xcrun","--sdk","macosx","--find","clang++"],text=True).strip(),
              "PYTHON_COMMAND="+sys.executable,*EDK]
        subprocess.run(args,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    require(all(os.access(SOURCE/"bin"/n,os.X_OK) for n in EDK),"incomplete native Mu tools")
    subprocess.run([str(SOURCE/"bin/GenFw"),"--version"],check=True)


@contextmanager
def firmware_tools():
    require(all(os.access(SOURCE/"bin"/n,os.X_OK) for n in EDK),"run basetools first")
    cmds,paths,_=native(); smoke(cmds)
    with tempfile.TemporaryDirectory() as td:
        tools=Path(td)
        for name,exe in {**cmds,"make":cmds["gmake"]}.items():
            (tools/name).symlink_to(exe)
        env=dict(os.environ,PATH=str(tools)+os.pathsep+paths,CLANG_BIN=str(tools)+"/",CLANG_HOST_BIN=str(tools)+"/")
        def run(script,*args):
            subprocess.run([sys.executable,str(TOOLS/script),*map(str,args)],env=env,cwd=ROOT,check=True)
        yield tools,run


def build_allocation(tag):
    from allocation import IMAGE,inspect
    vendor,build=names(False,False,True,tag)
    require(tag,"use a fresh build tag")
    b=ROOT/ACE; mu=ROOT/MU; out=b/("allocation6-"+tag)
    require(not out.exists() and not (mu/"Platforms"/vendor).exists(),"tag already exists")
    with firmware_tools() as (tools,run):
        shared=("--mu",mu,"--usb-log","--build-tag",tag)
        run("stage.py",*shared,"--common",b/"common","--allocation6")
        run("build-fd.py",*shared,"--basetools-bin",SOURCE/"bin","--make-dir",tools)
        out.mkdir(mode=0o700)
        run(ROOT/"devices/ace6/reference/package-stage1.py","--mu",mu,"--fd",
            mu/"Build"/build/"DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd","--fdt",b/"private/runtime.dtb",
            "--output",out/IMAGE,"--purpose","diagnostic")
        m=inspect(tag)
        with (out/"manifest.json").open("x") as f:
            json.dump(m,f,indent=2); f.write("\n")
        # The pinned upstream report describes its original standalone USB-less image.
        # Keep the reviewed container evidence in the allocation-specific report.
        (out/IMAGE).with_suffix(".json").unlink()
    print("Verified standalone EFI image:",out)


def image(kernel,cp,tag,irq_observe=False,root_disk=None,virtual_timer=False):
    names(True,True,True,tag)
    require(tag,"use a fresh build tag")
    with firmware_tools() as (tools,run):
        b=ROOT/ACE; bundle=b/("xnu26-"+tag); out=b/("usb-log-"+tag)
        require(not bundle.exists() and not out.exists(),"tag already has output; previous run preserved")
        shared=("--mu",ROOT/MU,"--usb-log","--build-tag",tag)
        run("loader.py","--common",b/"common","--kernel",kernel,"--launch-checkpoint",cp,"--out",bundle,*(["--ram-root",root_disk] if root_disk else []))
        run("stage.py",*shared,"--common",b/"common","--bundle",bundle,*(["--irq-observe"] if irq_observe else []),*(["--virtual-timer"] if virtual_timer else []))
        run("build-fd.py",*shared,"--basetools-bin",SOURCE/"bin","--make-dir",tools)
        run("package.py",*shared,"--bundle",bundle,"--out",out)
        image_profile(out)
        print("Verified early image only (not booted):",out)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest="mode",required=True)
    for s in ("offline","doctor","basetools"): sub.add_parser(s)
    s=sub.add_parser("image"); s.add_argument("--kernel",type=Path,required=True); s.add_argument("--checkpoint",type=int,choices=[1,2,5,10,11,16,31],required=True); s.add_argument("--tag",required=True)
    s.add_argument("--virtual-timer",action="store_true")
    s.add_argument("--irq-observe",action="store_true")
    s.add_argument("--ram-root",type=Path,help="pinned project stage0 APFS for CP10 or the independent CP31 build")
    q=sub.add_parser("allocation"); q.add_argument("--tag",required=True)
    a=p.parse_args()
    if a.mode=="allocation": build_allocation(a.tag)
    elif a.mode=="image": image(a.kernel.resolve(),a.checkpoint,a.tag,a.irq_observe,a.ram_root.resolve() if a.ram_root else None,a.virtual_timer)
    else: {"offline":offline,"doctor":doctor,"basetools":basetools}[a.mode]()
