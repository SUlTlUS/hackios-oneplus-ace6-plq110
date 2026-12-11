"""Prepare an isolated OS-mode PLQ110 DXE core. This tool has no device interface."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import host
from hardware import read_bounded
from layout import ACE, require, sha

BASE = host.ROOT / ACE
MU = BASE / "mu"
MU_CORE = MU / "Mu_Basecore"
BASE_REV = "64f478939955e45faa632c160ae2a75a5ff7ef7f"
TREE = "df9247dde80c775140780be4df14221cdf8ab412"
CORE = "MdeModulePkg/Core/Dxe"
MAIN = "DxeMain/DxeMain.c"
MAIN_SHA = "3679d1a6fbf77411b6aec6d93ca33f92745a6c0e61c7ddd6192c3e42671332f9"
PARENT = MU / "Platforms/PLQ110UsbLog_rooted20b/ace6Pkg"
TIMER = host.ROOT / "devices/ace6/os-efi-timer.h"
MODULE = "ace6Pkg/OsDxe/DxeMain.inf"
# Preserve Core debug/assert semantics without using the legacy raw framebuffer.
COMPONENT = MODULE+" {\n    <LibraryClasses>\n      SerialPortLib|MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf\n  }"

def one(text, before, after):
    require(text.count(before) == 1, "unexpected isolated core or descriptor source")
    return text.replace(before,after)

def patch_main(data):
    require(hashlib.sha256(data).hexdigest()==MAIN_SHA, "unreviewed DXE main")
    s = data.decode("ascii").replace("\r\n","\n")
    s = one(s, '#include "DxeMain.h"', '#include "DxeMain.h"\n#include "Plq110OsEbs.h"')
    s = one(s, "(EFI_CALCULATE_CRC32)CoreEfiNotAvailableYetArg3,", "(EFI_CALCULATE_CRC32)OsBootCalculateCrc32,")
    i = s.index("\nCoreExitBootServices (")
    j = s.index("\n}\n",i)+3
    p = s[i:j]
    p = one(p,"  EFI_STATUS  Status;", """  EFI_STATUS        Status;
  PLQ110_OS_TIMER   VTimer;

  /* This image deliberately omits Timer Arch, RuntimeDxe and the GIC driver.
     Reject another provider rather than operating an unknown timer. */
  if ((gTimer != NULL) || (gCpu == NULL) || (gCpu->DisableInterrupt == NULL) ||
      (gRuntime != &gRuntimeTemplate) || gRuntime->AtRuntime ||
      (gBS == NULL) || (gDxeCoreST == NULL) || gDxeCoreST->BootServices != gBS ||
      gDxeCoreST->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE ||
      gDxeCoreST->Hdr.HeaderSize != sizeof (EFI_SYSTEM_TABLE) ||
      gBS->CalculateCrc32 != OsBootCalculateCrc32) {
    return EFI_UNSUPPORTED;
  }""")
    p = one(p,"  gTimer->SetTimerPeriod (gTimer, 0);", """  Status = OsTimerQuiesce (&VTimer);
  if (EFI_ERROR (Status)) {
    CoreNotifySignalList (&gEventExitBootServicesFailedGuid);
    return Status;
  }""")
    p = one(p,"  Status = CoreTerminateMemoryMap (MapKey);\n  if (EFI_ERROR (Status)) {",
            """  Status = CoreTerminateMemoryMap (MapKey);
  if (EFI_ERROR (Status)) {
    if (!OsTimerRestore (&VTimer)) {
      Status = EFI_ABORTED;
    }""")
    p = one(p,"  gCpu->DisableInterrupt (gCpu);", """  /* CpuDxe uses its shadow method until the Hardware Interrupt protocol is
     installed. Enforce and read back the real I/F mask on the boot CPU. We
     cannot return to DXE on failure after the memory map is committed. */
  if (EFI_ERROR (gCpu->DisableInterrupt (gCpu)) || !OsInterruptMaskFinal ()) {
    CpuDeadLoop ();
  }""")
    return (s[:i]+p+s[j:]).replace("\n","\r\n").encode("ascii")

def gitcore(*args):
    return subprocess.check_output(["git","-C",str(MU_CORE),*args])

def save(path,data):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with path.open("xb") as f:
        f.write(data)

def install_core(board):
    """Copy the 49 named tracked core files to an OS-only board; never modify Mu source."""
    board=Path(board)
    require(board.name=="ace6Pkg" and board.parent.name.startswith("PLQ110Os"),"an OS-only board is required")
    require(gitcore("rev-parse","HEAD").decode().strip()==BASE_REV and
            gitcore("rev-parse","HEAD:"+CORE).decode().strip()==TREE,"unreviewed Mu core tree")
    gitcore("diff","--cached","--quiet","--",CORE)
    dest=board/"OsDxe"; dest.mkdir(mode=0o700)
    members=gitcore("ls-files","--stage","-z","--",CORE).split(b"\0")[:-1]
    require(len(members)==49,"unexpected Mu core member count")
    for member in members:
        meta,name=member.decode().split("\t"); mode,expected,stage=meta.split()
        require(mode==("100755" if name==CORE+"/Misc/InstallConfigurationTable.c" else "100644") and
                stage=="0" and name.startswith(CORE+"/"), "unreviewed core member")
        data=read_bounded(MU_CORE/name,256<<10)
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==expected,
                "modified Mu core member "+name)
        short=name[len(CORE)+1:]
        save(dest/short,patch_main(data) if short==MAIN else data)
    # MdeModulePkg DEC makes this one header private to its original package.
    extra=read_bounded(MU_CORE/"MdeModulePkg/Core/PrivateInclude/MemoryBin.h",64<<10)
    require(hashlib.sha1(b"blob "+str(len(extra)).encode()+b"\0"+extra).hexdigest()==
            "fd7c12a0db4c7d5d5813b72e52e2ca9bfbfeb0c0","wrong upstream memory bin header")
    save(dest/"MemoryBin.h",extra)
    helper=read_bounded(TIMER,32<<10)
    save(dest/"DxeMain/Plq110OsEbs.h",helper)
    return {"mu_basecore":BASE_REV,"upstream_core_tree":TREE,"copied_files":len(members),
            "patched_main_sha256":sha(dest/MAIN),"board_timer_sha256":sha(TIMER)}

def stage(tag):
    require(re.fullmatch(r"osc[a-z0-9]{1,12}",tag) is not None,"use a fresh osc-prefixed core tag")
    name="PLQ110OsCore_"+tag
    board=MU/"Platforms"/name/"ace6Pkg"; build=MU/"Build"/name
    receipt=BASE/"mac-build"/("os-core-"+tag)
    require(not any(x.exists() for x in (board.parent,build,receipt)),"use an unused private OS core tag")
    board.mkdir(parents=True,mode=0o700); receipt.mkdir(mode=0o700)
    audit=install_core(board)
    for name0 in ("Include/Silicium-stage1.dsc.inc", "Library/MemoryMapLib/MemoryMapLib.c",
                  "Library/MemoryMapLib/MemoryMapLib.inf","Library/PlatformSecLib/PlatformEntry.S",
                  "Library/PlatformSecLib/PlatformSecLib.c","Library/PlatformSecLib/PlatformSecLib.inf"):
        save(board/name0,read_bounded(PARENT/name0,128<<10))
    src=read_bounded(PARENT/"ace6.dsc",8192).decode()
    head,parts=src.rsplit("[Components]",1)
    require(parts.count("MdeModulePkg/Core/Dxe/DxeMain.inf")==1,"wrong source package")
    head=one(head,"Build/ace6UsbLog_rooted20b","Build/"+name)
    head=one(head,"  FLASH_DEFINITION = ace6Pkg/ace6.fdf\n","")
    parts=one(parts,"MdeModulePkg/Core/Dxe/DxeMain.inf",COMPONENT)
    parts=one(parts,"  ace6Pkg/Diagnostic/Diagnostic.inf\n","")
    save(board/"ace6.dsc",(head+"[Components]"+parts).encode())
    return board,build,receipt,audit

def compile_module(board,receipt,module):
    bt=MU_CORE/"BaseTools"
    with host.firmware_tools() as (wrappers,_):
        env=dict(os.environ,WORKSPACE=str(MU),EDK_TOOLS_PATH=str(bt),BASE_TOOLS_PATH=str(bt),
                 EDK_TOOLS_BIN=str(host.SOURCE/"bin"),PYTHON_COMMAND=sys.executable,
                 PYTHONPATH=str(bt/"Source/Python"),CLANG_BIN=str(wrappers)+"/",CLANG_HOST_BIN=str(wrappers)+"/")
        env["PACKAGES_PATH"]=os.pathsep.join([str(MU_CORE),str(MU/"Common/Mu"),str(MU/"Common/Mu_OEM_Sample"),
                                             str(MU/"Silicon/Silicium"),str(board.parent)])
        env["PATH"]=os.pathsep.join([str(host.SOURCE/"bin"),str(bt/"BinWrappers/PosixLike"),str(wrappers),env["PATH"]])
        args=[sys.executable,str(bt/"Source/Python/build/build.py"),"-p","ace6Pkg/ace6.dsc","-m",module,
              "-a","AARCH64","-b","DEBUG","-t","CLANGPDB","-D","FD_BASE=0xA7000000","-D","FD_SIZE=0x400000",
              "-D","FD_BLOCKS=0x400","-D","ENABLE_SECUREBOOT=0","-n","4"]
        with (receipt/"build.log").open("xb") as f: subprocess.run(args,cwd=MU,env=env,stdout=f,stderr=subprocess.STDOUT,check=True)

def build(tag):
    board,builddir,receipt,audit=stage(tag)
    compile_module(board,receipt,MODULE)
    out=builddir/"DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsDxe/DxeMain/OUTPUT/DxeCore.efi"
    pe=read_bounded(out,2<<20)
    from struct import unpack_from
    h=unpack_from("<I",pe,60)[0]
    require(pe[:2]==b"MZ" and pe[h:h+4]==b"PE\0\0" and unpack_from("<H",pe,h+4)[0]==0xaa64,
            "wrong isolated OS core PE")
    save(receipt/"DxeCore.efi",pe)
    audit.update(output_sha256=sha(out),bytes=len(pe),module=MODULE,raw_debug_framebuffer=False,core_only=True,android_container=False,
                 stock_mu_source_modified=False,phone_submissions=0)
    save(receipt/"manifest.json",(json.dumps(audit,indent=2)+"\n").encode())
    return receipt

if __name__=="__main__":
    os.umask(0o077)
    cli=argparse.ArgumentParser(description=__doc__); cli.add_argument("--build-core",required=True,metavar="oscTAG")
    print(build(cli.parse_args().build_core))
