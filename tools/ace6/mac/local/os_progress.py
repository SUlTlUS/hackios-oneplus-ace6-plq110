"""Build the isolated fresh PLQ110 OS parent with finite pre-EBS GOP stages."""
import argparse
from dataclasses import dataclass, replace
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path

import os_stage1 as st
import os_package as old
from hardware import read_bounded
from layout import require

PAIR=old.D/"mac-build/rooted-cp20-lMF82VCj/os-progress-7hq1Nx74/pair"
CHILD="7a462aa55c930e0cb0a03b8d515216f9a0553cfccaab9eacf139079a55a308c6"
TREE="86526052785c26adf9ddc53b11082ae19582091faf4c455aae49c5410086223b"
PROFILE="631d486bbce5303cf325d616053a163c1eb7eea347a3a0b74f7d840665b7058d"
GOP=st.TIMER.parent/"os-stage1-gop.h"

@dataclass(frozen=True)
class PairPin:
    pair: Path
    profile_sha256: str
    launch_header_sha256: str
    root_header_sha256: str
    core_tag: str
    core_sha256: str

# A profile digest seals the child, tree, kernel, carrier, size and challenge
# together. The two source headers are independent inputs to the new parent.
# Only named reviewed profiles may be built. The original package is untouched.
HOST_PIN=PairPin(PAIR,PROFILE,old.HEADS["early-loader-contract.h"],old.HEADS["ram-root-profile.h"],
                 old.CORE_TAG,old.CORE_SHA)
BOUNDARY_TAG="oscmxc"
BOUNDARY_SHA="ff226f37ea9d893fc0a1f1bac0d0feedd36e21aabbced375999478618e81f33e"
DISPLAY_SHA="9cebda799356480e70cf07c969593fbce6e3e31593f87484f61ba6066ccd11a1"
REBASED_DISPLAY_SHA="41c92a02284b8f5aa7c70feedd6150559e3c6336b9151aafe9e40f4fbeca7cd1"
BOUNDARY_EBS_SHA="4df574738f334f029432becaa038a2de0ce436dd433d2b15dc8d0ff13ea321d3"
BOUNDARY_PIN=replace(HOST_PIN,core_tag=BOUNDARY_TAG,core_sha256=BOUNDARY_SHA)
BOARD_PIN=PairPin(old.D/"mac-build/rooted-cp20-lMF82VCj/os-board-final-UMV7CVka/pair",
                  "bd2a64b63c389380b8df7e5bcae4bd2efe56145b4f780fbd2c0f014f1172021b",
                  "afed72732b8fa977d156c8d0ef78058ce837ede499a01436ade7ed2600932592",
                  "9c433fbe1a6f9db17496b8d6a464c5a11d65075dbe0564a5bea256228493f7fa",
                  BOUNDARY_TAG,BOUNDARY_SHA)
EXIT_PIN=PairPin(old.D/"mac-build/rooted-cp20-lMF82VCj/os-exit-oSt20dgv/pair",
                 "f4b08e3562912b2b5ee1852ae05c8ed740fffc9aa873d511bccb32fab97da2c4",
                 "afed72732b8fa977d156c8d0ef78058ce837ede499a01436ade7ed2600932592",
                 "ed9e0dd2378989b169669ec81db565b8730b1520142497f7f2e1522ffca761c6",
                 "oscexab","1a5b03c2ae5f2e06df7fef857572259b3eb6cef271a787e254a83ac8584e8b12")
LARGE_PIN=replace(EXIT_PIN,pair=old.D/"mac-build/rooted-cp20-lMF82VCj/os-large-UI5cCUoY/first",
                  profile_sha256="a90b42933f73732422c08278e1dff189af0633f425c3e6901eab6ac886377e3d")
ENTRY_PIN=replace(LARGE_PIN,pair=old.D/"mac-build/rooted-cp20-lMF82VCj/os-native-entry-piR9QK6Z/pair",
                  profile_sha256="5f5abbce68caa4847b954fde7ce2d7044b5a0b72da34a96ba1c92914aa40c3fc",
                  root_header_sha256="81d21be21f307870703cabec3b42075e7c210bdeed5b3dc3def6a1a9d082b2b3")
BSD_PIN=replace(ENTRY_PIN,pair=old.D/"mac-build/rooted-cp20-lMF82VCj/os-bsd-5kS0RZl4/pair",
                profile_sha256="8d110806a86155d7ec36f5de24ebf2c46c424adac46e8ad45c7701c3b277fe2c",
                root_header_sha256="837889a6aa37c22ee7e59bb51061f98c1742cb6dcc763ef2b55e779501cd595d")
CPU_PIN=replace(BSD_PIN,pair=old.D/"mac-build/rooted-cp20-lMF82VCj/os-cpu-Gc4hLDAV/pair",
                profile_sha256="f34c30684d784b944e0a000675e72bd59c33b9b40a19369a3c073c16ebc27d12",
                root_header_sha256="ba6aa4a6fc8f424d37e82731bce967a63db9af365bfd533499f29d4d2e39af82")
OWNER_PIN=replace(CPU_PIN,pair=old.D/"mac-build/rooted-cp20-lMF82VCj/os-owner-0pnfY1wX/pair",
                  profile_sha256="df1c48edf403b5d72cf68baeeb12814a6b27abba69a34d21d2bd2120c547bf2f",
                  root_header_sha256="fbbcbc6dbf61149f168e57b77bfe3a4c9641542422edf947d13a00b31945733f")
BANK_PIN=replace(OWNER_PIN,pair=old.D/"mac-build/rooted-cp20-lMF82VCj/os-bank-hbUzsR61/pair",
                 profile_sha256="1a51e6716214ee39d1b92f137f58a04d2ac45ec3d1dabb4c6ea5cf66b3fa78f3",
                 root_header_sha256="d3d020846dce94a0f26ae59aec0e823a1363115b7246d392253fb2c82e472445")
VIEW_PIN=replace(BANK_PIN,pair=old.D/'mac-build/rooted-cp20-lMF82VCj/os-view-Si1CpVLl/pair',
                 profile_sha256='b5e503278475a5cb88afd33f436aa5615085709a2dc8ec886d8cba68f03e6b6c',
                 root_header_sha256='a6c52f27bad4173a0ef8a2a2e521ffbe954048b5b05208d85e7b2ce64ab04816')
PROOF_PIN=replace(VIEW_PIN,pair=old.D/'mac-build/rooted-cp20-lMF82VCj/os-proof-O3QToA8m/pair',
                  profile_sha256='292aa8dcd17f56eef6623fd7b7c05dc704cf5ec7f246a3657b70d168dd429810',
                  root_header_sha256='c211575c491313352b0db920b023df8f02db3de8f48fa237899f84293d357bc4')
PINS={"osgopa":HOST_PIN, "osgopb":BOUNDARY_PIN, "osgopd":BOARD_PIN, "osxtr":EXIT_PIN, "osxlg":LARGE_PIN,
      "osxen":ENTRY_PIN, "osbsd":BSD_PIN, "oscpua":CPU_PIN, "osown":OWNER_PIN, "osbank":BANK_PIN, "osview":VIEW_PIN, "osproof":PROOF_PIN}

def display_review(raw,rebased):
    digest=hashlib.sha256(raw).hexdigest()
    if digest==DISPLAY_SHA and not rebased:
        return json.loads(raw)
    require(digest==REBASED_DISPLAY_SHA,"unexpected DXE display replay")
    d=json.loads(raw);prior=d.copy()
    require(prior.pop("representative_dxe_load_base")=="0xc4700000" and
            prior.pop("rebased_pe_two_markers_and_fail_closed") is True,
            "missing relocated ARM64 DXE paths")
    require(hashlib.sha256((json.dumps(prior,indent=2)+"\n").encode()).hexdigest()==DISPLAY_SHA,
            "the original DXE display evidence was not preserved")
    return d

def named_pin(tag):
    require(tag in ("osxtr","osxlg","osxen","osbsd","oscpua","osown","osbank","osview","osproof","osaux","osauxpe","osapfs","osufsp","osufsp2","osufsro","osufsro2","osufsro3","osufsro4","osufsro5","osufsro6","osufsro7") or re.fullmatch("osg[a-z0-9]{1,8}",tag),"use a named normal OS candidate")
    if tag=='osufsro7':
        from os_ufsro7_package import pair_pin
        return pair_pin()
    if tag=='osufsro6':
        from os_ufsro6_package import pair_pin
        return pair_pin()
    if tag=='osufsro6':
        from os_ufsro6_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro5':
        from os_ufsro5_package import pair_pin
        return pair_pin()
    if tag=='osufsro6':
        from os_ufsro6_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro5':
        from os_ufsro5_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro4':
        from os_ufsro4_package import pair_pin
        return pair_pin()
    if tag=='osufsro6':
        from os_ufsro6_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro5':
        from os_ufsro5_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro4':
        from os_ufsro4_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro3':
        from os_ufsro3_package import pair_pin
        return pair_pin()
    if tag=='osufsro2':
        from os_ufsro2_package import pair_pin
        return pair_pin()
    if tag=='osufsro':
        from os_ufsro_package import pair_pin
        return pair_pin()
    if tag=='osufsp2':
        from os_ufsp2_package import pair_pin
        return pair_pin()
    if tag=='osufsp':
        from os_ufsp_package import pair_pin
        return pair_pin()
    if tag=='osapfs':
        from os_apfs_package import pair_pin
        return pair_pin()
    if tag=='osauxpe':
        from os_auxpe_package import pair_pin
        return pair_pin()
    if tag=='osaux':
        from os_aux_package import pair_pin
        return pair_pin()
    require(tag in PINS,"no reviewed pair, headers and OS Core pinned for this tag")
    return PINS[tag]

def checked_pair(pin):
    b=old.D/"mac-build"
    require(pin.pair.is_absolute() and pin.pair.resolve(strict=True)==pin.pair and b in pin.pair.parents,
            "OS pair must be a real private build directory")
    require(all(isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v) for v in
                (pin.profile_sha256,pin.launch_header_sha256,pin.root_header_sha256,pin.core_sha256)) and
            re.fullmatch("osc[a-z0-9]{1,12}",pin.core_tag),"incomplete reviewed OS profile pin")
    raw=old.take(pin.pair/"profile.json",8192,pin.profile_sha256);m=json.loads(raw)
    require(m["abi"]==5 and m["selector"]==old.SELECT and m["launch_magic"]=="A6OSLD05" and
            all(re.fullmatch("[0-9a-f]{64}",m[k]) for k in ("efi_sha256","tree_sha256","kernel_sha256","carrier_sha256","root_sha256"))
            and type(m["carrier_bytes"]) is int and (4<<20)<m["carrier_bytes"]<=
            ((32<<20)-old.cp.package.FD_SIZE-288 if 'aux_sha256' in m else (26<<20)) and
            m["root_sha256"]==old.cp.ROOT_SHA256 and re.fullmatch("[0-9a-f]{16}",m["public_run_id"]),
            "wrong sealed ABI5 pair or previously qualified RAM root")
    heads={"early-loader-contract.h":pin.launch_header_sha256,"ram-root-profile.h":pin.root_header_sha256}
    for k,h in heads.items():old.take(pin.pair/"source/devices/ace6"/k,16384,h)
    prior=json.loads(read_bounded(old.PAIR/"profile.json",8192))
    require(m["public_run_id"]!=prior["public_run_id"] and m["efi_sha256"]!=old.CHILD,"challenge or EFI was reused")
    return m,heads

def fresh_profile(tag="osgopa"):
    return checked_pair(named_pin(tag))[0]

def driver_source(large=False):
    one=st.one
    f=read_bounded(st.TIMER.parent/"os-stage1-driver.c",32768).decode()
    g=read_bounded(GOP,32768).decode()
    if large:
        anchor="/* The paired child prints exactly this"
        require(g.count(anchor)==1,"unrecognised child output parser")
        g=g[:g.index(anchor)]+read_bounded(GOP.with_name('os-large-gop.h'),8192).decode()
    f=one(f,'#include "OsTarget.h"','#include "OsTarget.h"\n'+g)
    f=one(f,'  if (NoteAt < sizeof (EarlyNotes))','  OsChildCharacter (Ch);\n  if (NoteAt < sizeof (EarlyNotes))')
    f=one(f,'  LastStage = Stage; LastStatus = Status;', '''  /* Stage 11 follows StartImage. Only the exact pinned child's pre-EBS
     EFI_INVALID_PARAMETER is eligible, and never after the ready line or
     after UEFI has cleared its live system-table BootServices pointer. */
  if (Stage < 11 || (Stage == 11 && Status == EFI_INVALID_PARAMETER &&
      !OsGopSealed && OsStage == 7 && gST && gST->BootServices == gBS && gBS)) {
    OsBeforeError (Stage, Status);
  }
  OsGopClose ();
  LastStage = Stage; LastStatus = Status;''')
    f=one(f,'  return G && G->Mode && G->Mode->Info','  BOOLEAN Match=G && G->Mode && G->Mode->Info')
    f=one(f,'G->Mode->Info->VerticalResolution==2800 && G->Mode->Info->PixelsPerScanLine==1272;',
          'G->Mode->Info->VerticalResolution==2800 && G->Mode->Info->PixelsPerScanLine==1272;\n  if (!Match || !OsGopArm(G)) return FALSE;\n  OsMark(1); return TRUE;')
    f=one(f,'  if (!Parent||!ST||ST->BootServices!=gBS||!gBS||!gDS||!OsMatch()) return EFI_UNSUPPORTED;',
          '  if (!ST||!gBS||ST->BootServices!=gBS||!OsMatch()) return EFI_UNSUPPORTED;\n  if (!Parent||!gDS) OsNormalReset(0,EFI_NOT_READY);')
    for k,orig,repl in (
        (2,'OsNormalReset(2,EFI_COMPROMISED_DATA);','OsNormalReset(2,EFI_ERROR(St)?St:EFI_COMPROMISED_DATA);'),
        (3,'OsNormalReset(3,EFI_COMPROMISED_DATA);','OsNormalReset(3,EFI_ERROR(St)?St:EFI_COMPROMISED_DATA);'),
        (4,'OsNormalReset(5,EFI_CRC_ERROR);','OsNormalReset(5,EFI_CRC_ERROR);'),
        (5,'if (EFI_ERROR(St)||!L) OsNormalReset(7,St);','if (EFI_ERROR(St)||!L) OsNormalReset(7,EFI_ERROR(St)?St:EFI_COMPROMISED_DATA);'),
        (6,'St=OsHighWindow();if (EFI_ERROR(St)) OsNormalReset(10,St);','St=OsHighWindow();if (EFI_ERROR(St)) OsNormalReset(10,St);')):
        f=one(f,orig,repl+'\n  OsMark('+str(k)+');')
    f=one(f,'OsNormalReset(4,St);','OsNormalReset(4,EFI_ERROR(St)?St:EFI_COMPROMISED_DATA);')
    f=one(f,'OsNormalReset(6,St);','OsNormalReset(6,EFI_ERROR(St)?St:EFI_COMPROMISED_DATA);')
    f=one(f,'  St=gBS->StartImage(Child,NULL,NULL);','  OsMark(7);\n  St=gBS->StartImage(Child,NULL,NULL);')
    return f.encode()

def package(tag,create=False):
    pin=named_pin(tag);fresh,heads=checked_pair(pin)
    if tag=="osxtr":
        from os_exit_review import reviewed
        reviewed(pin,fresh,BOARD_PIN)
    if tag=="osxlg":
        from os_large_pair import check
        check(pin,fresh,checked_pair(EXIT_PIN)[0],checked_pair(BOARD_PIN)[0],GOP)
    if tag=="osxen":
        from os_native_entry import check
        check(pin,fresh,checked_pair(LARGE_PIN)[0],
              "e4bfdd0627c8d29760ad43ed59c2f5b693898fc95cde7c798e0b2f5c7283938f")
    if tag=="osbsd":
        from os_bsd_review import review
        review(pin,fresh,checked_pair(ENTRY_PIN)[0],"17a26ef180837ec046de42c2296e7c729b60833dcc0f7c6e76bd0d46fe0e6741",
               pin.pair.parent/"kernel-build.json","ec18915f7e282fa4ec1355a683535523142250ae1eb5073a4ba177410a77e5fb")
    if tag=="oscpua":
        from os_cpu_review import check
        check(pin,fresh,checked_pair(BSD_PIN)[0])
    if tag=="osown":
        from os_owner_package import check_kernel
        check_kernel(pin,fresh,checked_pair(CPU_PIN)[0])
    if tag=="osbank":
        from os_bank_package import check_kernel
        check_kernel(pin,fresh,checked_pair(OWNER_PIN)[0])
    if tag=="osview":
        from os_view_package import check_kernel
        check_kernel(pin,fresh,checked_pair(BANK_PIN)[0])
    if tag=="osproof":
        from os_proof_package import check_kernel
        check_kernel(pin,fresh,checked_pair(VIEW_PIN)[0])
    if tag=="osaux":
        from os_aux_package import check_kernel
        check_kernel(pin,fresh,checked_pair(PROOF_PIN)[0])
    if tag=='osufsro7':
        from os_ufsro7_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro6':
        from os_ufsro6_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro5':
        from os_ufsro5_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro4':
        from os_ufsro4_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro3':
        from os_ufsro3_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro2':
        from os_ufsro2_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsro':
        from os_ufsro_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsp2':
        from os_ufsp2_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osufsp':
        from os_ufsp_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osapfs':
        from os_apfs_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osauxpe'))[0])
    if tag=='osauxpe':
        from os_auxpe_package import check_kernel
        check_kernel(pin,fresh,checked_pair(named_pin('osaux'))[0])
    if pin.core_sha256==BOUNDARY_SHA:
        require(pin.core_tag==BOUNDARY_TAG,"wrong boundary Core tag")
        loc=old.D/"mac-build"/("os-core-"+pin.core_tag)
        e=json.loads(old.take(loc/"ebs-replay.json",8192,BOUNDARY_EBS_SHA))
        d=display_review(read_bounded(loc/"display-replay.json",8192),tag!="osgopb")
        require(e["core_sha256"]==d["core_sha256"]==pin.core_sha256 and e["actual_linked_ebs"] and
                d["linked_arm64_pe"] and d["same_par_after_each"] and d["normal_continuations_on_refusal"] and
                not d["on_device"],"missing actual DXE core-entry and dispatcher receipts")
    # Each board owns its source and constants. Do not import or mutate the
    # frozen osxa package instance used by its independent verifier.
    spec=importlib.util.spec_from_file_location("_plq110_os_progress_package",old.__file__)
    p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
    p.PAIR=pin.pair;p.CHILD=fresh["efi_sha256"];p.TREE=fresh["tree_sha256"];p.KERNEL=fresh["kernel_sha256"]
    p.CARRIER=fresh["carrier_sha256"];p.N=fresh["carrier_bytes"];p.HEADS=heads
    if tag in ('osaux','osauxpe','osapfs','osufsp','osufsp2','osufsro','osufsro2','osufsro3','osufsro4','osufsro5','osufsro6','osufsro7'):p.AUX_SHA=fresh['aux_sha256']
    p.CORE_TAG=pin.core_tag;p.CORE_SHA=pin.core_sha256
    folder=p.D/"mac-build"/("os-progress-source-"+tag)
    source=driver_source(tag in ("osxlg","osxen","osbsd","oscpua","osown","osbank","osview","osproof","osaux","osauxpe","osapfs","osufsp","osufsp2","osufsro","osufsro2","osufsro3","osufsro4","osufsro5","osufsro6","osufsro7"));inf=read_bounded(st.TIMER.parent/"os-stage1-driver.inf",8192)
    if create:
        folder.mkdir(mode=0o700)
        st.save(folder/"os-stage1-driver.c",source);st.save(folder/"os-stage1-driver.inf",inf)
    require(read_bounded(folder/"os-stage1-driver.c",32768)==source and read_bounded(folder/"os-stage1-driver.inf",8192)==inf,
            "generated GOP driver source differs")
    p.DIR=folder
    base=p.target_header
    p.target_header=lambda child:base(child)+('#define PLQ110_OS_RUN_ID "'+fresh["public_run_id"]+'"\n').encode("ascii")
    return p

def run(tag,create=False):
    p=package(tag,create)
    m=p.build(tag) if create else p.inspect(tag)
    require(m["sha256"]["child"]==p.CHILD and m["tree_sha256"]==p.TREE and m["sha256"]["core"]==p.CORE_SHA and
            m["sha256"]["carrier"]==p.CARRIER and m["sha256"]["kernel"]==p.KERNEL and m["headers"]==p.HEADS and m["sha256"]["child"]!=old.CHILD and not m["physical_userland_attested"],
            "fresh package scope differs")
    return m

if __name__=="__main__":
    os.umask(0o077);os.environ["PATH"]=str(old.D/"mac-tools/bin")+os.pathsep+os.environ["PATH"]
    c=argparse.ArgumentParser(description=__doc__);c.add_argument("action",choices=("build","inspect"));c.add_argument("--tag",required=True)
    a=c.parse_args();m=run(a.tag,a.action=="build")
    print(json.dumps({"image":m["sha256"]["image"],"fd":m["sha256"]["fd"],"driver":m["sha256"]["driver"],"bytes":m["bytes"]}))
