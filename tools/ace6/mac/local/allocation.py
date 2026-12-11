"""Verify a standalone PLQ110 EFI allocation image and its read-only USB result."""

import hashlib
import json
import lzma
import re
import struct
import zlib

from host import ROOT
from layout import ACE, GOLD, require
from board import MU_REV, REFERENCE, load_module, report
from hardware import allocation_windows, read_bounded, parse_fdt
from profiles import names
from sources import git, verify_reference
from watch_log import CAP, decode_transport, image_profile

IMAGE = "ace6-efi-allocation6.img"
HIGH = 0x900000000
SIZE = 6 << 30
TITLE = "PLQ110 6 GiB EFI allocation diagnostic"
FOOTER = "PLQ110 ALLOC6 RESULT "
MARKERS = (
    TITLE,
    "MAP-ONLY base=900000000 bytes=180000000; no candidate loads/stores.",
    "MAP CHECK pages=6144; sampled 2MiB block boundaries.",
    "ACE6 HIGH-RAM MAP PASS; no RAM access or XNU executed.",
    "HIGH GCD before=Success type=0",
    "LOW payload=C0000000 status=Success",
    "ADD HIGH base=900000000 bytes=180000000; allocator may initialize pages.",
    "ADD HIGH=Success",
    "CLAIM HIGH base=900000000 bytes=180000000 status=Success",
    "OWNERSHIP descriptor=PASS",
    "RELEASE HIGH=Success",
    "RELEASE LOW payload=Success",
    "ACE6 HIGH-RAM ALLOCATION PASS; low/high coexistence verified.",
    FOOTER+"PASS",
)


def decode(lines, token):
    data, proof = decode_transport(lines, token)
    rows = data.decode("ascii").splitlines()
    require(rows.count(TITLE) == 1 and rows[-1:] == [FOOTER+proof["result"]],
            "allocation outcome or diagnostic identity differs")
    if proof["result"] == "PASS":
        require(proof["complete"], "truncated allocation success record")
        # EDK PrintLib may emit upper- or lowercase hex digits in addresses.
        normalize = lambda s: re.sub(r"(?<==)[0-9a-fA-F]+(?= |;|$)",lambda m:m[0].upper(),s)
        actual = [normalize(s) for s in rows]
        expected = [normalize(s) for s in MARKERS]
        require(all(actual.count(s)==1 for s in expected) and
                [actual.index(s) for s in expected]==sorted(actual.index(s) for s in expected),
                "missing, duplicate or out-of-order allocation proof")
    return data,dict(diagnostic="efi-allocation6",**proof)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect(tag):
    verify_reference()
    b=ROOT/ACE; mu=b/"mu"
    vendor,build=names(False,False,True,tag)
    folder=b/("allocation6-"+tag)
    require(tag and folder.is_dir(),"missing private allocation build")
    stage=mu/"Platforms"/vendor/"ace6Pkg"
    info=json.loads(read_bounded(stage/"stage1-layout.json",256<<10))
    native,facts=report(b/"private")
    require(facts==json.loads(read_bounded(stage/"board-inputs.json",256<<10)),"board inputs differ")
    req_true=("ram_alloc_probe","ram_map_probe","no_storage_bds_variable_drivers","no_vendor_binaries")
    req_false=("high_ram_launch","expanded_ram_launch","ram_pattern_probe","ram_root_boot","touch_state_probe")
    require(all(info.get(k) is True for k in req_true) and all(info.get(k) is False for k in req_false)
            and info["mu_revision"]==MU_REV and info["included_modules"]==["SEC","DXE core","PCD","Arm CPU","SimpleFb","Ace6Diagnostic"],
            "a different firmware profile was staged")
    high,=[r for r in info["regions"] if r["name"]=="HighRam_MapOnly"]
    heap,=[r for r in info["regions"] if r["name"]=="DXE_Heap"]
    require((high["address"],high["bytes"],high["hob"],high["resource_type"],high["memory_type"],high["cache"])==
            (HIGH,SIZE,"NoHob",5,0,"WRITE_BACK_XN") and heap["address"]<=0xc0000000 and
            heap["address"]+heap["bytes"]>=0xc4000000 and heap["memory_type"]==7,"allocation range differs")
    descriptor=info["post_allocation_usb_log"]
    token=descriptor["id"]
    require(re.fullmatch(r"[A-F0-9]{16}",token) and descriptor["format"]=="AC6LOG1" and descriptor["limit"]==CAP
            and descriptor["serial"]=="AC6L"+token,"wrong USB profile")
    dtb=read_bounded(b/"private/runtime.dtb",16<<20)
    nodes,_=parse_fdt(dtb)
    regs=load_module(REFERENCE/"stage-uefi.py").memory_regions(native,nodes)
    original_heap,=[r for r in regs if r["name"]=="DXE_Heap"]
    geom=allocation_windows(dtb,read_bounded(b/"private/iomem.txt",4<<20),original_heap["address"],original_heap["bytes"])
    require(geom==info.get("allocation_geometry") and heap["address"]==geom["heap_start"] and
            heap["address"]+heap["bytes"]==geom["heap_end"],"the EFI heap includes an unavailable resource")
    fd=read_bounded(mu/"Build"/build/"DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd",4<<20)
    pack=folder/(IMAGE[:-4]+"-packaging")
    original=git(mu,"show",MU_REV+":BootShim/BootShim.S")
    require(read_bounded(mu/"BootShim/BootShim.S",64<<10)==original,"BootShim source differs")
    source=original.replace(b".quad FD_SIZE         /* Image Size */",
        b".quad FD_SIZE + (_Payload - _Head) /* Complete decompressed Image Size */")
    require(source!=original and read_bounded(pack/"BootShim.S",64<<10)==source,"packaged BootShim source differs")
    shim=read_bounded(pack/"BootShim.bin",4096)
    image=read_bounded(folder/IMAGE,20<<20)
    decoder=zlib.decompressobj(31)
    size,=struct.unpack_from("<I",image,8)
    require(decoder.decompress(image[4096:4096+size],len(shim)+len(fd)+1)==shim+fd and
            decoder.eof and decoder.unused_data==dtb,"unexpected payload, size or device tree")
    structural=load_module(REFERENCE/"package-stage1.py").verify(image,shim,fd,dtb)
    # The factory-baseline image independently binds the original private runtime device tree.
    _,_,gold,cp=image_profile(b/GOLD)
    from device import GOLD_SHA
    require((gold,cp)==(GOLD_SHA,5),"original reference changed")
    old=read_bounded(b/GOLD/"ace6-xnu26-checkpoint5.img",48<<20)
    end=4096+struct.unpack_from("<I",old,8)[0]
    require(old[end-len(dtb):end]==dtb and info["source_fdt_sha256"]==sha(dtb),"reference FDT differs")

    v=load_module(REFERENCE/"verify-stage1-dispatch.py")
    outer=v.files(fd)
    sec=v.only_section(outer[v.SEC][1],0x12)
    records=[struct.pack("<32s2Q",r["name"].encode(),r["address"],r["bytes"]) for r in (heap,high)]
    require(all(sec.count(r)==1 for r in records),"compiled SEC heap or high window differs from reviewed bounds")
    containers=[s for typ,s in outer.values() if typ==0x0b]
    require(len(containers)==1,"unexpected outer FV")
    wrapper,=[raw for typ,_,raw in v.sections(containers[0]) if typ==2]
    off,attr=struct.unpack_from("<HH",wrapper,20)
    require(v.guid(wrapper[4:20])==v.LZMA and 24<=off<len(wrapper) and attr==1,"invalid guided section")
    lc=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=64<<20)
    decoded=lc.decompress(wrapper[off:],max_length=(4<<20)+1)
    require(len(decoded)<=4<<20 and lc.eof and not lc.unused_data,"unexpected nested FV size")
    dispatch=v.verify(fd)
    inner=v.files(v.only_section(decoded,0x17))
    driver=v.only_section(inner[v.DIAG][1],0x10)
    stamp=struct.pack("<5Q",0x31434f4c4c413641,HIGH,SIZE,0xc0000000,64<<20)
    require(driver.count(stamp)==1 and all(s in driver for s in (descriptor["serial"].encode()+b"\0",
            b"getvar:ace6-log",b"FAILread-only diagnostic",TITLE.encode(),(FOOTER+"%a").encode(),
            b"OWNERSHIP descriptor=",b"RELEASE HIGH=",b"RELEASE LOW payload=")) and
            all(s not in driver for s in (b"ACE6WIN1",b"ACE6TGT1",b"ACE6 HIGH-RAM PATTERN PASS",b"LOW kernel=")),
            "compiled diagnostic differs from the allocation-only profile")
    return dict(kind="plq110-efi-allocation-6g",model="PLQ110",build_tag=tag,usb_log=descriptor,
                image=IMAGE,sha256=dict(image=sha(image),fd=sha(fd),shim=sha(shim),diagnostic=sha(driver)),
                geometry=geom,
                includes_xnu=False,includes_userland=False,pattern_test=False,read_only_usb=True,
                dispatch=dispatch,container=structural)
