"""Compose a PLQ110-only, read-only USB log endpoint after the checkpoint."""

import hashlib
import json
from pathlib import Path
import struct

from board import DEVICE_REV, REFERENCE, ROOT
from hardware import regs
from sources import git, replace_once


LOG = ROOT / "devices/ace6/log"
DRIVER = "usb/dwc3/"
U = "uefi/files/ace6UsbPkg/"


def source(name):
    return git(REFERENCE, "show", f"{DEVICE_REV}:{name}")


def ms_property():
    name = "DeviceInterfaceGUID\0".encode("utf-16-le")
    guid = "{F72FE0D4-CBCB-407D-8814-9ED673D0DD6B}\0".encode("utf-16-le")
    record = struct.pack("<IIH",14+len(name)+len(guid),1,len(name))+name+struct.pack("<I",len(guid))+guid
    return struct.pack("<IHHH",10+len(record),0x100,5,1)+record


def board_mmio(nodes, regions):
    def inside(start, n, entries):
        return any(lo <= start and start+n <= lo+size for lo,size in entries)
    def bank(comp, base, length):
        return any(comp in props.get("compatible",b"").split(b"\0") and "reg" in props and
                   inside(base,length,regs(nodes,name)) for name,props in nodes.items())
    native = [(r["address"],r["bytes"]) for r in regions if r["hob"]=="AddDev" and r["cache"]=="NS_DEVICE"]
    if not (bank(b"qcom,sun-gcc",0x139000,4096) and bank(b"qcom,sun-gcc",0x150000,4096)
            and bank(b"snps,dwc3",0xa600000,0xc704) and bank(b"qcom,usb-m31-eusb2-phy",0x88e3000,0x68)
            and all(inside(a,n,native) for a,n in [(0xa600000,0xd000),(0xa6f8000,4096),
                                                   (0x88e3000,4096),(0x15000000,0x100000)])):
        raise ValueError("runtime USB controller, clock, PHY or native MMIO map differs")
    for base in (0x139000,0x150000):
        if any(r["address"] < base+4096 and r["address"]+r["bytes"] > base for r in regions):
            raise ValueError("USB clock probe would overlap an existing native descriptor")
    heap, = [(r["address"],r["bytes"]) for r in regions if r["name"]=="DXE_Heap" and r["memory_type"]==7]
    if not (0 < heap[0] < sum(heap) <= 1<<32):
        raise ValueError("no confirmed low DMA allocation heap")
    return heap


def add_log(target, nodes, bundle_digest):
    d = target/"Diagnostic"
    regions = json.loads((target/"stage1-layout.json").read_text())["regions"]
    heap, heap_len = board_mmio(nodes,regions)
    memory = target/"Library/MemoryMapLib/MemoryMapLib.c"
    marker = "STATIC EFI_MEMORY_REGION_DESCRIPTOR Regions[] = {\n"
    replace_once(memory,marker,marker+''.join(
        f'  {{"USB_clock_{p:x}", 0x{p:x}ULL, 0x1000ULL, AddDev, 0x1, 0x400ULL, 0xB, NS_DEVICE}},\n'
        for p in (0x139000,0x150000)))

    h = hashlib.sha256((DEVICE_REV+bundle_digest).encode())
    for path in [LOG/n for n in ("LogUsb.h","LogUsb.c","trace.h")]+[Path(__file__),
            ROOT/"devices/ace6/diagnostic-entry.inc",ROOT/"devices/ace6/payload-tail.inc"]:
        h.update(path.read_bytes().replace(b"\r\n",b"\n"))
    token = h.hexdigest()[:16].upper()
    (d/"LogId.h").write_text(f'#define PLQ110_LOG_ID "{token}"\n#define PLQ110_LOG_SERIAL "AC6L{token}"\n')
    for n in ("LogUsb.h","LogUsb.c","trace.h"):
        (d/n).write_bytes((LOG/n).read_bytes())
    provenance = json.loads(source(DRIVER+"source-manifest.json"))
    checks = {r["file"]:r["sha256"] for r in provenance["files"]}
    def put(name, rel, checked=False):
        data=source(rel)
        if checked and hashlib.sha256(data).hexdigest()!=checks[Path(rel).name]:
            raise ValueError("pinned USB source digest differs: "+name)
        p=d/name
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data)
        return p
    for n in ("Dwc3Core.c","Dwc3Endpoint.c","UsbfnDwc3Dxe.c","UsbfnDwc3Dxe.h"):
        put(n,DRIVER+n,True)
    put("Device/Dwc3.h",DRIVER+"Dwc3.h",True)
    put("Library/PlatformUsbfnLib.h",DRIVER+"PlatformUsbfnLib.h",True)
    for n in ("UsbCoreReset.h","UsbGate.h","UsbWrapper.h","UsbContext.h","UsbReport.h"):
        put(n,U+"Include/"+n)
    platform=put("PlatformUsbfnLib.c",U+"Library/PlatformUsbfnLib/PlatformUsbfnLib.c")
    replace_once(platform,"STATIC ACE6_USB_REPORT Report;",
                 "#include <Library/TimerLib.h>\nEFI_GUID gAce6UsbReportProtocolGuid = "
                 "{0xa3a94d3e,0xb7a1,0x4739,{0x91,0x49,0x7a,0x94,0x37,0x6f,0x31,0x63}};\nSTATIC ACE6_USB_REPORT Report;")
    for name,count in (("PlatformUsbfnLib.c",1),("Dwc3Core.c",5),("Dwc3Endpoint.c",3)):
        f=d/name
        s=f.read_text(encoding="utf-8")
        if s.count("gBS->Stall")!=count: raise ValueError("unreviewed controller wait path")
        f.write_bytes(s.replace("gBS->Stall","MicroSecondDelay").encode())
    alloc=f"""#include <Library/UefiBootServicesTableLib.h>
STATIC VOID *LogDmaPages(UINTN Pages) {{
  EFI_PHYSICAL_ADDRESS Address = 0x{heap+heap_len-1:x}ULL;
  if (!Pages || Pages>0x100 || EFI_ERROR(gBS->AllocatePages(AllocateMaxAddress,EfiBootServicesData,Pages,&Address))) return NULL;
  if (Address < 0x{heap:x}ULL || Address > 0x{heap+heap_len:x}ULL-Pages*4096) {{
    gBS->FreePages(Address,Pages); return NULL;
  }}
  return (VOID *)(UINTN)Address;
}}
"""
    (d/"LogDma.h").write_bytes(alloc.encode())
    for n in ("UsbfnDwc3Dxe.c","Dwc3Core.c"):
        replace_once(d/n,'#include "UsbfnDwc3Dxe.h"','#include "UsbfnDwc3Dxe.h"\n#include "LogDma.h"')
        replace_once(d/n,"AllocateAlignedPages (Pages, SIZE_4KB)","LogDmaPages (Pages)")
    original=source(U+"UsbRam/UsbRam.c").decode()
    desc=original[original.index("STATIC UINT8 DevDesc[]"):original.index("STATIC BOOLEAN Configured")]
    setup=original[original.index("STATIC EFI_STATUS StallEndpoint"):original.index("STATIC VOID UploadNext")]
    if setup.count('"ACE6RAM01"')!=1 or '"Ace6 RAM USB"' not in setup: raise ValueError("USB descriptors changed")
    setup=setup.replace('"ACE6RAM01"',"PLQ110_LOG_SERIAL").replace('"Ace6 RAM USB"','"PLQ110 diagnostic log"')
    props="STATIC CONST UINT8 MsProperties[]={"+",".join(map(str,ms_property()))+"};\n"
    (d/"LogDescriptors.inc").write_bytes((props+desc+"\n#define Log(...) ((VOID)0)\n"+setup+"\n#undef Log\n").encode())
    inf=d/"Diagnostic.inf"
    replace_once(inf,"  Diagnostic.c\n","  Diagnostic.c\n  LogUsb.c\n  Dwc3Core.c\n  Dwc3Endpoint.c\n  UsbfnDwc3Dxe.c\n  PlatformUsbfnLib.c\n")
    replace_once(inf,"[LibraryClasses]\n","[LibraryClasses]\n  IoLib\n  UefiLib\n  MemoryAllocationLib\n  DebugLib\n")
    replace_once(inf,"[Protocols]\n","[Protocols]\n  gEfiUsbFunctionIoProtocolGuid\n")
    src=d/"Diagnostic.c"
    replace_once(src,"#include <Uefi.h>",'#include <Uefi.h>\n#define PLQ110_USB_LOG 1\n#include "LogUsb.h"')
    replace_once(src,"  SerialPortWrite ((UINT8 *)Buffer, Length);","  LogUsbRemember ((UINT8 *)Buffer, Length);\n  SerialPortWrite ((UINT8 *)Buffer, Length);")
    replace_once(src,"  if (C == '\\n') {","  LogUsbRemember ((CONST UINT8 *)&C, 1);\n  if (C == '\\n') {")
    descriptor={"format":"AC6LOG1","id":token,"serial":"AC6L"+token,"limit":16384,"timeout_seconds":40}
    (target/"usb-log.json").write_text(json.dumps(descriptor,indent=2)+"\n",encoding="utf-8")
    return descriptor
