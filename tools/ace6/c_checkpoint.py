"""Independent eligibility check for the first, fail-closed PLQ110 C checkpoint."""

import struct
import sys

from board import ROOT
from kernel_review import REGIONS,check_early_regions
from mmu import replay_tables

KERNEL="91eabd953488ccf174c4e640b05163e6af8b52eb0c16ed71d1a805b476e24c18"
STUBS=(0xbe3a0020,0xc4800100)
MARKER="PLQ110 first C checkpoint returned on the boot CPU."
BOUNDED_MARKER="PLQ110 bounded C checkpoint returned on the boot CPU."


def require(ok,message):
    if not ok: raise ValueError(message)


def validate_mmu(digest,r,ram_root=False):
    expected=dict(kernel_sha256=KERNEL,host_replay="Unicorn 2.1.4",window="0x900000000",bytes=1<<30,
                  virt="0xfffffff004000000",boot_args="0x90594c000",top="0x905950000",
                  blocks_per_alias=487,table_pages=5,table_pool=["0x9031ce000","0x9031ee000"],
                  write_first="0x9031ce000",write_end="0x9031d20f8",hardware_tested=False)
    if ram_root:
        expected.update(bytes=6<<30,boot_args="0x905d4c000",top="0x905d50000",blocks_per_alias=3047,
                        table_pages=15,write_end="0x9031dc0f8")
    require(digest==KERNEL and r==expected,"unqualified kernel or bootstrap tables for first C checkpoint")


def validate(record,ram_root=False):
    validate_mmu(record["kernel_sha256"],record.get("bootstrap_mmu"),ram_root)
    if ram_root:
        from ram_root_contract import ROOT_SHA256
        require(record.get("ramdisk")=={"sha256":ROOT_SHA256,"bytes":4<<20,"start":"0x90593c000",
                "device_tree":"0x905d3c000"},"wrong PLQ110 RAMDisk placement")
    else:
        require("ramdisk" not in record,"unexpected RAM disk in kernel-only profile")
    require(record.get("early_review")==dict(kernel_sha256=KERNEL,regions={k:v[1] for k,v in REGIONS.items()}),
            "first C checkpoint lacks early vector review")
    proof=record.get("c_return_review",{})
    paths=proof.get("host_replays",[])
    require(proof.get("fail_closed") is True and proof.get("gic_shutdown_excluded") is True and len(paths)==2 and
            all(r.get("checkpoint")==10 and r.get("reason")==2 and r.get("stub_address")==hex(addr) and
                r.get("device_mmio") is False and r.get("cpu_shutdown_entered") is False and
                r.get("hardware_tested") is False for r,addr in zip(paths,STUBS)),"missing first C return review")


def qualify(path,blob,layout,record,sites,ramdisk=b""):
    require(record["kernel_sha256"]==KERNEL,"first C checkpoint requires the reviewed RAM-only kernel")
    ram=str(ROOT/"tools/ace6/mac/ram")
    if ram not in sys.path: sys.path.insert(0,ram)
    from verify import MachO,verify
    from return_replay import replay
    require(verify(path)["loader_jump_direct_targets"]==["_gic_v3_irq_quiesce"],"wrong same-CPU exit")
    m=MachO(path)
    _,body=m.body("_loader_checkpoint")
    # If the requested C stop cannot return, it masks local interrupts and waits.
    # Arm64: msr DAIFSet,#15 / ldp fp,lr,[sp],#16 / wfe / b .-4
    require(body.count(struct.pack("<4I",0xd5034fdf,0xa8c17bfd,0xd503205f,0x17ffffff))==1 and
            m.edges("_loader_checkpoint")=={"_loader_jump"},"checkpoint has an execution fallback")
    record["early_review"]=dict(kernel_sha256=KERNEL,regions=check_early_regions(blob,record))
    if ramdisk:
        import hashlib
        from ram_root_contract import ROOT_SHA256, ROOT_BYTES
        digest=hashlib.sha256(ramdisk).hexdigest()
        require(digest==ROOT_SHA256 and len(ramdisk)==ROOT_BYTES,"unreviewed APFS")
        start=int(record["loaded_end_physical"],0)
        record["ramdisk"]=dict(sha256=digest,bytes=len(ramdisk),start=hex(start),device_tree=hex(start+len(ramdisk)))
    record["bootstrap_mmu"]=replay_tables(blob,record,sites,ramdisk)
    validate_mmu(KERNEL,record["bootstrap_mmu"],bool(ramdisk))
    record["c_return_review"]=dict(fail_closed=True,gic_shutdown_excluded=True,
        host_replays=[replay(path,layout,record["bootstrap_mmu"],stub) for stub in STUBS])
    validate(record,bool(ramdisk))


REVIEWED_C_IMAGES={
    "cacheguard":"63860c2a9b24ca78963e95a7da34f14cfb065669736e53756c5e861251c53a67",
    "rootconfig":"f1ccf344c5f60d13698f07292b50e739186766ac92baefa1c7791bfa88e6ddf0",
    "clockconfig":"b9a937e708150834c077ec5b20036fc9929c4a9bf6815c6fb2ac63be5999a743",
    "platformc":"4e66c9e1040fd67d15babe050046c066da560e57d98c7a87c7ac14394f789bf0",
    "rootdisk":"ece757b0e73a5cad7aeff7acab60eb1f752ac8025dd97feb283c421bd57e8f18",
    "clockcpu":"b670bd896d4fb928ce2d925453673942fd82f8aa3ffd54f6cd343a2c4965fbbe",
    "cproof":"06f5d179f0a116e5477bd2d6e382da8bcfddf2fdbcabe4fc729c70095d8cc31e",
    "irqpair":"0f8e9cce4bca29c24fcc5b9ce2ff4a3f23f6b94fbe40847409d388c8e470c308",
}


def inspect_image(base,profile="cproof"):
    """Read back the exact, separately reviewed CP10 container before a device request."""
    import hashlib,json,zlib
    from board import report
    from hardware import read_bounded
    from package import verify_fd,verify_image
    from watch_log import image_profile
    require(profile in REVIEWED_C_IMAGES,"unreviewed C diagnostic")
    folder=base/("usb-log-"+profile); bundle=base/("xnu26-"+profile)
    token,serial,image_sha,cp=image_profile(folder)
    target={"platformc":11,"clockconfig":31,"rootconfig":31,"cacheguard":16}.get(profile,10)
    require((cp,image_sha)==(target,REVIEWED_C_IMAGES[profile]),
            "unknown first C checkpoint image")
    manifest=json.loads(read_bounded(bundle/"manifest.json",1<<16))
    from checkpoint import ROOT_PROFILES,bundle_target,root_contract
    root=profile in ("rootdisk","rootconfig")
    require((manifest.get("diagnostic") in ROOT_PROFILES)==root and bundle_target(manifest)==target,
            "compiled image uses a different target or root policy")
    kernel_hash=KERNEL
    if target==16:
        from cache_checkpoint import validate as cache_validate,KERNEL as cache_kernel
        cache_validate(manifest["kernel"]);kernel_hash=cache_kernel
    else:
        validate(manifest["kernel"],root)
    _,facts=report(base/"private")
    require(manifest["inputs"]==facts and manifest["checkpoints"]==([target] if root or target in (11,16,31) else [999,10]) and
            manifest["launch_checkpoint"]==target,"C checkpoint manifest or board changed")
    fd=read_bounded(base/"mu/Build"/("ace6UsbLog_"+profile)/"DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd",4<<20)
    xnup=read_bounded(bundle/"ace6-xnu26.xnup",49_000_000)
    efi=read_bounded(bundle/"ace6-xnu26.efi",2<<20)
    sha=lambda d: hashlib.sha256(d).hexdigest()
    require(sha(xnup)==manifest["sha256"]["ace6-xnu26.xnup"] and sha(efi)==manifest["sha256"]["ace6-xnu26.efi"],
            "C checkpoint bundle changed")
    if root:
        contract=root_contract(target)
        contract.inspect_payload(xnup)
        contract.verify_component(efi)
    else:
        sections={}
        at=8
        while at+24<=len(xnup):
            name,n,reserved=struct.unpack_from("<16sII",xnup,at);at+=24
            if not any(name):
                require(n==reserved==0 and at==len(xnup),"unexpected XNUP terminator")
                break
            key=name.rstrip(b"\0")
            require(name==key.ljust(16,b"\0") and key not in sections and not reserved and 0<n<=len(xnup)-at,
                    "unknown XNUP section")
            sections[key]=memoryview(xnup)[at:at+n];at+=(n+15)&~15
        require(set(sections)=={b"kernel",b"cmdline",b"checkpoint"} and sha(sections[b"kernel"])==kernel_hash and
                bytes(sections[b"cmdline"])==b"cpus=1 bootcpu=0\0" and bytes(sections[b"checkpoint"])==b"1\0",
                "unreviewed kernel, root volume or fallback in CP10 container")
    img=read_bounded(folder/f"ace6-xnu26-checkpoint{target}.img",32<<20)
    dtb=read_bounded(base/"private/runtime.dtb",16<<20)
    ksize=struct.unpack_from("<I",img,8)[0]
    decoder=zlib.decompressobj(31)
    body=decoder.decompress(img[4096:4096+ksize],len(fd)+len(xnup)+4097)
    require(decoder.eof and decoder.unused_data==dtb,"wrong CP10 carrier or runtime FDT")
    shim=body[:len(body)-len(fd)-len(xnup)]
    verify_image(img,shim,fd,xnup,dtb)
    verify_fd(fd,efi,True,usb_id=token,checkpoint=target,irq_observe=profile in ("irqpair","clockcpu","clockconfig","rootconfig","cacheguard"),
              ram_root=root,virtual_timer=profile in ("clockcpu","clockconfig"))
    return token,serial,image_sha
