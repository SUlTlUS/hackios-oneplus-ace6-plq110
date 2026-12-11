#!/usr/bin/env python3
"""Stage a PLQ110 DXE allocation diagnostic or a returning XNU entry checkpoint."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from board import ROOT, REFERENCE, MU_REV, load_module, report
from checkpoint import ROOT_PROFILES, bundle_target, root_contract
from hardware import allocation_windows, check_dtb, check_iomem, covered, parse_fdt, read_bounded
from sources import common_file, copy_reference, digest, git, replace_once, verify_reference
from usb_stage import add_log
from profiles import names


def stage(common, mu, inputs, bundle=None, result_screen=False, usb_log=False, build_tag="", allocation6=False, irq_observe=False, virtual_timer=False):
    irq_observe = irq_observe or virtual_timer
    verify_reference()
    if git(mu, "rev-parse", "HEAD").decode().strip() != MU_REV:
        raise ValueError("Mu checkout differs from the pinned Ace 6 base")
    if allocation6 and (bundle or result_screen or not usb_log or not build_tag):
        raise ValueError("the standalone allocation test requires a tagged USB log and no kernel bundle")
    result_screen = result_screen or (usb_log and not allocation6)
    if result_screen and not bundle:
        raise ValueError("the result screen requires the XNU checkpoint bundle")
    vendor, build_name = names(bool(bundle),result_screen,usb_log,build_tag)
    target = mu / "Platforms" / vendor / "ace6Pkg"
    if target.exists():
        raise ValueError("board package already exists; use a fresh Mu build tree")
    layout, facts = report(inputs)
    dtb = inputs / "runtime.dtb"
    nodes, _ = parse_fdt(read_bounded(dtb, 16 << 20))
    if not any(b"arm,psci-1.0" in p.get("compatible", b"").split(b"\0") and
               p.get("method") == b"smc\0" for p in nodes.values()):
        raise ValueError("PSCI SMC reboot is not declared by the runtime FDT")
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        board = tmp / "devices/ace6"
        files = git(REFERENCE, "ls-tree", "-r", "--name-only", "HEAD", "--", "uefi/files/ace6Pkg").decode().splitlines()
        copy_reference(board, files + ["stage-uefi.py", "preflight.py", "validate-early-payload.py",
                                      "early-loader-contract.h", "ram-root-profile.h"])
        common_file(common, "tools/soc-args.py", tmp / "tools/soc-args.py")
        dest = tmp / "xnuloader/return-path.h"
        dest.parent.mkdir()
        dest.write_bytes((REFERENCE / "patches/kernel-files/xnuloader/return-path.h").read_bytes())
        src = board / "uefi/files/ace6Pkg/Diagnostic/Diagnostic.c"
        body = src.read_text(encoding="utf-8")
        marker = "EFI_STATUS EFIAPI Ace6DiagnosticEntry ("
        if body.count(marker) != 1:
            raise ValueError("diagnostic entry point changed")
        entry = ROOT/"devices/ace6"/("allocation6-entry.inc" if allocation6 else "diagnostic-entry.inc")
        src.write_bytes(body[:body.index(marker)].encode() + entry.read_bytes())
        replace_once(src.with_name("Diagnostic.inf"), "[LibraryClasses]\n", "[LibraryClasses]\n  TimerLib\n")
        replace_once(src, "STATIC VOID ReturnPathTest (VOID)", "STATIC VOID __attribute__((unused)) ReturnPathTest (VOID)")
        script = board / "stage-uefi.py"
        replace_once(script, "target=mu/'Platforms/OnePlus/ace6Pkg'", f"target=mu/'Platforms/{vendor}/ace6Pkg'")
        args = ["--ram-alloc-probe"]
        c_stop = bundle is not None and json.loads((bundle/"manifest.json").read_text()).get("launch_checkpoint",1) in (10,11,16,31)
        if allocation6 or c_stop:
            native_regions = load_module(REFERENCE/"stage-uefi.py").memory_regions(layout,nodes)
            heap, = [r for r in native_regions if r["name"]=="DXE_Heap"]
            geometry = allocation_windows(read_bounded(dtb,16<<20),read_bounded(inputs/"iomem.txt",4<<20),
                                          heap["address"],heap["bytes"])
            anchor = "heap['bytes']=min(heap['bytes'],bank[0]+bank[1]-heap['address'])"
            replace_once(script,anchor,anchor+f"\n    heap['bytes']=min(heap['bytes'],{geometry['heap_end']}-heap['address'])")
        if irq_observe:
            if not (c_stop and usb_log and build_tag and json.loads((bundle/"manifest.json").read_text())["launch_checkpoint"] in (10,16,31)):
                raise ValueError("interrupt survey requires the separately reviewed C checkpoint profile")
            from irq_observe import board_inputs
            survey=board_inputs(nodes,native_regions)
            header=(ROOT/"devices/ace6/gic-observe.inc").read_text()
            cache_return=json.loads((bundle/"manifest.json").read_text())["launch_checkpoint"]==16
            if cache_return:
                from cache_checkpoint import CPU_GUARD
                probe=(ROOT/"devices/ace6/cpu-cache-observe.inc").read_text()
                mark='  for (UINT32 S=0; S<14; ++S) if (Have & (1U<<S))'
                if probe.count(mark)!=1: raise ValueError("cache observer changed")
                check=r'''  Ok = Ok && Midr==0x514f0014 && Mpidr==0x80000000 && Old==2 && Have==7 &&
       Clidr==0x2000023 && Kctl==0 && Dfr==0xf010305709ULL && Mfr==0x1221011112101011ULL &&
       Isa==0x1221111110212120ULL && Ccs[0]==0xff0000001aULL && Ccs[1]==0x1ff0000001aULL &&
       Ccs[2]==0x3fff0000005aULL && (INV_RD(ICC_SRE_EL1)&1) && !INV_RD(ICC_IGRPEN1_EL1) &&
       INV_RD(ICC_RPR_EL1)==0xff && !INV_RD(ICC_AP1R0_EL1);
  if (Ok) Line ("MARKER\r\n");
'''.replace("MARKER",CPU_GUARD)
                header+="\n"+probe.replace(mark,check+mark)
            if virtual_timer:
                header+="\n"+(ROOT/"devices/ace6/cpu-cache-observe.inc").read_text()+"\n"+(ROOT/"devices/ace6/virtual-timer.inc").read_text()
            marker="EFI_STATUS EFIAPI Ace6DiagnosticEntry ("
            replace_once(src,marker,header+"\n"+marker)
            replace_once(src,"    LaunchEarlyLoader (Image);",
                         '    if (GicObserve ("BEFORE")' + (' && CpuCacheObserve () && VtimerProbe ()' if virtual_timer else ' && CpuCacheObserve ()' if cache_return else '') +
                         ') {\n      LaunchEarlyLoader (Image);\n      GicObserve ("AFTER");\n    }')
        if allocation6:
            replace_once(script, "high_bytes = 0x180000000 if args.expanded_ram_launch else 0x40000000",
                         "high_bytes = 0x180000000")
            replace_once(script, "#define ACE6_RAM_PROBE_BYTES 0x40000000ULL", "#define ACE6_RAM_PROBE_BYTES 0x180000000ULL")
            # This kernel runs entirely in the high window. Omit the legacy low-kernel probe.
            original=src.read_text(encoding="utf-8")
            start=original.index("STATIC VOID HighRamAllocationProbe (VOID)")
            end=original.index("#endif\n\n#if ACE6_LAUNCH_ENABLED\n// Read at runtime",start)
            replace_once(src,original[start:end],"")
        if bundle:
            manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
            checkpoint = bundle_target(manifest)
            ram_root=manifest.get("diagnostic") in ROOT_PROFILES
            if ram_root and checkpoint==10 and irq_observe: raise ValueError("root carrier and GIC survey are separate diagnostics")
            if checkpoint==16:
                if ram_root or not irq_observe or virtual_timer or not usb_log:
                    raise ValueError("CP16 requires the no-disk, passive CPU and IRQ observers")
                ref="choices=(0,999,1,2,3,4,5,11,21,50,51,54,56,60,70,71,72,73,74,75),default=999"
                replace_once(script,ref,"choices=(16,),required=True")
            if checkpoint == 31:
                if not (irq_observe and usb_log) or virtual_timer==ram_root:
                    raise ValueError("CP31 requires the isolated IRQ survey and its profile-specific timer policy")
                ref="choices=(0,999,1,2,3,4,5,11,21,50,51,54,56,60,70,71,72,73,74,75),default=999"
                replace_once(script,ref,"choices=(31,),required=True")
            if checkpoint == 10:
                replace_once(script,"choices=(0,999,1,2,3,4,5,11,","choices=(10,")
            if checkpoint != 1:
                if not usb_log or not build_tag:
                    raise ValueError("this checkpoint requires a separate tagged USB log build")
                # This generated copy stages only its inspected release target.
                replace_once(script, "args.checkpoint not in (999,1,5,11,21,74)", f"args.checkpoint != {checkpoint}")
            efi, xnup = bundle / "ace6-xnu26.efi", bundle / "ace6-xnu26.xnup"
            if (manifest["inputs"] != facts or
                    any(manifest["sha256"][p.name] != digest(p) for p in (efi, xnup))):
                raise ValueError("bundle inputs or artifacts changed; rebuild the matched pair")
            kernel_region = next(e["properties"]["reg"]["hex"] for e in layout["memory_nodes"]
                                 if e["properties"]["mem-label"]["ascii"] == "Kernel")
            region = next(r for r in load_module(REFERENCE / "stage-uefi.py").memory_regions(layout, nodes)
                          if r["name"] == "Kernel")
            if (bytes.fromhex(kernel_region) != bytes.fromhex("00000000a80000000000000010000000")
                    or (region["hob"], region["resource_type"], region["memory_type"], region["cache"])
                    != ("AddMem", 0, 0, "WRITE_BACK_XN")):
                raise ValueError("XBL does not reserve the expected Android kernel range")
            banks, reserved = check_dtb(read_bounded(dtb, 16 << 20))
            linux = check_iomem(read_bounded(inputs / "iomem.txt", 4 << 20))
            if (not all(covered(view, 0xa8000000, 0x10000000) for view in (banks, linux)) or
                    any(n and lo < 0xb8000000 and lo+n > 0xa8000000 for lo,n in reserved)):
                raise ValueError("Android kernel carrier conflicts with the runtime FDT")
            replace_once(script, "['python3',str(check)", "[__import__('sys').executable,str(check)")
            # Only the small EFI lives in the FV. The complete XNUP is carried by LK.
            replace_once(script, "(assets/'payload.xnup').write_bytes(payload)", "# XNUP remains in the Android Image tail")
            replace_once(script, "FILE FREEFORM = D7E389F2-245D-4E69-991F-C5A1F7C205D6 {\n  SECTION RAW = ace6Pkg/Assets/payload.xnup\n}\n", "")
            inc = (ROOT / "devices/ace6/payload-tail.inc").read_text(encoding="utf-8")
            if result_screen:
                inc += "\n#define PLQ110_RESULT_SCREEN 1\n" + (ROOT / "devices/ace6/result-screen.inc").read_text(encoding="utf-8")
                replace_once(src, "Status = gBS->StartImage (Child, NULL, NULL);",
                             "Status = gBS->StartImage (Child, NULL, NULL);\n  CheckpointPassed = (Status == EFI_SUCCESS && LaunchStamp[1] == ACE6_LAUNCH_CHECKPOINT);")
            replace_once(src, "STATIC VOID LaunchEarlyLoader", f"#define PLQ110_XNUP_BYTES {xnup.stat().st_size}ULL\n{inc}\nSTATIC VOID LaunchEarlyLoader")
            replace_once(src, "  STATIC EFI_GUID PayloadGuid = {0xd7e389f2,0x245d,0x4e69,{0x99,0x1f,0xc5,0xa1,0xf7,0xc2,0x05,0xd6}};\n", "")
            replace_once(src, "GetSectionFromAnyFv (&PayloadGuid, EFI_SECTION_RAW, 0, &Payload, &PayloadBytes)", "GetImagePayload (&Payload, &PayloadBytes)")
            replace_once(src, "FV payload=%r", "Image payload=%r")
            replace_once(src, "gBS->FreePool (Payload); Payload = NULL;", "Payload = NULL;")
            replace_once(src, "  if (Payload) gBS->FreePool (Payload);\n", "")
            fdf = board / "uefi/files/ace6Pkg/ace6.fdf"
            replace_once(fdf, "0x00000000|$(FD_SIZE)", "0x00000000|0x003ff000")
            replace_once(fdf, "FV = FVMAIN_COMPACT\n", "FV = FVMAIN_COMPACT\n0x003ff000|0x1000\nDATA = {0x41,0x43,0x36,0x54,0x41,0x49,0x4c,0x31}\n")
            replace_once(board / "uefi/files/ace6Pkg/ace6.dsc", "Build/ace6Pkg",
                         "Build/"+build_name)
            args = ["--high-ram-launch", "--early-loader", str(efi), "--early-payload", str(xnup), "--checkpoint", str(checkpoint)]
            if ram_root:
                contract=root_contract(checkpoint)
                contract.inspect_payload(xnup)
                contract.prepare_stage_files(board)
                args.extend(["--expanded-ram-launch","--ram-root-boot"])
        else:
            replace_once(board / "uefi/files/ace6Pkg/ace6.dsc", "Build/ace6Pkg", "Build/"+build_name)
        # Generated stage only. The public reference and the K90 loader remain unchanged.
        config = tmp / "native.json"
        config.write_text(json.dumps(layout), encoding="utf-8")
        subprocess.run([sys.executable, str(board / "stage-uefi.py"), "--mu", str(mu),
                        "--layout", str(config), "--fdt", str(dtb), *args,
                        "--iomem", str(inputs / "iomem.txt")], check=True)
    if usb_log:
        profile_digest=digest(target/"Diagnostic/Diagnostic.c") if allocation6 else digest(bundle/"manifest.json")
        if irq_observe:
            profile_digest=hashlib.sha256((profile_digest+digest(target/"Diagnostic/Diagnostic.c")).encode()).hexdigest()
        descriptor = add_log(target,nodes,profile_digest)
        layout_file = target/"stage1-layout.json"
        record = json.loads(layout_file.read_text(encoding="utf-8"))
        record["no_storage_usb_bds_variable_drivers"] = False
        record["no_storage_bds_variable_drivers"] = True
        record["post_allocation_usb_log" if allocation6 else "post_checkpoint_usb_log"] = descriptor
        if allocation6 or c_stop:
            record["allocation_geometry"]=geometry
        if irq_observe: record["irq_observe"]=survey
        if virtual_timer: record["virtual_timer"]={"ppi":27,"group1_enabled":False,"gic_writes":0,"deadline_ms":10}
        record["usb_log_clock_probe_pages"] = ["0x139000","0x150000"]
        layout_file.write_text(json.dumps(record,indent=2)+"\n",encoding="utf-8")
    (target / "board-inputs.json").write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    if bundle:
        (target / "bundle-sha256.txt").write_text(digest(bundle / "manifest.json") + "\n", encoding="ascii")
    return target


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--common", required=True, type=Path)
    p.add_argument("--mu", required=True, type=Path)
    p.add_argument("--inputs", type=Path, default=ROOT / "out/ace6/private")
    p.add_argument("--bundle", type=Path, help="stage the XNU entry checkpoint using a loader.py output directory")
    p.add_argument("--result-screen", action="store_true", help="keep a large PASS or STOP visible for 30 seconds")
    p.add_argument("--usb-log", action="store_true", help="serve the bounded transcript after the checkpoint")
    p.add_argument("--virtual-timer",action="store_true",help="measure a private boot-CPU timer deadline with PPI27 disabled")
    p.add_argument("--irq-observe", action="store_true", help="read the boot CPU GIC state around the C checkpoint")
    p.add_argument("--allocation6", action="store_true", help="claim and release the 6 GiB window with no kernel")
    p.add_argument("--build-tag", default="", help="keep a separate stage and FD for this USB log build")
    a = p.parse_args()
    try:
        print(stage(a.common.resolve(), a.mu.resolve(), a.inputs.resolve(), a.bundle.resolve() if a.bundle else None,
                    a.result_screen, a.usb_log, a.build_tag, a.allocation6, a.irq_observe, a.virtual_timer))
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        p.exit(1, f"stage: {e}\n")


if __name__ == "__main__":
    main()
