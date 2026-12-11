"""Build and verify the PLQ110 CPU0 live USB log RAM image without device access."""
import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import struct

from hardware import read_bounded
from layout import require
import ios_tree
import os_ios16_package as baseline
import os_launchd_loader as loader
import os_launchd_package as package
import os_native_entry as native

BASE = package.old.D
DEVICE = package.st.TIMER.parent
LOG = DEVICE / 'log'
TAG = 'osios17'
FIRST_IMAGE_SHA = '9d4fca8367493e4ca5494e4079a27e3e66ea3c4fb437724e626e584b324746ff'
SECOND_IMAGE_SHA = '2b4b386584bbc2cd7333aff8fff22e9a889a7f893164293012452ba824ce17a1'
THIRD_IMAGE_SHA = '0fde3e9ef1550e60b22d20484b58b81a11d3a9fff4e00cf201d43817a8a0e78d'
FOURTH_IMAGE_SHA = '62b2c3cee96659f54618797a96aedfcda1e51d4b2ac0f9bede844d31354537f9'
FIFTH_IMAGE_SHA = '235a74f0c02e43c3a762ca9237acc70e90dd0c10071393a5e93855b3c45d4a07'
PROFILES = {
    TAG: (19, 2, baseline.IMAGE_PIN),
    'osios18': (19, 3, FIRST_IMAGE_SHA),
    'osios19': (20, 1, SECOND_IMAGE_SHA),
    'osios20': (20, 2, THIRD_IMAGE_SHA),
    'osios21': (20, 3, FOURTH_IMAGE_SHA),
    'osios22': (21, 1, FIFTH_IMAGE_SHA),
}
CMDLINE = baseline.SPEC.cmdline[:-1].decode('ascii').replace('cpus=8 ', 'cpus=7 ')
SOURCES = ('Dwc3Core.c', 'Dwc3Endpoint.c', 'UsbfnDwc3Dxe.c', 'UsbfnDwc3Dxe.h',
           'Device/Dwc3.h', 'Library/PlatformUsbfnLib.h', 'LogDescriptors.inc', 'LogDma.h',
           'PlatformUsbfnLib.c', 'UsbContext.h', 'UsbCoreReset.h', 'UsbGate.h', 'UsbReport.h', 'UsbWrapper.h')
USB_SOURCES = ('LiveLogUsb.c', 'Dwc3Core.c', 'Dwc3Endpoint.c', 'UsbfnDwc3Dxe.c', 'PlatformUsbfnLib.c')


def driver_sources(source, inf):
    source = package.st.one(
        source.decode(), '#include "OsTarget.h"',
        '#include "OsTarget.h"\nEFI_STATUS Plq110InstallLiveLog(EFI_HANDLE, EFI_SYSTEM_TABLE *);',
    )
    source = package.st.one(
        source, '  OsMark(7);\n  St=gBS->StartImage',
        '  St=Plq110InstallLiveLog(Parent,ST);\n'
        '  if (EFI_ERROR(St)) OsNormalReset(10,St);\n  OsMark(7);\n  St=gBS->StartImage',
    )
    inf = package.st.one(inf.decode(), '  OsLauncher.c\n', '  OsLauncher.c\n' +
                         ''.join(f'  {name}\n' for name in USB_SOURCES))
    inf = package.st.one(inf, '[LibraryClasses]\n',
                         '[LibraryClasses]\n  BaseLib\n  CacheMaintenanceLib\n  DebugLib\n'
                         '  IoLib\n  MemoryAllocationLib\n  PrintLib\n  TimerLib\n  UefiLib\n')
    inf = package.st.one(inf, '[Protocols]\n', '[Protocols]\n  gEfiUsbFunctionIoProtocolGuid\n')
    return source.encode(), inf.encode()


def stage_usb(dest):
    for origin, names in ((package.st.PARENT / 'Diagnostic', SOURCES),
                          (LOG, ('LiveLogUsb.c', 'LiveLogAbi.h', 'LiveLogSnapshot.h'))):
        for name in names:
            path = dest / name
            path.parent.mkdir(mode=0o700, exist_ok=True)
            data = read_bounded(origin / name, 128 << 10)
            if name == 'LogDescriptors.inc':
                data = data.replace(b'PLQ110 diagnostic log', b'PLQ110 live kernel log')
            package.st.save(path, data)


def log_symbols(kernel, root):
    geometry = native.geometry_for(kernel)
    require(geometry['root'] == root, 'live-log geometry differs from the linked kernel')
    mach = loader.pair.bp.MachO(kernel)
    # Check the K90 ABI against the actual linked image. Use static physical
    # addresses derived from this Mach-O. Never translate a host input.
    live = loader.pair.bp.symbol(mach, '_loader_live')
    log_names = ('_loader_log', '_loader_log_len', '_loader_log_ring_at', '_loader_log_wrapped')
    sizes = (1280 << 10, 4, 4, 1)
    log = tuple(loader.pair.bp.symbol(mach, name) for name in log_names)
    count = struct.unpack_from('<I', mach.data, 16)[0]
    offset = 32
    expected = struct.pack('<8Q', 0x214556494c554e58, 0, *log, 256 << 10, 1024 << 10)
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', mach.data, offset)
        if cmd == 25:
            addr, _, start, size = struct.unpack_from('<4Q', mach.data, offset + 24)
            if addr <= live and live + len(expected) <= addr + size:
                pos = start + live - addr
                require(mach.data[pos:pos + len(expected)] == expected, 'unexpected linked K90 log ABI')
                break
        offset += length
    else:
        raise ValueError('linked loader_live record is missing')
    physical = tuple(addr - loader.ol.VIRT + loader.ol.PHYS for addr in log)
    require(all(loader.ol.PHYS <= addr <= root - size for addr, size in zip(physical, sizes))
            and all(addr % min(size, 8) == 0 for addr, size in zip(physical, sizes)),
            'log buffer outside static kernel RAM')
    return dict(zip(('LOG', 'LENGTH', 'CURSOR', 'WRAPPED'), physical))


def decoration(kernel, root):
    symbols = log_symbols(kernel, root)

    def decorate(src, dev, profile):
        native.grant(src, dev, profile)
        shutil.copyfile(LOG / 'LiveLogAbi.h', dev / 'LiveLogAbi.h')
        shutil.copyfile(DEVICE / 'os-live-handoff.h', dev / 'os-live-handoff.h')
        source = src / 'loader.c'
        text = source.read_text()
        anchor = 'static int\nrun_kernel(int have_checkpoint, uint64_t checkpoint)'
        address_defs = ''.join(f'#define PLQ_LIVE_{k}_PA {addr:#x}ULL\n' for k, addr in symbols.items())
        text = package.st.one(text, anchor, address_defs + '#include "../devices/ace6/os-live-handoff.h"\n\n' + anchor)
        text = package.st.one(text, '    PlqLargePhase(9,0);', '    if (!plq110_live_prepare(BS)) return 0;\n    PlqLargePhase(9,0);')
        text = package.st.one(text, '    plq110_os_enter(OS_ENTRY_PA,OS_ARGS_PA,os_slot,',
                              '    plq110_live_run(OS_ENTRY_PA,OS_ARGS_PA,(uintptr_t)os_slot,')
        source.write_text(text)

    return decorate


def tree(*args, **kwargs):
    return ios_tree.make(*args, live_usb=True, **kwargs)


def spec_for(out, kernel_dir, volume_dir, *, tag=TAG):
    batch, slot, previous_image = PROFILES[tag]
    pair = out / 'decorated'
    profile = package.gate.checked_json(pair / 'profile.json', 8192)
    volume = volume_dir / 'manifest.json'
    vman = package.gate.checked_json(volume, 32768)
    kreport = kernel_dir / 'review.json'
    root = pair / 'source/devices/ace6'
    digest = package.gate.sha
    return replace(
        baseline.SPEC, tag=tag, batch=batch, slot=slot, schema='ace6-os-ios-live-usb-v1', live_usb=True,
        dir=out.relative_to(BASE), profile=digest(pair / 'profile.json'),
        previous_image_sha256=previous_image,
        head=digest(root / 'early-loader-contract.h'), root_head=digest(root / 'ram-root-profile.h'),
        efi_sha=profile['efi_sha256'], fwd_asm_sha=digest(out / 'forward-asm.json'),
        carrier_sha=profile['carrier_sha256'], carrier_bytes=profile['carrier_bytes'],
        tree_sha=profile['tree_sha256'], kernel=digest(kernel_dir / 'mach.plq110.launchd.bin'),
        kreport=kreport.relative_to(BASE), kreview=digest(kreport),
        vreport=volume.relative_to(BASE), vreview=digest(volume),
        root_sha=vman['md0_sha256'], root_fnv1a64=int(profile['root_fnv1a64'], 16),
        aux_sha=vman['md1_sha256'], md1_size=int(profile['geometry']['md1_size'], 16),
        md1_pa=int(profile['geometry']['md1'], 16), md1_offset=profile['offsets']['ramdisk1'],
        cmdline=CMDLINE.encode() + b'\0', public_run_id=profile['public_run_id'],
        image_pin='', admission='',
    )


def build(kernel_dir, volume_dir, *, tag=TAG):
    require(CMDLINE != baseline.SPEC.cmdline[:-1].decode('ascii'), 'missing baseline CPU count')
    out, _ = loader.build(kernel_dir, volume_dir, cmdline_str=CMDLINE, tree_fn=tree,
                          prefix='os-live-usb-', live_decorate=decoration)
    spec = spec_for(out, kernel_dir, volume_dir, tag=tag)
    result = package.build_with_spec(spec)
    receipt = replace(spec, image_pin=result['image_sha256'], admission=result['admission_sha256'])
    image, _ = package.verified_with_spec(BASE, receipt)
    require(image == Path(result['image']), 'static image identity differs')
    return dict(result, verified=True)


if __name__ == '__main__':
    os.umask(0o077)
    os.environ['PATH'] = str(BASE / 'mac-tools/bin') + os.pathsep + os.environ['PATH']
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=PROFILES, default=TAG)
    parser.add_argument('--kernel-dir', type=Path, required=True)
    parser.add_argument('--volumes-dir', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.kernel_dir.resolve(strict=True), args.volumes_dir.resolve(strict=True), tag=args.profile), indent=2))
