#!/usr/bin/env python3
"""Extract Ace 6 stock Qualcomm DXE binaries, DEPEX sections, and RAW configs from uefi.img."""
import hashlib
import json
import lzma
from pathlib import Path
import struct
import uuid

ROOT = Path(__file__).resolve().parents[4]
UEFI_IMG = ROOT / 'out/ace6/private/uefi.img'
OUT_DIR = ROOT / 'out/ace6/mu/Binaries/ace6'

REQUIRED_DXES = (
    'EnvDxeEnhanced',
    'ShmBridgeDxeLA',
    'ScmDxeCompat',
    'TzDxeLA',
    'ChipInfo',
    'PlatformInfoDxeDriver',
    'DALSys',
    'HALIOMMU',
    'HWIODxeDriver',
    'I2C',
    'DALTLMM',
    'Qup',
    'PmicDxe',
    'UFSDxe',
    'CmdDbDxe',
    'PwrUtilsDxe',
    'RpmhDxe',
    'NpaDxe',
    'ULogDxe',
    'MailboxDxe',
    'QcomScmiDxe',
    'VcsDxe',
    'ClockDxe',
    'SPMI',
    'ICBDxe',
    'SmemDxe',
    'RscDxe',
    'PmicGlinkDxe',
    'UsbPwrCtrlDxe',
    'UsbfnDwc3Dxe',
    'UsbDeviceDxe',
    'UsbConfigDxe',
    'UsbInitDxe',
)


def parse_fv(fv: bytes) -> list[dict]:
    if len(fv) < 0x48 or fv[0x28:0x2c] != b'_FVH':
        return []
    hdr_len = struct.unpack_from('<H', fv, 0x30)[0]
    ext_off = struct.unpack_from('<H', fv, 0x34)[0]
    fv_len = struct.unpack_from('<Q', fv, 0x20)[0]
    if ext_off:
        ext_sz = struct.unpack_from('<I', fv, ext_off + 16)[0]
        off = (ext_off + ext_sz + 7) & ~7
    else:
        off = (hdr_len + 7) & ~7

    entries = []
    limit = min(fv_len, len(fv))
    while off + 24 <= limit:
        gb = fv[off:off + 16]
        if gb == b'\xff' * 16 or gb == b'\x00' * 16:
            break
        guid = str(uuid.UUID(bytes_le=gb)).upper()
        ftype = fv[off + 18]
        attrs = fv[off + 19]
        size = int.from_bytes(fv[off + 20:off + 23], 'little')
        hdr_sz = 24
        if attrs & 0x01:  # FFS_ATTRIB_LARGE_FILE
            if off + 32 > limit:
                break
            size = struct.unpack_from('<Q', fv, off + 24)[0]
            hdr_sz = 32
        if size < hdr_sz or off + size > limit:
            break

        sections = {}
        sec_off = off + hdr_sz
        end_off = off + size
        while sec_off + 4 <= end_off:
            ssz = int.from_bytes(fv[sec_off:sec_off + 3], 'little')
            stype = fv[sec_off + 3]
            shdr = 4
            if ssz == 0xffffff:
                if sec_off + 8 > end_off:
                    break
                ssz = struct.unpack_from('<I', fv, sec_off + 4)[0]
                shdr = 8
            if ssz < shdr or sec_off + ssz > end_off:
                break
            payload = fv[sec_off + shdr:sec_off + ssz]
            sections.setdefault(stype, []).append(payload)
            sec_off = ((sec_off + ssz) + 3) & ~3

        ui_name = ''
        if 0x15 in sections:
            ui_name = sections[0x15][0].decode('utf-16le', errors='ignore').rstrip('\x00').strip()
        entries.append({
            'guid': guid,
            'ftype': ftype,
            'ui_name': ui_name,
            'pe32': sections.get(0x10, [None])[0],
            'depex': sections.get(0x13, [None])[0],
            'raw': sections.get(0x19, [None])[0],
        })
        off = ((off + size) + 7) & ~7
    return entries


def validate_pe32_arm64(pe: bytes, name: str) -> str:
    if len(pe) < 0x100 or pe[:2] != b'MZ':
        raise ValueError(f'{name}: missing MZ header')
    lfanew = struct.unpack_from('<I', pe, 0x3c)[0]
    if lfanew + 0x60 > len(pe) or pe[lfanew:lfanew + 4] != b'PE\x00\x00':
        raise ValueError(f'{name}: missing PE signature')
    machine = struct.unpack_from('<H', pe, lfanew + 4)[0]
    if machine != 0xaa64:
        raise ValueError(f'{name}: unexpected machine 0x{machine:04x} (expected 0xaa64)')
    subsystem = struct.unpack_from('<H', pe, lfanew + 0x18 + 0x44)[0]
    if subsystem == 10:
        return 'UEFI_APPLICATION'
    if subsystem == 12:
        return 'DXE_RUNTIME_DRIVER'
    return 'DXE_DRIVER'


def decompress_fvs(img_bytes: bytes) -> list[tuple[int, bytes]]:
    fvs = []
    pos = 0
    while True:
        idx = img_bytes.find(b'\x5d\x00\x00', pos)
        if idx < 0:
            break
        try:
            dec = lzma.decompress(img_bytes[idx:])
            if len(dec) > 100000 and b'_FVH' in dec[:4096]:
                fv_off = dec.index(b'_FVH') - 0x28
                if fv_off >= 0:
                    fvs.append((idx, dec[fv_off:]))
        except Exception:
            pass
        pos = idx + 1
    if not fvs:
        raise RuntimeError(f'No LZMA FVs found in {UEFI_IMG}')
    return fvs


def extract() -> dict:
    img_bytes = UEFI_IMG.read_bytes()
    img_sha = hashlib.sha256(img_bytes).hexdigest()
    fvs = decompress_fvs(img_bytes)

    drivers_dir = OUT_DIR / 'Drivers'
    raw_dir = OUT_DIR / 'RawFiles'
    drivers_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)

    drivers_manifest = {}
    raw_manifest = {}

    for fv_off, fv_bytes in fvs:
        for ent in parse_fv(fv_bytes):
            name = ent['ui_name']
            if not name:
                continue
            safe_name = name.replace('/', '_')
            if ent['pe32'] is not None:
                pe = ent['pe32']
                mod_type = validate_pe32_arm64(pe, safe_name)
                if ent['ftype'] == 0x05:
                    mod_type = 'DXE_CORE'
                ddir = drivers_dir / safe_name
                ddir.mkdir(parents=True, exist_ok=True)
                efi_path = ddir / f'{safe_name}.efi'
                efi_path.write_bytes(pe)
                bin_lines = [f'  PE32|{safe_name}.efi|*']
                if ent['depex'] is not None:
                    (ddir / f'{safe_name}.depex').write_bytes(ent['depex'])
                    bin_lines.append(f'  DXE_DEPEX|{safe_name}.depex|*')
                inf_text = (
                    '[Defines]\n'
                    '  INF_VERSION                    = 0x0001001B\n'
                    f'  BASE_NAME                      = {safe_name}\n'
                    f'  FILE_GUID                      = {ent["guid"]}\n'
                    f'  MODULE_TYPE                    = {mod_type}\n'
                    '  VERSION_STRING                 = 1.0\n\n'
                    '[Binaries.AARCH64]\n'
                    + '\n'.join(bin_lines) + '\n'
                )
                inf_path = ddir / f'{safe_name}.inf'
                inf_path.write_text(inf_text)
                drivers_manifest[safe_name] = {
                    'guid': ent['guid'],
                    'ftype': ent['ftype'],
                    'module_type': mod_type,
                    'fv_offset': f'0x{fv_off:x}',
                    'pe_bytes': len(pe),
                    'pe_sha256': hashlib.sha256(pe).hexdigest(),
                    'has_depex': ent['depex'] is not None,
                    'inf_relpath': f'Binaries/ace6/Drivers/{safe_name}/{safe_name}.inf',
                }
            elif ent['ftype'] == 0x02 and ent['raw'] is not None:
                raw_bytes = ent['raw']
                rpath = raw_dir / safe_name
                rpath.write_bytes(raw_bytes)
                raw_manifest[safe_name] = {
                    'guid': ent['guid'],
                    'fv_offset': f'0x{fv_off:x}',
                    'bytes': len(raw_bytes),
                    'sha256': hashlib.sha256(raw_bytes).hexdigest(),
                    'relpath': f'Binaries/ace6/RawFiles/{safe_name}',
                }

    missing = [d for d in REQUIRED_DXES if d not in drivers_manifest]
    if missing:
        raise RuntimeError(f'Missing required QCOM DXEs in {UEFI_IMG}: {missing}')

    manifest = {
        'source_image': str(UEFI_IMG),
        'source_sha256': img_sha,
        'driver_count': len(drivers_manifest),
        'raw_file_count': len(raw_manifest),
        'drivers': dict(sorted(drivers_manifest.items())),
        'raw_files': dict(sorted(raw_manifest.items())),
    }
    (OUT_DIR / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def main():
    m = extract()
    print(json.dumps({
        'out_dir': str(OUT_DIR),
        'driver_count': m['driver_count'],
        'raw_file_count': m['raw_file_count'],
        'required_verified': len(REQUIRED_DXES),
        'raw_files': sorted(m['raw_files'].keys()),
    }, indent=2))


if __name__ == '__main__':
    main()
