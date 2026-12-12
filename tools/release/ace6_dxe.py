#!/usr/bin/env python3
"""Remove stock DXE sections from a Mu FD and restore them from a matching local UEFI image."""
from __future__ import annotations

import hashlib
import lzma
from pathlib import Path
import struct
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ace6/mac/local'))
import extract_stock_dxes as stock

FV_IMAGE_GUID = '9E21FD93-9C72-4C15-8C4B-E77F1DB2D792'
LZMA_GUID = 'EE4E5898-3914-4259-9D6E-DC7BD79403CF'
RAW_NAMES = ('SecParti.cfg', 'uefipil.cfg')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def files(fv, start=0):
    require(fv[start + 0x28:start + 0x2c] == b'_FVH', 'missing firmware volume')
    length = struct.unpack_from('<Q', fv, start + 0x20)[0]
    require(start + length <= len(fv), 'truncated firmware volume')
    header = struct.unpack_from('<H', fv, start + 0x30)[0]
    ext = struct.unpack_from('<H', fv, start + 0x34)[0]
    off = start + (((ext + struct.unpack_from('<I', fv, start + ext + 16)[0]) if ext else header) + 7 & ~7)
    while off + 24 <= start + length:
        if fv[off:off + 16] in (b'\xff' * 16, b'\x00' * 16):
            break
        guid = str(uuid.UUID(bytes_le=bytes(fv[off:off + 16]))).upper()
        attrs = fv[off + 19]
        require(not attrs & 1, 'large FFS files are not supported')
        size = int.from_bytes(fv[off + 20:off + 23], 'little')
        require(size >= 24 and off + size <= start + length, 'invalid FFS file size')
        sections = []
        pos = off + 24
        while pos + 4 <= off + size:
            n = int.from_bytes(fv[pos:pos + 3], 'little')
            require(n != 0xffffff and n >= 4 and pos + n <= off + size, 'invalid FFS section')
            sections.append((fv[pos + 3], pos + 4, n - 4))
            pos = (pos + n + 3) & ~3
        yield guid, off, size, sections
        off = (off + size + 7) & ~7


def source_entries(image):
    entries = {}
    for _, fv in stock.decompress_fvs(image):
        for ent in stock.parse_fv(fv):
            key = ent['guid']
            if key in entries:
                require(entries[key] == ent, f'duplicate source GUID {key}')
            entries[key] = ent
    return entries


def build_template(fd, image, driver_names):
    """Return a zeroed outer FD, inner FV, and reconstruction metadata."""
    outer = bytearray(fd)
    outer_files = list(files(outer))
    matches = [x for x in outer_files if x[0] == FV_IMAGE_GUID]
    require(len(matches) == 1 and outer_files[-1][0] == FV_IMAGE_GUID, 'unexpected outer firmware layout')
    _, ffs_off, ffs_len, sections = matches[0]
    require(len(sections) == 1 and sections[0][0] == 2, 'unexpected guided section')
    _, guided_off, guided_len = sections[0]
    require(guided_len >= 20 and str(uuid.UUID(bytes_le=bytes(outer[guided_off:guided_off + 16]))).upper() == LZMA_GUID,
            'unexpected firmware compression')
    require(struct.unpack_from('<H', outer, guided_off + 16)[0] == 24, 'unexpected guided data offset')
    compressed_off = guided_off + 20
    compressed = bytes(outer[compressed_off:guided_off + guided_len])
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    inner = bytearray(dec.decompress(compressed, max_length=16 << 20))
    require(dec.eof and not dec.unused_data, 'invalid compressed firmware')
    require(inner[:4] == b'\x04\x00\x00\x19' and inner[7] == 0x17, 'unexpected nested firmware sections')
    inner_sha = sha(inner)
    entries = source_entries(image)
    by_name = {}
    for ent in entries.values():
        if ent['ui_name']:
            require(ent['ui_name'] not in by_name, 'duplicate source firmware name')
            by_name[ent['ui_name']] = ent
    targets = {}
    for name in tuple(driver_names) + RAW_NAMES:
        require(name in by_name, f'UEFI image missing {name}')
        ent = by_name[name]
        targets[ent['guid']] = (name, ent)
    require(len(targets) == len(driver_names) + len(RAW_NAMES), 'duplicate source driver GUID')
    records = []
    found = set()
    for guid, _, _, parts in files(inner, 8):
        if guid not in targets:
            ent = entries.get(guid)
            if ent:
                for kind, offset, size in parts:
                    field = {0x10: 'pe32', 0x19: 'raw'}.get(kind)
                    require(not field or ent[field] is None or bytes(inner[offset:offset + size]) != ent[field],
                            f"unlisted stock firmware in FD: {ent['ui_name']}")
            continue
        name, ent = targets[guid]
        found.add(guid)
        for kind, offset, size in parts:
            require(kind in (0x10, 0x13, 0x15, 0x19), f'{name}: unsupported firmware section')
            field = {0x10: 'pe32', 0x13: 'depex', 0x19: 'raw'}.get(kind)
            if field is None:
                continue
            original = ent[field]
            require(original is not None and bytes(inner[offset:offset + size]) == original,
                    f'{name} {field} differs from source UEFI image')
            records.append({'guid': guid, 'name': name, 'field': field, 'offset': offset, 'size': size, 'sha256': sha(original)})
            inner[offset:offset + size] = b'\0' * size
        required = 'raw' if name in RAW_NAMES else 'pe32'
        require(any(r['guid'] == guid and r['field'] == required for r in records), f'{name} lacks {required}')
    require(found == set(targets), 'firmware does not contain every required source file')
    outer[compressed_off:guided_off + guided_len] = b'\0' * len(compressed)
    return bytes(outer), bytes(inner), {'version': 1, 'ffs_offset': ffs_off, 'ffs_size': ffs_len,
                                       'compressed_offset': compressed_off, 'inner_sha256': inner_sha, 'records': records}


def restore(outer, inner, recipe, image):
    require(recipe.get('version') == 1, 'unsupported DXE recipe')
    inner = bytearray(inner)
    entries = source_entries(image)
    for r in recipe['records']:
        ent = entries.get(r['guid'])
        require(ent is not None and ent['ui_name'] == r['name'], f"UEFI image missing {r['name']}")
        data = ent.get(r['field'])
        off, size = r['offset'], r['size']
        require(isinstance(off, int) and isinstance(size, int) and 0 <= off <= len(inner) - size and size > 0,
                'invalid DXE recipe range')
        require(data is not None and len(data) == size and sha(data) == r['sha256'],
                f"{r['name']} {r['field']} does not match this release")
        require(inner[off:off + size] == b'\0' * size, 'DXE template range is not empty')
        inner[off:off + size] = data
    require(sha(inner) == recipe['inner_sha256'], 'reconstructed inner firmware volume differs from release')
    stream = bytearray(lzma.compress(bytes(inner), format=lzma.FORMAT_ALONE, preset=7))
    struct.pack_into('<Q', stream, 5, len(inner))
    require(lzma.decompress(stream, format=lzma.FORMAT_ALONE) == inner, 'LZMA verification failed')
    out = bytearray(outer)
    pos, old_len = recipe['ffs_offset'], recipe['ffs_size']
    comp = recipe['compressed_offset']
    require(comp == pos + 48 and 0 <= pos < pos + old_len <= len(out), 'invalid outer firmware recipe')
    new_len = 48 + len(stream)
    require(new_len < 0xffffff and pos + new_len <= len(out) - 4096, 'rebuilt firmware exceeds FD capacity')
    require(all(x == 0xff for x in out[pos + old_len:len(out) - 4096]), 'unexpected data after compressed FV')
    out[pos + 20:pos + 23] = new_len.to_bytes(3, 'little')
    out[pos + 24:pos + 27] = (new_len - 24).to_bytes(3, 'little')
    out[pos + 16] = 0
    out[pos + 16] = (-(sum(out[pos:pos + 24]) - out[pos + 17] - out[pos + 23])) & 255
    out[comp:len(out) - 4096] = b'\xff' * (len(out) - 4096 - comp)
    out[comp:comp + len(stream)] = stream
    return bytes(out)
