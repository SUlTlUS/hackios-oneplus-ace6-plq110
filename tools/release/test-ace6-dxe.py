#!/usr/bin/env python3
"""Exercise DXE template removal, reconstruction and firmware mismatch rejection."""
import lzma
import struct
import unittest
import uuid
from unittest.mock import patch

import ace6_dxe as dxe


def section(kind, data):
    return (len(data) + 4).to_bytes(3, 'little') + bytes([kind]) + data


def ffs(guid, parts, file_type=7):
    body = bytearray()
    for kind, payload in parts:
        body += section(kind, payload)
        body += b'\0' * (-len(body) % 4)
    header = bytearray(24)
    header[:16] = uuid.UUID(guid).bytes_le
    header[18] = file_type
    header[20:23] = (24 + len(body)).to_bytes(3, 'little')
    header[23] = 0xf8
    return header + body


def fv(contents, size):
    out = bytearray(b'\xff' * size)
    out[0x20:0x28] = struct.pack('<Q', size)
    out[0x28:0x2c] = b'_FVH'
    out[0x30:0x32] = struct.pack('<H', 72)
    out[0x34:0x36] = b'\0\0'
    out[72:72 + len(contents)] = contents
    return out


def fixture():
    entries = {}
    content = bytearray()
    for i, name in enumerate(('Driver', *dxe.RAW_NAMES), 1):
        guid = str(uuid.UUID(int=i)).upper()
        data = (name + '-private-payload').encode() * 4
        typ = 'pe32' if name == 'Driver' else 'raw'
        ent = {'guid': guid, 'ui_name': name, 'pe32': None, 'depex': None, 'raw': None}
        ent[typ] = data
        entries[guid] = ent
        content += ffs(guid, [(0x10 if typ == 'pe32' else 0x19, data)])
        content += b'\xff' * (-len(content) % 8)
    inner = b'\x04\x00\x00\x19\x04\x10\x00\x17' + fv(content, 4096)
    stream = bytearray(lzma.compress(inner, format=lzma.FORMAT_ALONE, preset=7))
    struct.pack_into('<Q', stream, 5, len(inner))
    guided = uuid.UUID(dxe.LZMA_GUID).bytes_le + struct.pack('<HH', 24, 1) + stream
    outer_file = ffs(dxe.FV_IMAGE_GUID, [(2, guided)], 0x0b)
    outer = fv(outer_file, 0x7000)
    outer += b'\xff' * 4096
    return bytes(outer), inner, entries


class DxeRecipeTest(unittest.TestCase):
    def test_round_trip_and_wrong_firmware(self):
        outer, original_inner, entries = fixture()
        with patch.object(dxe, 'source_entries', return_value=entries):
            template, inner, recipe = dxe.build_template(outer, b'image', ['Driver'])
            for ent in entries.values():
                data = ent['pe32'] or ent['raw']
                self.assertNotIn(data, template)
                self.assertNotIn(data, inner)
            rebuilt = dxe.restore(template, inner, recipe, b'image')
            data = rebuilt[recipe['compressed_offset']:]
            decoded = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(data)
            self.assertEqual(decoded, original_inner)
            self.assertEqual(len(rebuilt), len(outer))
            files = list(dxe.files(rebuilt))
            self.assertEqual(files[-1][0], dxe.FV_IMAGE_GUID)
            header = rebuilt[files[-1][1]:files[-1][1] + 24]
            self.assertEqual((sum(header) - header[17] - header[23]) & 255, 0)
        altered = {guid: dict(ent) for guid, ent in entries.items()}
        altered[next(iter(altered))]['pe32'] = b'wrong'
        with patch.object(dxe, 'source_entries', return_value=altered), self.assertRaisesRegex(ValueError, 'does not match'):
            dxe.restore(template, inner, recipe, b'other image')


if __name__ == '__main__':
    unittest.main()
