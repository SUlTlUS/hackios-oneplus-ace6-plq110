"""Compare saved primary/backup GPTs and classify A/B type-GUID pairs.

This tool reads captured files only. It does not generate or write GPTs and
cannot establish the current device state.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import uuid
import zlib

BLOCK = 4096
MAX = 4 << 20


def header(data, offset):
    h = data[offset:offset + BLOCK]
    if len(h) != BLOCK or h[:8] != b'EFI PART':
        raise ValueError('missing GPT header')
    revision, length, crc, reserved = struct.unpack_from('<IIII', h, 8)
    if revision != 0x10000 or not 92 <= length <= BLOCK or reserved:
        raise ValueError('unsupported GPT header')
    raw = bytearray(h[:length])
    struct.pack_into('<I', raw, 16, 0)
    if zlib.crc32(raw) != crc:
        raise ValueError('bad GPT header CRC')
    current, alternate, first, last = struct.unpack_from('<QQQQ', h, 24)
    table_lba, count, entry_size, table_crc = struct.unpack_from('<QIII', h, 72)
    if not count or entry_size < 128 or entry_size % 8 or count * entry_size > MAX or first > last:
        raise ValueError('invalid GPT geometry')
    return dict(current=current, alternate=alternate, first=first, last=last,
                table=table_lba, count=count, size=entry_size, crc=table_crc,
                disk_id=h[56:72], revision=revision, length=length)


def audit(head, tail, inactive):
    if len(head) > MAX + BLOCK * 2 or len(tail) > MAX + BLOCK * 2 or len(tail) % BLOCK:
        raise ValueError('invalid saved GPT size')
    a = header(head, BLOCK)
    b = header(tail, len(tail) - BLOCK)
    if a['current'] != 1 or b['current'] != a['alternate'] or b['alternate'] != 1:
        raise ValueError('primary and backup locations disagree')
    for key in ('first', 'last', 'count', 'size', 'crc', 'disk_id', 'revision', 'length'):
        if a[key] != b[key]:
            raise ValueError('primary and backup metadata disagree: ' + key)
    table_bytes = a['count'] * a['size']
    primary_start = a['table'] * BLOCK
    tail_first = a['alternate'] + 1 - len(tail) // BLOCK
    backup_start = (b['table'] - tail_first) * BLOCK
    if (a['table'] < 2 or primary_start + table_bytes > len(head) or
        backup_start < 0 or backup_start + table_bytes > len(tail) - BLOCK or
        b['table'] <= a['last'] or b['table'] >= a['alternate']):
        raise ValueError('partition table outside captured GPT')
    primary = head[primary_start:primary_start + table_bytes]
    backup = tail[backup_start:backup_start + table_bytes]
    if primary != backup or zlib.crc32(primary) != a['crc']:
        raise ValueError('partition tables differ or fail CRC')
    entries = {}
    unique_ids, spans = set(), []
    for off in range(0, table_bytes, a['size']):
        entry = primary[off:off + a['size']]
        if entry[:16] == bytes(16):
            continue
        name = entry[56:128].decode('utf-16le').split('\0', 1)[0]
        if name in entries:
            raise ValueError('duplicate partition name')
        part_id = entry[16:32]
        if part_id == bytes(16) or part_id in unique_ids:
            raise ValueError('invalid or duplicate partition identity')
        unique_ids.add(part_id)
        start, end, attrs = struct.unpack_from('<QQQ', entry, 32)
        if not a['first'] <= start <= end <= a['last']:
            raise ValueError('partition outside usable range')
        spans.append((start, end))
        entries[name] = (str(uuid.UUID(bytes_le=entry[:16])), attrs)
    spans.sort()
    if any(b[0] <= a[1] for a, b in zip(spans, spans[1:])):
        raise ValueError('overlapping GPT partitions')
    counts, pairs = Counter(), []
    for name in sorted(entries):
        if not name.endswith('_a') or name[:-1] + 'b' not in entries:
            continue
        other = name[:-1] + 'b'
        ga, aa = entries[name]
        gb, ab = entries[other]
        category = ('b_inactive' if gb == inactive and ga != inactive else
                    'a_inactive' if ga == inactive and gb != inactive else
                    'same_type' if ga == gb else 'different_noninactive')
        counts[category] += 1
        pairs.append({'name': name[:-2], 'classification': category,
                      'a_attributes': f'{aa:#018x}', 'b_attributes': f'{ab:#018x}'})
    return {'pairs': pairs, 'counts': dict(counts), 'backup_entry_lba': b['table'],
            'backup_header_lba': b['current'], 'scope': 'saved GPT copies only'}


def read(path):
    if not path.is_file() or path.stat().st_size > MAX + BLOCK * 2:
        raise ValueError('expected bounded saved file')
    return path.read_bytes()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--head', type=Path, required=True)
    p.add_argument('--tail', type=Path, required=True)
    p.add_argument('--inactive-guid', required=True, type=lambda x: str(uuid.UUID(x)))
    args = p.parse_args()
    print(json.dumps(audit(read(args.head), read(args.tail), args.inactive_guid), indent=2))
