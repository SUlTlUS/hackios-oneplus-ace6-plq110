"""Inspect a saved LUN 0 GPT before designing the PLQ110 UFS write path.

This tool only reads a captured GPT head. It does not establish the current
device state or authorize writes. Offsets in the result are in logical blocks.
"""
import argparse
import json
from pathlib import Path
import struct
import uuid
import zlib

BLOCK = 4096
MAX_TABLE_BYTES = 4 * 1024 * 1024
REQUIRED = ("darwin", "darwin_var", "darwin_nvram")


def inspect(data: bytes, tail: bytes = None) -> dict:
    if len(data) < 2 * BLOCK:
        raise ValueError("GPT head is truncated")
    h = data[BLOCK:2 * BLOCK]
    if h[:8] != b"EFI PART":
        raise ValueError("invalid GPT signature")
    revision, size, header_crc, reserved = struct.unpack_from("<IIII", h, 8)
    if revision != 0x10000 or not 92 <= size <= BLOCK or reserved:
        raise ValueError("unsupported GPT header")
    raw_header = bytearray(h[:size])
    struct.pack_into("<I", raw_header, 16, 0)
    if zlib.crc32(raw_header) != header_crc:
        raise ValueError("GPT header CRC mismatch")
    current, alternate, first, last = struct.unpack_from("<QQQQ", h, 24)
    table_lba, count, entry_size, table_crc = struct.unpack_from("<QIII", h, 72)
    if current != 1 or alternate <= current or first > last or last >= alternate:
        raise ValueError("invalid GPT disk geometry")
    if not count or entry_size < 128 or entry_size % 8 or count * entry_size > MAX_TABLE_BYTES:
        raise ValueError("invalid GPT entry geometry")
    table_bytes = count * entry_size
    table_start = table_lba * BLOCK
    if table_lba < 2 or table_start + table_bytes > len(data):
        raise ValueError("GPT entry array is missing or truncated")
    if table_start + table_bytes > first * BLOCK:
        raise ValueError("GPT entry array overlaps usable space")
    table = data[table_start:table_start + table_bytes]
    if zlib.crc32(table) != table_crc:
        raise ValueError("GPT entry array CRC mismatch")

    entries = []
    names = set()
    ids = set()
    for offset in range(0, table_bytes, entry_size):
        entry = table[offset:offset + entry_size]
        if entry[:16] == bytes(16):
            continue
        part_id = uuid.UUID(bytes_le=bytes(entry[16:32]))
        start, end, _ = struct.unpack_from("<QQQ", entry, 32)
        if not part_id.int or part_id in ids or not first <= start <= end <= last:
            raise ValueError("invalid GPT partition identity or bounds")
        ids.add(part_id)
        try:
            name = entry[56:128].decode("utf-16le").split("\0", 1)[0]
        except UnicodeDecodeError as exc:
            raise ValueError("invalid GPT partition name") from exc
        if name in REQUIRED:
            if name in names:
                raise ValueError("duplicate required partition: " + name)
            names.add(name)
        entries.append((start, end, name))
    entries.sort()
    for previous, current_entry in zip(entries, entries[1:]):
        if current_entry[0] <= previous[1]:
            raise ValueError("overlapping GPT partitions")
    missing = set(REQUIRED) - names
    if missing:
        raise ValueError("missing required partitions: " + ", ".join(sorted(missing)))
    scope = "saved primary GPT only; current device and backup GPT are not verified"
    if tail is not None:
        if len(tail) < BLOCK or len(tail) % BLOCK:
            raise ValueError("backup GPT tail is truncated or unaligned")
        backup = tail[-BLOCK:]
        if backup[:8] != b"EFI PART":
            raise ValueError("invalid backup GPT signature")
        brev, bsize, bcrc, breserved = struct.unpack_from("<IIII", backup, 8)
        if brev != revision or bsize != size or breserved:
            raise ValueError("backup GPT header differs")
        raw_backup = bytearray(backup[:bsize])
        struct.pack_into("<I", raw_backup, 16, 0)
        if zlib.crc32(raw_backup) != bcrc:
            raise ValueError("backup GPT header CRC mismatch")
        bcurrent, balternate, bfirst, blast = struct.unpack_from("<QQQQ", backup, 24)
        blba, bcount, bentry_size, btable_crc = struct.unpack_from("<QIII", backup, 72)
        if ((bcurrent, balternate, bfirst, blast) != (alternate, current, first, last) or
                backup[56:72] != h[56:72] or (bcount, bentry_size, btable_crc) != (count, entry_size, table_crc)):
            raise ValueError("primary and backup GPT metadata differ")
        tail_first = alternate + 1 - len(tail) // BLOCK
        if blba <= last or blba < tail_first or blba >= alternate:
            raise ValueError("invalid backup GPT entry location")
        boff = (blba - tail_first) * BLOCK
        if boff + table_bytes > len(tail) - BLOCK or tail[boff:boff + table_bytes] != table:
            raise ValueError("primary and backup GPT entries differ or are truncated")
        scope = "saved primary and backup GPT match; current device is not verified"
    return {
        "logical_block_bytes": BLOCK,
        "backup_header_lba": alternate,
        "partitions": {
            name: {"start_lba": start, "end_lba": end, "bytes": (end - start + 1) * BLOCK}
            for start, end, name in entries if name in REQUIRED
        },
        "scope": scope,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("head", type=Path, help="saved LUN 0 GPT head (not a device)")
    parser.add_argument("--tail", type=Path, help="saved aligned tail ending at the last LUN block")
    args = parser.parse_args()
    for path in (args.head, args.tail):
        if path is not None and (not path.is_file() or path.stat().st_size > MAX_TABLE_BYTES + 2 * BLOCK):
            parser.error("inputs must be bounded regular files")
    try:
        result = inspect(args.head.read_bytes(), args.tail.read_bytes() if args.tail else None)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
