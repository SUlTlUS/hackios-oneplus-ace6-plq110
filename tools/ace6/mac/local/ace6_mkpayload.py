#!/usr/bin/env python3
"""Build an XNUP payload for Ace 6 (PLQ110), adding the v54 (iPhone 17 Pro Max) identity.

Matches hackios-xnu-kernel/xnuloader/mkpayload.py byte-for-byte without modifying
the hackios-xnu-kernel submodule.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

FLAG_OWNED = ('cmdline', 'physbase', 'rdres', 'rdfile', 'usb', 'checkpoint', 'memsize', 'identity')
VALID_IDENTITIES = ('', 'd22', 'v57', 'v54')


def build_xnup(output_path: Path, items, *, cmdline='', identity='', usb=False,
               physbase='', memsize='', rdres='', rdfile='', checkpoint=''):
    inputs = {}
    for item in items:
        name, sep, path = item.partition('=')
        if not sep or not path:
            raise ValueError(f'item: expected name=path, got {item!r}')
        if not 1 <= len(name) <= 15 or '\0' in name or not name.isascii():
            raise ValueError(f'item: name {name!r} must be 1..15 ASCII bytes without NUL')
        if name in FLAG_OWNED:
            raise ValueError(f'item: {name} is owned by a flag')
        if name in inputs:
            raise ValueError(f'item: duplicate name {name}')
        inputs[name] = path

    resident_sources = sum(name == 'rdimage' for name in inputs) + bool(rdres) + bool(rdfile)
    if resident_sources > 1:
        raise ValueError('resident image: use only one of rdimage, --rdres, or --rdfile')
    if '\0' in cmdline:
        raise ValueError('cmdline: contains a NUL byte')
    if identity not in VALID_IDENTITIES:
        raise ValueError(f'identity: unsupported {identity!r}')

    blobs = {name: Path(path).read_bytes() for name, path in inputs.items()}
    body = bytearray()

    def add(name: str, data: bytes):
        body.extend(struct.pack('<16sII', name.encode(), len(data), 0))
        body.extend(data)
        body.extend(b'\0' * (-len(data) % 16))

    for name in inputs:
        add(name, blobs[name])
    if cmdline:
        add('cmdline', cmdline.encode() + b'\0')
    if physbase:
        add('physbase', physbase.lower().replace('0x', '').encode() + b'\0')
    if memsize:
        add('memsize', memsize.lower().replace('0x', '').encode() + b'\0')
    if identity:
        add('identity', identity.encode() + b'\0')
    if rdres:
        add('rdres', rdres.lower().replace('0x', '').encode() + b'\0')
    if rdfile:
        add('rdfile', rdfile.encode() + b'\0')
    if usb:
        add('usb', b'1\0')
    if checkpoint:
        add('checkpoint', checkpoint.encode() + b'\0')
    body.extend(b'\0' * 24)

    payload = struct.pack('<II', 0x50554E58, len(body)) + bytes(body)
    if len(payload) > 0x03700000:
        raise ValueError(f'payload: {len(payload)} bytes exceed loader limit 57671680')
    output_path.write_bytes(payload)
    return len(payload), hashlib.sha256(payload).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('-o', '--output', required=True, type=Path)
    ap.add_argument('--cmdline', default='')
    ap.add_argument('--physbase', default='')
    ap.add_argument('--memsize', default='')
    ap.add_argument('--identity', default='', choices=VALID_IDENTITIES)
    ap.add_argument('--usb', action='store_true')
    ap.add_argument('--rdres', default='')
    ap.add_argument('--rdfile', default='')
    ap.add_argument('--checkpoint', default='')
    ap.add_argument('items', nargs='*')
    args = ap.parse_args()
    try:
        nbytes, digest = build_xnup(
            args.output,
            args.items,
            cmdline=args.cmdline,
            identity=args.identity,
            usb=args.usb,
            physbase=args.physbase,
            memsize=args.memsize,
            rdres=args.rdres,
            rdfile=args.rdfile,
            checkpoint=args.checkpoint,
        )
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    print(f'{args.output}: {nbytes} bytes, sha256 {digest}')


if __name__ == '__main__':
    main()
