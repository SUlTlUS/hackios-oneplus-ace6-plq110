#!/usr/bin/env python3
"""Pure-Python patcher for the prebuilt PLQ110 Mu-Silicium boot-tail shim.

Allows assemble.py on Windows, macOS, and Linux to seal a new carrier.xnup into
boot-ios.img without requiring Clang, LLVM, or EDK2 on the user's host.
"""
from __future__ import annotations

import struct

ARM64_MAGIC_OFFSET = 56
IMAGE_SIZE_OFFSET = 16
FD_BASE_OFFSET = 8
DEFAULT_FD_SIZE = 0x300000


def patch_shim(template: bytes, old_xnup_bytes: int, new_xnup_bytes: int,
               fd_size: int = DEFAULT_FD_SIZE) -> bytes:
    """Update the two 64-bit XNUP_BYTES literals in a compiled boot-tail.S shim."""
    if len(template) < 64 or len(template) % 16 != 0:
        raise ValueError(f"invalid shim size: {len(template)}")
    if template[ARM64_MAGIC_OFFSET:ARM64_MAGIC_OFFSET + 4] != b"ARM\x64":
        raise ValueError("missing ARM64 Linux image magic in boot-shim template")
    if new_xnup_bytes <= 0 or new_xnup_bytes > 0x03700000:
        raise ValueError(f"XNUP payload size out of range: {new_xnup_bytes}")

    buf = bytearray(template)
    cur_image_size = struct.unpack_from("<Q", buf, IMAGE_SIZE_OFFSET)[0]
    expected_old_size = len(template) + fd_size + old_xnup_bytes
    if cur_image_size != expected_old_size:
        raise ValueError(
            f"shim image_size {cur_image_size:#x} != expected {expected_old_size:#x}"
        )

    needle = struct.pack("<Q", old_xnup_bytes)
    hits = []
    start = 64
    while True:
        idx = buf.find(needle, start)
        if idx < 0:
            break
        if idx % 8 == 0:
            hits.append(idx)
        start = idx + 1
    if len(hits) != 1:
        raise ValueError(f"expected exactly 1 XNUP_BYTES literal pool entry, found {len(hits)}")

    struct.pack_into("<Q", buf, IMAGE_SIZE_OFFSET, len(template) + fd_size + new_xnup_bytes)
    struct.pack_into("<Q", buf, hits[0], new_xnup_bytes)
    return bytes(buf)
