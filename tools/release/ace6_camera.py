#!/usr/bin/env python3
"""Pure-Python RWCTAB03 camera profile generator for OnePlus Ace 6 (PLQ110).

Converts stock Qualcomm Chromatix sensor module binaries pulled from Android
(/odm/lib64/camera/com.qti.sensormodule.ktmFront.bin and ktmMain.bin) into the
RWCTAB03 binary tables expected by /dev/annibale-camera. Works identically on
Windows, macOS, and Linux with no external dependencies.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import struct

# (sensor_id, mode_id, chromatix_mode_index, target_bytes)
PROFILES = {
    "front": (2, 4, 1, 6440),    # Sony IMX471 (ktmFront.bin, mode 1 -> 2304x1728@30fps RAW10)
    "back": (1, 24, 10, 16136),  # Sony IMX906 (ktmMain.bin, mode 10 -> 1728x1296@30fps RAW10)
    "ultrawide": (3, 2, 2, 2456),  # OV08D10 (ktmWideF.bin, mode 2)
}

BAYER_FROM_CFA = {1: 3, 2: 2, 3: 1, 4: 0}


def build_profile(src_path: Path, role: str) -> tuple[bytes, str]:
    """Parse a PLQ110 Qualcomm sensormodule .bin and return (rwctab03_bytes, sha256)."""
    if role not in PROFILES:
        raise ValueError(f"unsupported camera role: {role!r} (expected 'front' or 'back')")
    sensor_id, mode_id, mode_idx, target_bytes = PROFILES[role]
    data = src_path.read_bytes()
    src_sha = hashlib.sha256(data).hexdigest()

    secs = {
        struct.unpack_from("<I", data, 0xA8 + i * 12)[0]: struct.unpack_from("<2I", data, 0xAC + i * 12)
        for i in range(4)
    }
    pool = secs[1][0]
    named = {
        data[a + 4:a + 36].split(b"\0", 1)[0].decode(): struct.unpack_from("<2I", data, a + 48)
        for a in range(secs[0][0], secs[0][0] + secs[0][1], 60)
    }
    num = {
        struct.unpack_from("<I", data, a)[0]: struct.unpack_from("<3I", data, a + 4)
        for a in range(secs[3][0], secs[3][0] + secs[3][1], 16)
    }

    def val(sid: int) -> bytes:
        off, size, _ = num[sid]
        return data[pool + off:pool + off + size]

    def arr(raw: bytes, off: int, stride: int) -> list[bytes]:
        count, sid = struct.unpack_from("<2I", raw, off)
        buf = val(sid)
        if len(buf) != count * stride:
            raise ValueError(f"{src_path.name}: unexpected array size {len(buf)} != {count} * {stride}")
        return [buf[i * stride:(i + 1) * stride] for i in range(count)]

    def opt(raw: bytes, off: int) -> bytes | None:
        present, sid = struct.unpack_from("<2I", raw, off)
        return val(sid) if present else None

    def pack_regs(raw: bytes, off: int) -> tuple[bytes, int]:
        out, count = bytearray(), 0
        for entry in arr(raw, off, 56):
            words = struct.unpack_from("<14I", entry, 0)
            values = list(struct.unpack_from(f"<{words[7]}I", val(words[8]), 0))
            slave_override, delay_raw = opt(entry, 0), opt(entry, 48)
            if slave_override is not None or words[7] != 1 or words[9] not in (1, 2) or words[10] != 1 or words[11] not in (0, 2):
                raise ValueError(f"{src_path.name}: unsupported register entry format")
            delay_us = 0 if delay_raw is None else struct.unpack("<I", delay_raw)[0]
            out += struct.pack("<HHBBBBI", words[6], values[0], words[9], 1, 0, 0, delay_us)
            count += 1
        return bytes(out), count

    drv_off, drv_len = named["sensorDriverData"]
    drv = data[pool + drv_off:pool + drv_off + drv_len]
    pwr_up = [struct.unpack("<3I", p) for p in arr(drv, 116, 12)]
    pwr_dn = [struct.unpack("<3I", p) for p in arr(drv, 124, 12)]
    init_b, init_c = pack_regs(arr(drv, 564, 20)[0], 12)
    on_b, on_c = pack_regs(drv, 500)
    off_b, off_c = pack_regs(drv, 508)

    rinfo = arr(drv, 348, 16)[0]
    mc, msid = struct.unpack_from("<2I", rinfo, 8)
    modes = arr(rinfo, 8, num[msid][1] // mc)
    if not 0 <= mode_idx < len(modes):
        raise ValueError(f"{src_path.name}: mode index {mode_idx} out of range ({len(modes)} modes)")
    mode = modes[mode_idx]
    mode_b, mode_c = pack_regs(mode, 144)

    ll, fl, _hbl, _vbl, pclk, _hbin, _vbin = struct.unpack_from("<7I", mode, 56)
    fps, = struct.unpack_from("<d", mode, 84)
    cfa, = struct.unpack_from("<I", mode, 28)
    lane_count, = struct.unpack_from("<I", mode, 100)
    settle_count, _ph3 = struct.unpack_from("<2I", mode, 128)
    sf = struct.unpack_from("<10I", arr(mode, 32, 84)[0], 0)
    width, height, dt, bpp = sf[5], sf[6], sf[2], sf[7]
    if dt != 0x2B or bpp != 10:
        raise ValueError(f"{src_path.name}: expected MIPI RAW10 (dt=0x2b, bpp=10), got dt={dt:#x}, bpp={bpp}")
    stride = ((width * 5 // 4) + 15) & ~15
    bayer = BAYER_FROM_CFA[cfa]

    cam_off, cam_len = named["cameraModuleData"]
    cam = data[pool + cam_off:pool + cam_off + cam_len]
    cfg = arr(cam, 12, 230)[0]
    lane_assign = struct.unpack("<H", val(struct.unpack_from("<I", cfg, 0x72)[0]))[0]

    payload = bytearray()
    for seq in (pwr_up, pwr_dn):
        for entry in seq:
            payload += struct.pack("<3I", *entry)
    payload += init_b + mode_b + on_b + off_b

    header = struct.Struct("<8s22I32s")
    fields = (
        target_bytes, sensor_id, mode_id, width, height, stride, bayer,
        lane_assign, lane_count, settle_count, 0, dt, pclk, ll, fl, round(fps * 1000),
        init_c, mode_c, on_c, off_c, len(pwr_up), len(pwr_dn),
    )
    blob = header.pack(b"RWCTAB03", *fields, bytes.fromhex(src_sha)) + bytes(payload)
    if len(blob) > target_bytes:
        raise ValueError(f"{src_path.name}: profile payload {len(blob)} exceeds {target_bytes} bytes")
    blob += b"\x00" * (target_bytes - len(blob))
    return blob, hashlib.sha256(blob).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("role", choices=tuple(PROFILES))
    ap.add_argument("input", type=Path, help="Qualcomm sensormodule .bin from PLQ110")
    ap.add_argument("output", type=Path, help="Output RWCTAB03 .tab path")
    args = ap.parse_args()
    blob, sha = build_profile(args.input, args.role)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(blob)
    print(f"{args.output}: {len(blob)} bytes, sha256 {sha}")


if __name__ == "__main__":
    main()
