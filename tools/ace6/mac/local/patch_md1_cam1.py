#!/usr/bin/env python3
"""Generate Ace 6 front IMX471 RWCTAB03 profile and clone md1 with profile + camera_test."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "hackios-xnu-userland/tools/apfs"))

import apfs_reader
import ios_volumes as iv
import launchd_volumes as lv


def build_imx471_profile() -> tuple[bytes, str, dict]:
    src_path = ROOT / "out/ace6/inputs/plq110-cam-fw/com.qti.sensormodule.ktmFront.bin"
    data = src_path.read_bytes()
    src_sha = hashlib.sha256(data).hexdigest()

    secs = {
        struct.unpack_from("<I", data, 0xa8 + i * 12)[0]: struct.unpack_from("<2I", data, 0xac + i * 12)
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
    val = lambda sid: data[pool + num[sid][0]:pool + num[sid][0] + num[sid][1]]

    def arr(raw, off, st):
        c, sid = struct.unpack_from("<2I", raw, off)
        v = val(sid)
        assert len(v) == c * st
        return [v[i * st:(i + 1) * st] for i in range(c)]

    opt = lambda raw, off: val(struct.unpack_from("<I", raw, off + 4)[0]) if struct.unpack_from("<I", raw, off)[0] else None

    def pack_regs(raw, off):
        out, cnt = bytearray(), 0
        for s in arr(raw, off, 56):
            w = struct.unpack_from("<14I", s, 0)
            vs = list(struct.unpack_from(f"<{w[7]}I", val(w[8]), 0))
            sl, dl = opt(s, 0), opt(s, 48)
            assert sl is None and w[7] == 1 and w[9] == 2 and w[10] == 1 and w[11] == 0
            out += struct.pack("<HHBBBBI", w[6], vs[0], 2, 1, 0, 0, 0 if dl is None else struct.unpack("<I", dl)[0])
            cnt += 1
        return bytes(out), cnt

    drv = data[pool + named["sensorDriverData"][0]:pool + named["sensorDriverData"][0] + named["sensorDriverData"][1]]
    pwr_up = [struct.unpack("<3I", p) for p in arr(drv, 116, 12)]
    pwr_dn = [struct.unpack("<3I", p) for p in arr(drv, 124, 12)]
    init_b, init_c = pack_regs(arr(drv, 564, 20)[0], 12)
    on_b, on_c = pack_regs(drv, 500)
    off_b, off_c = pack_regs(drv, 508)
    rinfo = arr(drv, 348, 16)[0]
    mc, msid = struct.unpack_from("<2I", rinfo, 8)
    m1 = arr(rinfo, 8, num[msid][1] // mc)[1]
    mode_b, mode_c = pack_regs(m1, 144)

    ll, fl, hbl, vbl, pclk, hbin, vbin = struct.unpack_from("<7I", m1, 56)
    fps, = struct.unpack_from("<d", m1, 84)
    cfa, = struct.unpack_from("<I", m1, 28)
    ln, = struct.unpack_from("<I", m1, 100)
    settle, ph3 = struct.unpack_from("<2I", m1, 128)
    sf = struct.unpack_from("<10I", arr(m1, 32, 84)[0], 0)
    width, height, dt, bpp = sf[5], sf[6], sf[2], sf[7]
    assert (width, height, dt, bpp, ln, ph3, cfa) == (2304, 1728, 0x2b, 10, 4, 0, 1)
    stride = ((width * 5 // 4) + 15) & ~15
    bayer = {1: 3, 2: 2, 3: 1, 4: 0}[cfa]
    cam = data[pool + named["cameraModuleData"][0]:pool + named["cameraModuleData"][0] + named["cameraModuleData"][1]]
    cfg = arr(cam, 12, 230)[0]
    lane_assign = struct.unpack("<H", val(struct.unpack_from("<I", cfg, 0x72)[0]))[0]
    assert lane_assign == 0x3210

    payload = bytearray()
    for seq in (pwr_up, pwr_dn):
        for e in seq:
            payload += struct.pack("<3I", *e)
    payload += init_b + mode_b + on_b + off_b

    target_bytes = 6440
    header = struct.Struct("<8s22I32s")
    fields = (
        target_bytes, 2, 4, width, height, stride, bayer,
        lane_assign, ln, settle, 0, dt, pclk, ll, fl, round(fps * 1000),
        init_c, mode_c, on_c, off_c, len(pwr_up), len(pwr_dn),
    )
    blob = header.pack(b"RWCTAB03", *fields, bytes.fromhex(src_sha)) + bytes(payload)
    blob += b"\x00" * (target_bytes - len(blob))
    assert len(blob) == target_bytes
    tab_out = ROOT / "out/ace6/inputs/plq110-cam-fw/camera-imx471-front-mode1.tab"
    tab_out.write_bytes(blob)
    tab_sha = hashlib.sha256(blob).hexdigest()
    meta = {
        "width": width, "height": height, "stride": stride, "bayer": bayer,
        "settle": settle, "fl": fl, "ll": ll, "pclk": pclk, "fps": round(fps, 3),
        "init_c": init_c, "mode_c": mode_c, "on_c": on_c, "off_c": off_c,
        "up_c": len(pwr_up), "dn_c": len(pwr_dn), "tab_sha256": tab_sha,
        "c_bytes": ", ".join(f"0x{b:02x}" for b in bytes.fromhex(tab_sha)),
    }
    return blob, tab_sha, meta


def main():
    blob, tab_sha, meta = build_imx471_profile()
    with tarfile.open(ROOT / "out/ace6/inputs/hackios-k90-v0.2.8.tar.gz", "r:gz") as tf:
        cam_test_bytes = tf.extractfile("hackios-k90-v0.2.8/root/bin/camera_test").read()

    src_dir = ROOT / "out/ace6/mac-build/ios-volumes-v54-rn7lkakz"
    src_man = json.loads((src_dir / "manifest.json").read_text())
    v = apfs_reader.Container(str(src_dir / "ace6-ios-md1.apfs")).volumes()[0]
    out = Path(tempfile.mkdtemp(prefix="ios-volumes-cam1-", dir=ROOT / "out/ace6/mac-build"))
    work = Path(tempfile.mkdtemp(prefix="md1-extract-", dir=out))
    root_dst = work / "root"
    root_dst.mkdir(mode=0o755)
    os.chmod(root_dst, 0o755)
    dirs, files, links = {"/": v.inode(2).mode & 0o777}, {}, {}

    def walk(ino_id, rel, dst):
        for entry in v.dir_entries(ino_id):
            name, child_id = (entry[0], entry[1]) if isinstance(entry, tuple) else (entry.name, entry.file_id)
            if name in (".", ".."):
                continue
            crel = f"{rel}/{name}" if rel else f"/{name}"
            cdst = dst / name
            ino = v.inode(child_id)
            mode = ino.mode & 0o7777
            if ino.is_dir:
                cdst.mkdir(mode=mode or 0o755, exist_ok=True)
                walk(child_id, crel, cdst)
                os.chmod(cdst, mode or 0o755)
                dirs[crel] = (mode or 0o755) & 0o777
            elif ino.is_link:
                t = ino.symlink_target_bytes().decode("utf-8")
                os.symlink(t, cdst)
                links[crel] = t
            elif ino.is_reg:
                d = ino.contents()
                cdst.write_bytes(d)
                os.chmod(cdst, mode or 0o644)
                files[crel] = (hashlib.sha256(d).hexdigest(), mode)

    walk(2, "", root_dst)
    os.chmod(root_dst, dirs["/"])

    (root_dst / "fw/camera-ov20b-front-mode4.tab").write_bytes(blob)
    os.chmod(root_dst / "fw/camera-ov20b-front-mode4.tab", 0o644)
    files["/fw/camera-ov20b-front-mode4.tab"] = (tab_sha, 0o644)

    (root_dst / "bin/camera_test").write_bytes(cam_test_bytes)
    os.chmod(root_dst / "bin/camera_test", 0o755)
    files["/bin/camera_test"] = (hashlib.sha256(cam_test_bytes).hexdigest(), 0o755)

    shutil.copy2(src_dir / "ace6-ios-md0.apfs", out / "ace6-ios-md0.apfs")
    md1_img = out / "ace6-ios-md1.apfs"
    mk_out = lv._run([
        sys.executable, str(iv.APFS_TOOLS / "mkapfs.py"),
        "-z", "--plain", "fw", "--blocks", str(iv.MD1_BLOCKS), "--time", str(iv.APFS_TIME),
        "-o", str(md1_img), f"PLQ110iOS={root_dst}",
    ]).decode(errors="replace").strip()

    v2 = apfs_reader.Container(str(md1_img)).volumes()[0]
    for path, (sha, mode) in files.items():
        hit = v2.lookup(path)
        assert hit is not None, f"Missing {path}"
        ino2 = v2.inode(hit[0])
        assert hashlib.sha256(ino2.contents()).hexdigest() == sha, f"SHA mismatch {path}"
    iv._verify_metal_job_configs(md1_img)
    shutil.rmtree(work)

    md0_data = (out / "ace6-ios-md0.apfs").read_bytes()
    md1_data = md1_img.read_bytes()
    manifest = dict(src_man)
    manifest.update({
        "directory": str(out),
        "md0_path": str(out / "ace6-ios-md0.apfs"),
        "md0_sha256": lv._sha(md0_data),
        "md0_bytes": len(md0_data),
        "md1_path": str(md1_img),
        "md1_sha256": lv._sha(md1_data),
        "md1_bytes": len(md1_data),
        "mkapfs_output": mk_out.splitlines()[-1] if mk_out else "",
        "imx471_front_profile": meta,
    })
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"volumes_dir": str(out), "mkapfs": manifest["mkapfs_output"], **meta}, indent=2))


if __name__ == "__main__":
    main()
