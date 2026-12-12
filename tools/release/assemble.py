#!/usr/bin/env python3
"""Assemble the OnePlus Ace 6 (PLQ110) iOS 26 boot image on Windows, macOS, or Linux.

usage: assemble.py ipsw DIR
           downloads os.dmg, systemos.dmg and appos.dmg of the release's iOS build from Apple
           into DIR and decrypts them (about 10.4 GB of downloads, 15 GB on disk)
       assemble.py wifi-mac [--serial SERIAL] -o FILE
           saves wlan0's permanent address from the phone running Android
       assemble.py backup [--serial SERIAL] [--full] -o DIR
           backs up PLQ110 boot/vbmeta/GPT partitions over adb exec-out (Windows-safe)
       assemble.py pull-fw [--serial SERIAL] -o DIR
           pulls runtime.dtb, Wi-Fi MAC and PLQ110 hardware firmware over adb (Windows-safe)
       assemble.py build --ipsw DIR --dtb FILE --modem IMG --bluetooth IMG --zap FILE
                         [--iris FILE] [--camera DIR] [--wifi-mac-file FILE]
                         [--display {1320x2868,1272x2800}] [-o DIR]
           makes DIR/root.apfs, DIR/ram-verify.img and DIR/boot-ios.img (96 MiB, AVB footer)
       assemble.py flash {preflight,ram-verify,flash-activate,rollback} ...
           forwards to tools/ace6/mac/local/k90_flash_slot_b.py

Needs Python 3.10+, 7-Zip 23+ (7zz or 7z on PATH), adb and fastboot.
On Windows, `ipsw` also needs `pip install cryptography pyliblzfse` (or lzfse.dll on PATH).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
RELEASE = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(RELEASE / "tools/ace6"))
import ace6_camera  # noqa: E402
import ace6_dxe  # noqa: E402
import ace6_shim  # noqa: E402
import hardware  # noqa: E402
import localfiles  # noqa: E402
from localfiles import file_sha256 as digest  # noqa: E402

K = RELEASE / "hackios-xnu-kernel"
sys.path.insert(0, str(K / "xnuloader"))
U = RELEASE / "hackios-xnu-userland"
AVB = K / "prebuilt/avb/avbtool.py"
MKPAYLOAD = RELEASE / "tools/ace6/mac/local/ace6_mkpayload.py"
FLASH_TOOL = RELEASE / "tools/ace6/mac/local/k90_flash_slot_b.py"

DMGS = ("os", "systemos", "appos")
FIRMWARE_TOOLS = {"modem": "mk-fw-wifi.py", "bluetooth": "mk-fw-bt.py"}
PARTITION_BYTES = 96 << 20
BOOT_PAGE = 4096
LOADER_CMDLINE = b"plq110.xnuloader=1"

DISPLAY_PROFILES = {
    "1320x2868": "fbwidth=1320 fbheight=2868 fbpitch=460",
    "1272x2800": "fbwidth=1272 fbheight=2800 fbpitch=455",
}

BASE_CMDLINE = (
    "rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=7 bootcpu=7 "
    "small_cores_after=0 ufs=2 ufs_native=1 ufs_write=1 adreno8=23 adreno8_pause=0 adreno8_fine=0 "
    "adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 "
    "adreno8_inflight=8 gpu_coherent=1 gpu_log=0 metal=1 cpufreq=1 battery=1 outbox_mb=4 fb_dcs=4 "
    "fb_flip=2 fb_rows=0 fb_beat=0 fb_threads=2 fb_hz=120 fb_ca_hz=120 dl_max=1 "
    "fbwidth=1320 fbheight=2868 fbpitch=460 touchscreen=1 touch_lat=0 ace6_buttons=1 "
    "lowdma=0xa8000000 lowdma_mb=128 pcie=10 pcie_power=1 pcie_sleep_clock=board "
    "pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf "
    "wifi=1 wifi_mlo=1 wifi_station=1 bt=4 torch=1 hv_haptic=4 cam=5 cam_hw=1 -v"
)


def run(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def say(text: str) -> None:
    print(f"assemble: {text}", flush=True)


def seven_zip() -> str:
    names = ("7zz", "7z", "7zz.exe", "7z.exe") if os.name == "nt" else ("7zz", "7z")
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    if os.name == "nt":
        for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(env_key)
            if base:
                cand = Path(base) / "7-Zip" / "7z.exe"
                if cand.is_file():
                    return str(cand)
    raise SystemExit(
        "7-Zip is not on PATH: install 7-Zip 23+ (Windows: winget install 7zip.7zip; "
        "macOS: brew install sevenzip; Linux: apt install 7zip)"
    )


def load_release():
    manifest_path = RELEASE / "manifest.json"
    if not manifest_path.is_file():
        raise SystemExit(f"missing {manifest_path}: run assemble.py from an unpacked Ace 6 release bundle")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for rel, want in manifest["files"].items():
        if rel != "manifest.json" and digest(RELEASE / rel) != want:
            raise SystemExit(f"{rel}: SHA-256 differs from manifest.json; unpack the release again")
    recipes = plistlib.loads((RELEASE / "local-files.plist").read_bytes())
    if recipes["format"] != localfiles.FORMAT:
        raise SystemExit("local-files.plist is of another format than this assemble.py")
    return manifest, recipes["files"]


def fetch_ipsw(target: Path) -> None:
    manifest, _ = load_release()
    ipsw = manifest["ios"]["ipsw"]
    target.mkdir(parents=True, exist_ok=True)
    for name in DMGS:
        member = ipsw["members"][name]
        out = target / f"{name}.dmg"
        if out.is_file() and out.stat().st_size == manifest["ios"]["dmg_bytes"][name]:
            say(f"{out} is there")
            continue
        raw = target / member
        say(f"downloading {member} ({name}.dmg)")
        run([sys.executable, RELEASE / "tools/ipsw/fetch.py", member, raw, ipsw["url"], ipsw["zip_bytes"]])
        if member.endswith(".aea"):
            say(f"decrypting {raw.name}")
            run([sys.executable, RELEASE / "tools/ipsw/aea.py", raw, out])
            raw.unlink()
        else:
            raw.replace(out)
    say(f"{target}: {', '.join(f'{n}.dmg' for n in DMGS)} ready")


def extract_ios(seven: str, ipsw: Path, refs: set[str], work: Path) -> dict[str, Path]:
    """Read required iOS files out of the DMGs with 7-Zip: ref -> path."""
    found = {}
    for volume in DMGS:
        paths = sorted({ref.split(":", 1)[1] for ref in refs if ref.startswith(volume + ":")})
        if not paths:
            continue
        listing = work / f"{volume}.list"
        listing.write_text("".join(p + "\n" for p in paths), encoding="utf-8")
        out = work / volume
        run([seven, "x", "-y", "-bso0", "-bsp0", ipsw / f"{volume}.dmg", f"-o{out}", f"@{listing}"])
        for p in paths:
            extracted = out / Path(*p.split("/"))
            if not extracted.is_file():
                raise SystemExit(f"{volume}.dmg has no {p}: is it the release's iOS build?")
            found[f"{volume}:{p}"] = extracted
    return found


def var_skeleton(seven: str, ipsw: Path, work: Path) -> str:
    listing = work / "var.slt"
    with open(listing, "wb") as out:
        run([seven, "l", "-slt", ipsw / "os.dmg", "private/var/*"], stdout=out, stderr=subprocess.DEVNULL)
    return run(
        [sys.executable, U / "ios26/full-system.py", "skeleton", listing],
        capture_output=True, text=True,
    ).stdout


def firmware(args, recipes, work: Path) -> dict[str, bytes]:
    """name -> bytes of every vendor firmware file the recipes request."""
    images = {"modem": args.modem, "bluetooth": args.bluetooth}
    files: dict[str, bytes] = {}
    for source, tool in FIRMWARE_TOOLS.items():
        out = work / f"fw-{source}"
        run([sys.executable, K / "tools" / tool, "extract", images[source], out], stdout=subprocess.DEVNULL)
        for r in recipes:
            if r["kind"] == "firmware" and r["source"] == source:
                path = out / r["name"]
                if not path.is_file():
                    raise SystemExit(f"{images[source]} has no {r['name']}: is it this phone's {source}_a partition?")
                files[r["name"]] = path.read_bytes()
    for r in recipes:
        if r["kind"] != "firmware":
            continue
        src = r["source"]
        if src == "zap":
            files[r["name"]] = args.zap.read_bytes()
        elif src == "gpu":
            gpu_dir = getattr(args, 'gpu', None)
            path = (gpu_dir or Path()) / r['name']
            if gpu_dir is None or not path.is_file():
                raise SystemExit(f"this release requires --gpu DIR with the phone's {r['name']}")
            files[r['name']] = path.read_bytes()
        elif src == "iris":
            if args.iris is None:
                raise SystemExit("this release requires --iris FILE (the phone's vpu35_4v.mbn)")
            files[r["name"]] = args.iris.read_bytes()
        elif src == "camera":
            module = (args.camera or Path()) / r["module"]
            if args.camera is None or not module.is_file():
                raise SystemExit(f"this release requires --camera DIR with the phone's {r['module']}")
            role = r.get("role")
            if role in ace6_camera.PROFILES:
                blob, _ = ace6_camera.build_profile(module, role)
                files[r["name"]] = blob
            else:
                out = work / r["name"]
                run([sys.executable, K / "tools/camsensor.py", "--profile", module, r["mode"], out],
                    stdout=subprocess.DEVNULL)
                files[r["name"]] = out.read_bytes()
        elif src == "camera-tuning":
            tuned = (args.camera or Path()) / r["tuned"]
            inputs = [tuned]
            if "module" in r:
                inputs.append((args.camera or Path()) / r["module"])
            for f in inputs:
                if args.camera is None or not f.is_file():
                    raise SystemExit(f"this release requires --camera DIR with the phone's {f.name}")
            out = work / r["name"]
            cmd = [sys.executable, K / "tools/camtuning.py", tuned, out]
            if "module" in r:
                cmd.extend([inputs[1], r["mode"]])
            run(cmd,
                stdout=subprocess.DEVNULL)
            files[r["name"]] = out.read_bytes()
    return files


def resolve_adb_serial(serial: str | None) -> str:
    target = (serial or os.environ.get("ANDROID_SERIAL") or "").strip()
    if target:
        return target
    res = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=15, check=False)
    if res.returncode != 0:
        raise SystemExit("could not query adb devices")
    attached = []
    for line in res.stdout.splitlines():
        cols = line.split()
        if len(cols) == 2 and cols[1] == "device":
            attached.append(cols[0])
    if len(attached) != 1:
        raise SystemExit("expected one authorized Android device (pass --serial or set ANDROID_SERIAL)")
    return attached[0]


def export_wifi_mac(serial: str | None, output: Path) -> None:
    from wifi_mac import normalize_factory_mac

    dev = resolve_adb_serial(serial)
    address = None
    for shell_args in (
        ["ethtool", "-P", "wlan0"],
        ["su", "-c", "ethtool -P wlan0"],
        ["su", "-c", "cat /sys/class/net/wlan0/address"],
    ):
        try:
            res = subprocess.run(["adb", "-s", dev, "shell", *shell_args],
                                 capture_output=True, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise SystemExit("could not query the selected Android device with adb") from None
        if res.returncode != 0:
            continue
        text = res.stdout.decode("ascii", errors="ignore").strip()
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) != 1:
            continue
        line = lines[0]
        prefix = "Permanent address: "
        if line.startswith(prefix):
            line = line[len(prefix):].strip()
        try:
            address = normalize_factory_mac(line)
            break
        except ValueError:
            continue

    if address is None:
        raise SystemExit("Android did not return a valid permanent wlan0 MAC address")

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, mode="w", encoding="ascii",
                                         newline="\n", delete=False) as f:
            temporary = Path(f.name)
            if os.name != "nt" and hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), 0o600)
            f.write(address + "\n")
        os.replace(temporary, output)
    except OSError:
        raise SystemExit("could not save the factory address file") from None
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink(missing_ok=True)
    say(f"saved the permanent wlan0 address to {output}")


def _adb_exec_out_to_file(dev: str, remote_cmd: str, dst: Path, compress_gz: bool = False) -> int:
    """Stream binary output from Android via `adb exec-out` (binary-safe on Windows)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(["adb", "-s", dev, "exec-out", remote_cmd],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdout is not None and proc.stderr is not None
    written = 0
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    try:
        if compress_gz:
            with gzip.open(tmp, "wb", compresslevel=1) as out:
                for chunk in iter(lambda: proc.stdout.read(1 << 20), b""):
                    out.write(chunk)
                    written += len(chunk)
        else:
            with tmp.open("wb") as out:
                for chunk in iter(lambda: proc.stdout.read(1 << 20), b""):
                    out.write(chunk)
                    written += len(chunk)
        err = proc.stderr.read()
        rc = proc.wait()
        if rc != 0 or written == 0:
            raise SystemExit(
                f"adb exec-out failed for {dst.name} (rc={rc}, bytes={written}): "
                f"{err.decode('utf-8', errors='replace').strip()}"
            )
        os.replace(tmp, dst)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
    return written


def backup_partitions(serial: str | None, output: Path, full: bool) -> None:
    """Back up PLQ110 stock partitions and LUN 0/4 GPT headers (cross-platform)."""
    dev = resolve_adb_serial(serial)
    output.mkdir(parents=True, exist_ok=True)
    parts = [
        "boot_a", "boot_b", "vbmeta_a", "vbmeta_b",
        "init_boot_a", "init_boot_b", "vendor_boot_a", "vendor_boot_b",
        "dtbo_a", "dtbo_b",
    ]
    records = {}
    for part in parts:
        dst = output / f"{part}.img"
        say(f"backing up {part} -> {dst.name}")
        _adb_exec_out_to_file(dev, f"su -c 'dd if=/dev/block/by-name/{part} bs=4096 2>/dev/null'", dst)
        records[dst.name] = {"bytes": dst.stat().st_size, "sha256": digest(dst)}
    for name, blk in (("lun0-gpt-head.bin", "/dev/block/sda"), ("lun4-gpt-head.bin", "/dev/block/sde")):
        dst = output / name
        say(f"backing up {name}")
        _adb_exec_out_to_file(dev, f"su -c 'dd if={blk} bs=4096 count=34 2>/dev/null'", dst)
        records[dst.name] = {"bytes": dst.stat().st_size, "sha256": digest(dst)}
    if full:
        for part in ("modem_a", "bluetooth_a", "modemst1", "modemst2", "fsg", "persist"):
            dst = output / f"{part}.img.gz"
            say(f"backing up {part} (gzip) -> {dst.name}")
            _adb_exec_out_to_file(
                dev, f"su -c 'dd if=/dev/block/by-name/{part} bs=4096 2>/dev/null'", dst, compress_gz=True
            )
            records[dst.name] = {"bytes": dst.stat().st_size, "sha256": digest(dst)}
    (output / "manifest.json").write_text(json.dumps({"files": records}, indent=2) + "\n", encoding="utf-8")
    sums = "".join(f"{meta['sha256']}  {name}\n" for name, meta in sorted(records.items()))
    (output / "SHA256SUMS").write_text(sums, encoding="utf-8")
    say(f"backup complete: {output} ({len(records)} files, manifest.json & SHA256SUMS written)")


def pull_firmware(serial: str | None, output: Path) -> None:
    """Pull PLQ110 runtime.dtb, Wi-Fi MAC, and vendor firmware over adb (cross-platform)."""
    dev = resolve_adb_serial(serial)
    output.mkdir(parents=True, exist_ok=True)
    priv = output / "private"
    if not (priv / "runtime.dtb").is_file() or not (priv / "uefi.img").is_file():
        say("capturing runtime.dtb and stock UEFI from the active slot")
        with tempfile.TemporaryDirectory(prefix="ace6-capture-") as tmp:
            captured = Path(tmp) / "private"
            run([sys.executable, RELEASE / "tools/ace6/capture.py", "--serial", dev, "--firmware", "--out", captured])
            priv.mkdir(parents=True, exist_ok=True)
            for name in ("runtime.dtb", "iomem.txt", "uefi.img"):
                dst = priv / name
                if not dst.exists():
                    shutil.copyfile(captured / name, dst)
                    dst.chmod(0o600)
    export_wifi_mac(dev, output / "wifi-mac.txt")

    cam_dir = output / "camera"
    cam_dir.mkdir(parents=True, exist_ok=True)
    for remote, local in (
        ("/odm/firmware/gen80000_zap.mbn", output / "gen80000_zap.mbn"),
        ("/odm/lib64/camera/com.qti.sensormodule.ktmFront.bin", cam_dir / "com.qti.sensormodule.ktmFront.bin"),
        ("/odm/lib64/camera/com.qti.sensormodule.ktmMain.bin", cam_dir / "com.qti.sensormodule.ktmMain.bin"),
        ("/odm/lib64/camera/com.qti.sensormodule.ktmWideF.bin", cam_dir / "com.qti.sensormodule.ktmWideF.bin"),
        ("/odm/lib64/camera/com.qti.tuned.ktmFront.bin", cam_dir / "com.qti.tuned.ktmFront.bin"),
        ("/odm/lib64/camera/com.qti.tuned.ktmMain.bin", cam_dir / "com.qti.tuned.ktmMain.bin"),
        ("/odm/lib64/camera/com.qti.tuned.ktmWide.bin", cam_dir / "com.qti.tuned.ktmWide.bin"),
    ):
        say(f"pulling {remote}")
        run(["adb", "-s", dev, "pull", remote, local], stdout=subprocess.DEVNULL)

    gpu_dir = output / 'gpu'
    gpu_dir.mkdir(parents=True, exist_ok=True)
    for name in ('gen80000_aqe.fw', 'gen80000_gmu.bin', 'gen80000_sqe.fw'):
        res = subprocess.run(["adb", "-s", dev, "shell",
                              f"find /odm/firmware /vendor/firmware -name {name} 2>/dev/null"],
                             capture_output=True, text=True, check=False)
        candidates = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        if not candidates:
            raise SystemExit(f"cannot locate {name} on this phone")
        run(["adb", "-s", dev, "pull", candidates[0], gpu_dir / name], stdout=subprocess.DEVNULL)

    res = subprocess.run(
        ["adb", "-s", dev, "shell", "find /odm/firmware /vendor/firmware -name vpu35_4v.mbn 2>/dev/null"],
        capture_output=True, text=True, check=False,
    )
    iris_paths = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if iris_paths:
        say(f"pulling {iris_paths[0]}")
        run(["adb", "-s", dev, "pull", iris_paths[0], output / "vpu35_4v.mbn"], stdout=subprocess.DEVNULL)
    else:
        say("warning: vpu35_4v.mbn not found under /odm/firmware or /vendor/firmware")

    for part in ("modem_a", "bluetooth_a"):
        dst = output / f"{part}.img.gz"
        say(f"streaming {part} -> {dst.name}")
        _adb_exec_out_to_file(
            dev, f"su -c 'dd if=/dev/block/by-name/{part} bs=4096 2>/dev/null'", dst, compress_gz=True
        )
    say(f"firmware ready in {output}")


def cmdline_for_device(display: str, wifi_mac: str | None, extra: str = "") -> str:
    if display not in DISPLAY_PROFILES:
        raise SystemExit(f"unsupported display profile: {display}")
    base = BASE_CMDLINE.replace(DISPLAY_PROFILES["1320x2868"], DISPLAY_PROFILES[display], 1)
    if display == "1272x2800":
        base = base.replace(" fb_dpu_scale=1", "", 1)
    parts = [base]
    if wifi_mac:
        parts.append(f"wifi_mac={wifi_mac}")
    if extra.strip():
        parts.append(extra.strip())
    return " ".join(parts)


def assemble_android_v4(body: bytes, dtb: bytes) -> bytes:
    kernel = gzip.compress(body, compresslevel=9, mtime=0) + dtb
    hdr = bytearray(BOOT_PAGE)
    hdr[:8] = b"ANDROID!"
    struct.pack_into("<4I", hdr, 8, len(kernel), 0, 0, 1584)
    struct.pack_into("<I", hdr, 40, 4)
    hdr[44:44 + len(LOADER_CMDLINE) + 1] = LOADER_CMDLINE + b"\0"
    return bytes(hdr) + kernel + bytes(-len(kernel) % BOOT_PAGE)


def add_avb_footer(src_img: Path, dst_img: Path, source_sha256: str) -> None:
    if src_img.stat().st_size >= PARTITION_BYTES - (1 << 20):
        raise SystemExit("ram-verify image too large for 96 MiB boot_b partition")
    shutil.copyfile(src_img, dst_img)
    run([
        sys.executable, "-I", AVB, "add_hash_footer",
        "--image", dst_img,
        "--partition_size", str(PARTITION_BYTES),
        "--partition_name", "boot",
        "--hash_algorithm", "sha256",
        "--salt", source_sha256[:32],
        "--algorithm", "NONE",
        "--rollback_index", "0",
        "--rollback_index_location", "0",
    ], stdout=subprocess.DEVNULL)
    run([sys.executable, "-I", AVB, "verify_image", "--image", dst_img], stdout=subprocess.DEVNULL)


def seal_ace6_boot(manifest: dict, root_image: Path, dtb_bytes: bytes, ram_out: Path,
                   boot_out: Path, work: Path, display: str, wifi_mac: str | None,
                   fd_bytes: bytes | None = None) -> None:
    """Seal kernel + md0 + md1 into carrier.xnup, patch boot-shim, and emit ram-verify.img + boot-ios.img."""
    identity = manifest.get("identity", "v54")
    full_cmd = cmdline_for_device(display, wifi_mac, manifest.get("extra_cmdline", ""))
    carrier_path = work / "carrier.xnup"
    run([
        sys.executable, MKPAYLOAD,
        "-o", carrier_path,
        "--identity", identity,
        "--cmdline", full_cmd,
        f"kernel={RELEASE / 'payload/kernel.bin'}",
        f"ramdisk={root_image}",
        f"rdimage={RELEASE / 'payload/flashboot.apfs'}",
    ], stdout=subprocess.DEVNULL)
    carrier = carrier_path.read_bytes()
    fd = fd_bytes if fd_bytes is not None else (RELEASE / "payload/SILICIUM_UEFI.fd").read_bytes()
    shim_meta = manifest["shim"]
    shim_template = (RELEASE / "payload/boot-shim.bin").read_bytes()
    shim = ace6_shim.patch_shim(
        shim_template,
        old_xnup_bytes=int(shim_meta["template_xnup_bytes"]),
        new_xnup_bytes=len(carrier),
        fd_size=len(fd),
    )
    ram_bytes = assemble_android_v4(shim + fd + carrier, dtb_bytes)
    ram_out.write_bytes(ram_bytes)
    ram_sha = hashlib.sha256(ram_bytes).hexdigest()
    add_avb_footer(ram_out, boot_out, ram_sha)
    if wifi_mac and os.name != "nt":
        boot_out.chmod(0o600)


def check_wifi_mac_input(manifest: dict, path: Path | None) -> str | None:
    if manifest.get("requires_factory_wifi_mac", False):
        if path is None:
            raise SystemExit("this release requires --wifi-mac-file FILE from the phone's Android installation")
        from wifi_mac import read_factory_mac

        try:
            return read_factory_mac(path)
        except ValueError:
            raise SystemExit("cannot read a single valid factory address from --wifi-mac-file") from None
    if path is not None:
        from wifi_mac import read_factory_mac

        try:
            return read_factory_mac(path)
        except ValueError:
            raise SystemExit("cannot read a single valid factory address from --wifi-mac-file") from None
    return None


def build(args) -> None:
    manifest, recipes = load_release()
    wifi_mac = check_wifi_mac_input(manifest, args.wifi_mac_file)
    seven = seven_zip()
    uefi_image = getattr(args, "uefi", None)
    if manifest.get("dxe_recipe") and (uefi_image is None or not uefi_image.is_file()):
        raise SystemExit("this release requires --uefi FILE captured from the phone's active UEFI partition")

    for name in DMGS:
        dmg = args.ipsw / f"{name}.dmg"
        want = manifest["ios"]["dmg_bytes"][name]
        if not dmg.is_file() or dmg.stat().st_size != want:
            raise SystemExit(f"{dmg}: missing or not {want} bytes; run `assemble.py ipsw {args.ipsw}` first")
    for path in (args.dtb, args.modem, args.bluetooth, args.zap, *([args.iris] if args.iris else [])):
        if not path.is_file():
            raise SystemExit(f"{path}: not found")

    dtb_bytes = hardware.read_bounded(args.dtb, 2 << 20)
    hardware.check_dtb(dtb_bytes)
    args.output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="assemble-") as tmp:
        work = Path(tmp)
        say("reading the iOS files the release needs out of the IPSW")
        ios = extract_ios(seven, args.ipsw, {r["from"] for r in recipes if "from" in r}, work)
        skeleton = var_skeleton(seven, args.ipsw, work)
        say("extracting the phone's firmware")
        fw = firmware(args, recipes, work)

        say("making the root image (cross-platform APFS manifest mode)")
        staging = work / "root"
        staging.mkdir()
        by_path = {r["path"]: r for r in recipes}
        entries = manifest["root"]["entries"]
        for rel, kind, mode, target in entries:
            dest = staging / Path(*rel.split("/"))
            if kind == "dir":
                dest.mkdir(parents=True, exist_ok=True)
            elif kind == "link":
                # Links are injected via mkapfs.py manifest= so Windows needs no symlink privilege.
                continue
            elif rel not in by_path:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(RELEASE / "root" / Path(*rel.split("/")), dest)

        jobs_dir = staging / "LaunchDaemons"
        order = sorted(recipes, key=lambda r: r["kind"] == "cache")
        for r in order:
            jobs = {p.name: p.read_bytes() for p in jobs_dir.glob("*.plist")} if r["kind"] == "cache" else {}
            data = localfiles.make(r, lambda ref: ios[ref].read_bytes(), skeleton, jobs, lambda name: fw[name])
            dest = staging / Path(*r["path"].split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)

        apfs_manifest = work / "root.manifest"
        localfiles.write_apfs_manifest(entries, apfs_manifest)
        tree_sha = localfiles.tree_digest_from_entries(staging, entries)

        root_image = args.output / "root.apfs"
        image_name = manifest.get("apfs_image_name", "root.apfs")
        if not isinstance(image_name, str) or Path(image_name).name != image_name or image_name in ("", ".", ".."):
            raise SystemExit("invalid APFS image name in release manifest")
        packed_image = work / image_name
        mkapfs_cmd = [
            sys.executable, U / "tools/apfs/mkapfs.py",
            "-z", "--plain", "fw",
            "-o", packed_image,
        ]
        if manifest.get("md1_blocks"):
            mkapfs_cmd.extend(["--blocks", str(manifest["md1_blocks"])])
        if manifest.get("apfs_time"):
            mkapfs_cmd.extend(["--time", str(manifest["apfs_time"])])
        mkapfs_cmd.append(f"{manifest['volume']}={staging},manifest={apfs_manifest}")
        run(mkapfs_cmd, stdout=subprocess.DEVNULL)
        shutil.copyfile(packed_image, root_image)

        expected = manifest["expected"]
        same_fw = all(localfiles.sha256(fw[n]) == h for n, h in expected["firmware_sha256"].items())
        if same_fw and tree_sha != expected["tree_sha256"]:
            raise SystemExit("the firmware matches the release, but the assembled root tree differs")
        root_sha = digest(root_image)

        say("sealing Ace 6 Mu-Silicium boot-ios.img (96 MiB + AVB footer)")
        ram_img = args.output / "ram-verify.img"
        boot_img = args.output / "boot-ios.img"
        fd_bytes = None
        if manifest.get("dxe_recipe"):
            say("reconstructing UEFI from this phone's firmware")
            try:
                fd_bytes = ace6_dxe.restore((RELEASE / "payload/uefi-outer.template").read_bytes(),
                                            (RELEASE / "payload/uefi-inner.template").read_bytes(),
                                            manifest["dxe_recipe"], uefi_image.read_bytes())
            except (OSError, ValueError, RuntimeError) as exc:
                raise SystemExit(f"cannot reconstruct UEFI: {exc}") from exc
        if fd_bytes is None:
            seal_ace6_boot(manifest, root_image, dtb_bytes, ram_img, boot_img, work, args.display, wifi_mac)
        else:
            seal_ace6_boot(manifest, root_image, dtb_bytes, ram_img, boot_img, work, args.display, wifi_mac, fd_bytes)

    say(f"{root_image}: {root_image.stat().st_size} bytes, SHA-256 {root_sha}")
    say(f"{ram_img}: {ram_img.stat().st_size} bytes, SHA-256 {digest(ram_img)}")
    say(f"{boot_img}: {boot_img.stat().st_size} bytes, SHA-256 {digest(boot_img)}")
    if not same_fw:
        changed = [n for n, h in expected["firmware_sha256"].items() if localfiles.sha256(fw[n]) != h]
        say(f"the phone's firmware differs from the reference device in {', '.join(changed)}")
    elif root_sha != expected["root_sha256"]:
        say(f"the root tree matches the release; this Python's zlib is {zlib.ZLIB_RUNTIME_VERSION}, "
            f"the release used {expected['zlib']}")
    if wifi_mac:
        say("boot-ios.img includes this phone's permanent Wi-Fi MAC address")


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "flash":
        res = subprocess.run([sys.executable, str(FLASH_TOOL), *sys.argv[2:]], check=False)
        raise SystemExit(res.returncode)

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ipsw", help="download and decrypt the three iOS disk images")
    p.add_argument("dir", type=Path)

    p = sub.add_parser("wifi-mac", help="save wlan0's permanent address from stock Android")
    p.add_argument("--serial", default=None, help="Android device serial (default: ANDROID_SERIAL or sole device)")
    p.add_argument("-o", "--output", type=Path, required=True, help="local address file")

    p = sub.add_parser("backup", help="back up stock boot/vbmeta/GPT partitions over adb (Windows-safe)")
    p.add_argument("--serial", default=None, help="Android device serial (default: ANDROID_SERIAL or sole device)")
    p.add_argument("--full", action="store_true", help="also back up modem_a/bluetooth_a/modemst1/modemst2/fsg/persist")
    p.add_argument("-o", "--output", type=Path, default=Path("ace6-backup"), help="backup output directory")

    p = sub.add_parser("pull-fw", help="pull runtime.dtb, Wi-Fi MAC and hardware firmware over adb (Windows-safe)")
    p.add_argument("--serial", default=None, help="Android device serial (default: ANDROID_SERIAL or sole device)")
    p.add_argument("-o", "--output", type=Path, default=Path("fw"), help="firmware output directory")

    p = sub.add_parser("build", help="make root.apfs, ram-verify.img and boot-ios.img")
    p.add_argument("--ipsw", type=Path, required=True, help="directory with os.dmg, systemos.dmg, appos.dmg")
    p.add_argument("--dtb", type=Path, required=True, help="this PLQ110's runtime.dtb (from capture.py)")
    p.add_argument("--uefi", type=Path, help="this PLQ110's stock uefi.img (from pull-fw)")
    p.add_argument("--wifi-mac-file", type=Path, help="file containing this phone's permanent Wi-Fi MAC")
    p.add_argument("--modem", type=Path, required=True, help="this phone's modem_a image (.img or .img.gz)")
    p.add_argument("--bluetooth", type=Path, required=True, help="this phone's bluetooth_a image (.img or .img.gz)")
    p.add_argument("--zap", type=Path, required=True, help="this phone's /odm/firmware/gen80000_zap.mbn")
    p.add_argument("--gpu", type=Path, help="directory with this phone's gen80000 GPU firmware")
    p.add_argument("--iris", type=Path, help="this phone's signed vpu35_4v.mbn")
    p.add_argument("--camera", type=Path, help="directory containing ktmFront.bin and ktmMain.bin")
    p.add_argument("--display", default="1320x2868", choices=tuple(DISPLAY_PROFILES),
                   help="logical iOS display canvas profile (default: 1320x2868)")
    p.add_argument("-o", "--output", type=Path, default=Path("out"))

    sub.add_parser("flash", help="forward to k90_flash_slot_b.py (preflight / ram-verify / flash-activate / rollback)")

    args = ap.parse_args()
    if sys.version_info < (3, 10):
        raise SystemExit("Python 3.10 or newer is needed")
    if args.command == "ipsw":
        fetch_ipsw(args.dir)
    elif args.command == "wifi-mac":
        export_wifi_mac(args.serial, args.output)
    elif args.command == "backup":
        backup_partitions(args.serial, args.output, args.full)
    elif args.command == "pull-fw":
        pull_firmware(args.serial, args.output)
    else:
        build(args)


if __name__ == "__main__":
    main()
