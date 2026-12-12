#!/usr/bin/env python3
"""Make a cross-platform OnePlus Ace 6 (PLQ110) release bundle (maintainer side, macOS).

usage: build-release.py VERSION --mu-dir DIR --root-dir DIR [--ipsw-dir DIR]
                        [-o DIR] [--allow-dirty]

Inputs (produced by docs/development.md on macOS):
  --mu-dir DIR     An ace6-k90-mu-* output directory containing SILICIUM_UEFI.fd,
                   ram-verify.img, carrier.xnup, and manifest.json (which locates
                   kernel, md0 flashboot.apfs, and md1 root.apfs).
  --root-dir DIR   The unpacked md1 root tree matching root.apfs.
  --ipsw-dir DIR   Directory containing decrypted os.dmg, systemos.dmg, appos.dmg
                   (default: out/ace6/inputs/ios26-23G90).
  --uefi-img FILE  Stock UEFI image matching the Mu build; used locally to make a DXE recipe.

Output:
  DIR/hackios-ace6-VERSION/           Unpacked release bundle (Windows / macOS / Linux)
  DIR/hackios-ace6-VERSION.tar.gz     Compressed release archive (no Apple / OnePlus blobs)
  DIR/hackios-ace6-VERSION.tar.gz.sha256
"""
from __future__ import annotations

import argparse
import datetime
import gzip
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
K = REPO / "hackios-xnu-kernel"
U = REPO / "hackios-xnu-userland"
sys.path.insert(0, str(HERE))
import ace6_shim  # noqa: E402
import ace6_dxe  # noqa: E402
import localfiles  # noqa: E402
from localfiles import file_sha256 as digest  # noqa: E402

IOS = U / "ios26"
IOS_VOLUMES = {
    "os": Path(os.environ.get("ACE6_IOS_OS_ROOT", str(IOS / "rootfs"))),
    "systemos": Path(os.environ.get("ACE6_IOS_SYSTEMOS_ROOT", str(IOS / "cryptex"))),
    "appos": Path(os.environ.get("ACE6_IOS_APPOS_ROOT", str(IOS / "cryptex-app"))),
}
ROOTFS_SLT = Path(os.environ.get("ACE6_IOS_ROOTFS_SLT", str(IOS / "rootfs.slt")))

IPSW_SOURCE = {
    "url": (
        "https://updates.cdn-apple.com/2026SummerFCS/"
        "c2f9fa07-0acc-4038-99f4-d7a4b1ac9c06/iPhone18,3_26.6.2_23G90_Restore.ipsw"
    ),
    "zip_bytes": 11481186987,
    "members": {
        "os": "094-96558-090.dmg.aea",
        "systemos": "094-95851-092.dmg.aea",
        "appos": "094-96441-094.dmg",
    },
}

VENDOR_FIRMWARE = {
    "gen80000_zap.mbn": "zap",
    "vpu35_4v.mbn": "iris",
    "amss20.bin": "modem",
    "regdb.bin": "modem",
    "bdwlang.elf": "modem",
    "phy_ucode20.elf": "modem",
    "hmtbtfw20.tlv": "bluetooth",
    "hmtbtfw20.ver": "bluetooth",
    "hmtnv20.bin": "bluetooth",
    "camera-ov20b-front-mode4.tab": "camera",
    "camera-ovx8000-wide-mode24.tab": "camera",
    "camera-ov08d10-uw-mode2.tab": "camera",
    "camera-ov20b40.isp": "camera-tuning",
    "camera-ovx8000.isp": "camera-tuning",
    "camera-ov08d10.isp": "camera-tuning",
}

CAMERA_PROFILES = {
    "camera-ov20b-front-mode4.tab": ("com.qti.sensormodule.ktmFront.bin", "front"),
    "camera-ovx8000-wide-mode24.tab": ("com.qti.sensormodule.ktmMain.bin", "back"),
    "camera-ov08d10-uw-mode2.tab": ("com.qti.sensormodule.ktmWideF.bin", "ultrawide"),
}

CAMERA_TUNINGS = {
    "camera-ov20b40.isp": "com.qti.tuned.ktmFront.bin",
    "camera-ovx8000.isp": "com.qti.tuned.ktmMain.bin",
    "camera-ov08d10.isp": "com.qti.tuned.ktmWide.bin",
}

PLIST_SOURCES = {
    "lib/CMCaptureResources/V57/": "os:System/Library/PrivateFrameworks/CMCapture.framework/V57/",
}

RELEASE_FIRMWARE = {
    "gen80000_aqe.fw",
    "gen80000_gmu.bin",
    "gen80000_sqe.fw",
    "LICENSE.qcom.txt",
    "NOTICE.qcom.txt",
    "com.apple.InterfaceNamer.control.plist",
}
REDISTRIBUTABLE_GPU = {'gen80000_aqe.fw', 'gen80000_gmu.bin', 'gen80000_sqe.fw'}

BUNDLED_TOOLS = [
    "tools/release/assemble.py",
    "tools/release/localfiles.py",
    "tools/release/ace6_camera.py",
    "tools/release/ace6_shim.py",
    "tools/release/ace6_dxe.py",
    "tools/ace6/mac/local/extract_stock_dxes.py",
    "tools/ace6/hardware.py",
    "tools/ace6/capture.py",
    "tools/ace6/mac/local/ace6_mkpayload.py",
    "tools/ace6/mac/local/k90_flash_slot_b.py",
    "tools/ace6/mac/local/device.py",
    "tools/ace6/mac/local/host.py",
    "tools/ace6/mac/local/layout.py",
    "tools/ipsw/fetch.py",
    "tools/ipsw/aea-key.py",
    "tools/ipsw/aea.py",
    "hackios-xnu-kernel/xnuloader/wifi_mac.py",
    "hackios-xnu-kernel/tools/mk-fw-wifi.py",
    "hackios-xnu-kernel/tools/mk-fw-bt.py",
    "hackios-xnu-kernel/tools/camsensor.py",
    "hackios-xnu-kernel/tools/camtuning.py",
    "hackios-xnu-kernel/tools/userdata-dual-carve.py",
    "hackios-xnu-kernel/prebuilt/avb/avbtool.py",
    "hackios-xnu-userland/tools/apfs/mkapfs.py",
    "hackios-xnu-userland/tools/apfs/annfs-to-apfs.py",
    "hackios-xnu-userland/ios26/full-system.py",
]

ANDROID_TOOLS = ('f2fs-resize', 'blkpg-tool')

LICENSES = {
    "hackios-oneplus-ace6-plq110.LICENSE": REPO / "LICENSE",
    "hackios-xnu-kernel.LICENSE": K / "LICENSE",
    "hackios-xnu-kernel.NOTICES.md": K / "NOTICES.md",
    "hackios-xnu-userland.LICENSE": U / "LICENSE",
    "qualcomm-gpu-firmware.LICENSE.txt": U / "firmware-gen8/LICENSE.qcom.txt",
    "qualcomm-gpu-firmware.NOTICE.txt": U / "firmware-gen8/NOTICE.qcom.txt",
}

THIRD_PARTY_PROVENANCE = {
    "hackios-xnu-kernel/prebuilt/avb/avbtool.py": {
        "origin": "Android Open Source Project (external/avb)",
        "license": "MIT",
    },
    "qualcomm-gpu-firmware": {
        "files": ["gen80000_aqe.fw", "gen80000_gmu.bin", "gen80000_sqe.fw"],
        "origin": "Qualcomm Adreno 8xx firmware redistribution (firmware-gen8/)",
        "description": "Only byte-for-byte matches to the licensed repository firmware are redistributed.",
        "license_file": "LICENSES/qualcomm-gpu-firmware.LICENSE.txt",
        "notice_file": "LICENSES/qualcomm-gpu-firmware.NOTICE.txt",
    },
    "vendor-firmware-local-extract": {
        "files": sorted(VENDOR_FIRMWARE),
        "origin": "Extracted locally from the user's own PLQ110 device by assemble.py (not redistributed)",
        "additional_files": sorted(REDISTRIBUTABLE_GPU),
        "license": "Device vendor proprietary (not redistributed)",
    },
    "qualcomm-uefi-dxe-local-extract": {
        "origin": "Extracted from the user's matching PLQ110 UEFI partition (not redistributed)",
        "license": "Device vendor proprietary (not redistributed)",
    },
}


def run(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def sources(allow_dirty: bool) -> dict[str, str]:
    commits = {}
    for name, path in (
        ("workspace", REPO),
        ("hackios-xnu-kernel", K),
        ("hackios-xnu-userland", U),
    ):
        if not (path / ".git").exists():
            tracked = subprocess.run(["git", "-C", str(REPO), "ls-files", "--", name],
                                     check=True, capture_output=True, text=True).stdout.strip()
            if not tracked:
                raise SystemExit(f"{name} is neither a repository nor tracked by the workspace")
            commits[name] = "workspace:" + commits["workspace"]
            continue
        rev = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                             check=True, capture_output=True, text=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(path), "status", "--porcelain", "--untracked-files=no"],
                               check=True, capture_output=True, text=True).stdout.strip()
        if dirty and not allow_dirty:
            raise SystemExit(f"{name} has uncommitted changes (pass --allow-dirty for a trial build)")
        commits[name] = rev + ("+dirty" if dirty else "")
    return commits


def extract_shim_from_ram_image(ram_img: Path, fd_bytes: bytes, carrier_bytes: bytes) -> bytes:
    """Extract and validate the compiled boot-tail shim from ram-verify.img."""
    raw = ram_img.read_bytes()
    if len(raw) <= 4096 or raw[:8] != b"ANDROID!":
        raise SystemExit(f"{ram_img}: invalid Android boot v4 image")
    ksize = struct.unpack_from("<I", raw, 8)[0]
    kblob = raw[4096:4096 + ksize]
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    body = decomp.decompress(kblob)
    tail_len = len(fd_bytes) + len(carrier_bytes)
    if len(body) <= tail_len:
        raise SystemExit(f"{ram_img}: decompressed body smaller than FD + carrier")
    shim_len = len(body) - tail_len
    shim = body[:shim_len]
    if body[shim_len:shim_len + len(fd_bytes)] != fd_bytes or body[shim_len + len(fd_bytes):] != carrier_bytes:
        raise SystemExit(f"{ram_img}: FD or carrier mismatch inside decompressed payload")
    # Self-test pure-Python patcher round-trip
    if ace6_shim.patch_shim(shim, len(carrier_bytes), len(carrier_bytes), len(fd_bytes)) != shim:
        raise SystemExit("boot-shim.bin failed ace6_shim.patch_shim self-test")
    return shim


def ios_index(sizes: set[int]) -> dict[int, list[tuple[str, str]]]:
    found: dict[int, list[tuple[str, str]]] = {}
    for volume, base in IOS_VOLUMES.items():
        if not base.is_dir():
            continue
        for directory, _, files in os.walk(base):
            for name in files:
                path = Path(directory) / name
                try:
                    st = path.lstat()
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size in sizes:
                    found.setdefault(st.st_size, []).append((volume, path.relative_to(base).as_posix()))
    return found


def read_ios(ref: str) -> bytes:
    volume, path = ref.split(":", 1)
    return (IOS_VOLUMES[volume] / path).read_bytes()


def firmware_source(name: str) -> str | None:
    if re.fullmatch(r"hmt[a-zA-Z0-9_.-]+", name):
        return "bluetooth"
    return VENDOR_FIRMWARE.get(name)


def check_firmware_recipes(root: Path) -> None:
    """Reject firmware recipes that the release assembler cannot reconstruct."""
    fw = root / "fw"
    if not fw.is_dir():
        return
    for path in fw.iterdir():
        if not path.is_file() or path.name in RELEASE_FIRMWARE:
            continue
        source = firmware_source(path.name)
        if source is None:
            raise SystemExit(f"fw/{path.name}: unknown firmware; add a verified local extraction recipe")
        if source == "camera-tuning" and path.name not in CAMERA_TUNINGS:
            raise SystemExit(f"fw/{path.name}: missing camera tuning reconstruction recipe")


def split(root: Path):
    files = {rel: root / rel for rel, kind, _, _ in localfiles.tree(root) if kind == "file"}
    sizes = {p.stat().st_size for p in files.values() if p.stat().st_size > 8}
    index = ios_index(sizes)
    recipes, review = {}, []
    for rel, path in files.items():
        data = path.read_bytes()
        name = path.name
        if rel.startswith('fw/') and name in REDISTRIBUTABLE_GPU:
            reference = U / 'firmware-gen8' / name
            if not reference.is_file() or data != reference.read_bytes():
                recipes[rel] = {'kind': 'firmware', 'name': name, 'source': 'gpu'}
                continue
        if rel.startswith("fw/") and name not in RELEASE_FIRMWARE:
            source = firmware_source(name)
            if source is None:
                raise SystemExit(f"{rel}: unknown firmware; add to VENDOR_FIRMWARE or RELEASE_FIRMWARE")
            recipes[rel] = {"kind": "firmware", "name": name, "source": source}
            if name in CAMERA_PROFILES:
                recipes[rel]["module"], recipes[rel]["role"] = CAMERA_PROFILES[name]
            if name in CAMERA_TUNINGS:
                recipes[rel]["tuned"] = CAMERA_TUNINGS[name]
            continue
        same = [ref for ref in index.get(len(data), []) if read_ios(":".join(ref)) == data] if len(data) > 8 else []
        if same:
            recipes[rel] = {"kind": "copy", "from": ":".join(same[0])}
        elif rel == "xpc/launchd.plist":
            recipes[rel] = {"kind": "cache", "from": "os:System/Library/xpc/launchd.plist"}
        elif rel == "etc/var.skel":
            recipes[rel] = {"kind": "skeleton"}
        elif any(rel.startswith(d) for d in PLIST_SOURCES):
            d = next(d for d in PLIST_SOURCES if rel.startswith(d))
            recipes[rel] = {"kind": "plist", "from": PLIST_SOURCES[d] + rel[len(d):]}
        elif rel.startswith("LaunchDaemons/"):
            for kind in ("LaunchDaemons", "LaunchAngels"):
                if (IOS_VOLUMES["os"] / "System/Library" / kind / name).is_file():
                    recipes[rel] = {"kind": "plist", "from": f"os:System/Library/{kind}/{name}"}
                    break
        if rel not in recipes and name.startswith("com.apple.") and not rel.startswith("var/") \
                and name not in RELEASE_FIRMWARE:
            review.append(rel)
    return recipes, review


def fill_edits(root: Path, recipes: dict, skeleton_text: str) -> None:
    jobs = {p.name: p.read_bytes() for p in sorted((root / "LaunchDaemons").glob("*.plist"))}
    for rel, recipe in recipes.items():
        wanted = (root / rel).read_bytes()
        recipe["path"] = rel
        recipe["sha256"] = localfiles.sha256(wanted)
        if recipe["kind"] == "plist":
            recipe["edits"] = localfiles.plist_edits(plistlib.loads(read_ios(recipe["from"])), plistlib.loads(wanted))
        elif recipe["kind"] == "cache":
            base = localfiles.cache_base(read_ios(recipe["from"]), jobs)
            recipe["edits"] = localfiles.plist_edits(base, plistlib.loads(wanted))
        elif recipe["kind"] == "skeleton":
            recipe["edits"] = localfiles.skeleton_edits(skeleton_text, wanted.decode())
    for rel, recipe in recipes.items():
        made = localfiles.make(recipe, read_ios, skeleton_text, jobs, lambda name: (root / "fw" / name).read_bytes())
        if made != (root / rel).read_bytes():
            raise SystemExit(f"{rel}: recipe round-trip mismatch")


def check_privacy(bundle: Path) -> None:
    home = str(Path.home()).encode()
    for path in bundle.rglob("*"):
        if ".ssh" in path.parts or path.name.startswith("ssh_host_"):
            raise SystemExit(f"{path}: SSH key found in release bundle")
        if path.is_file() and not path.is_symlink() and home in path.read_bytes():
            raise SystemExit(f"{path}: contains local home directory path")


def write_tar(bundle: Path, archive: Path) -> None:
    def clean(info):
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        return info

    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tar:
        tar.add(bundle, arcname=bundle.name, filter=clean)


def verify_root_image(root: Path, image: Path, volumes: dict) -> tuple[int, int]:
    """Rebuild the retained tree with the exact parameters used for the image."""
    blocks = volumes.get("md1_blocks")
    timestamp = volumes.get("apfs_time")
    if not isinstance(blocks, int) or blocks <= 0 or not isinstance(timestamp, int) or timestamp <= 0:
        raise SystemExit("volume manifest lacks md1_blocks/apfs_time; rebuild the md1 volume")
    if image.stat().st_size != blocks * 4096:
        raise SystemExit("md1 image size differs from its volume manifest")
    with tempfile.TemporaryDirectory(prefix="ace6-release-root-") as tmp:
        rebuilt = Path(tmp) / image.name
        run([sys.executable, U / "tools/apfs/mkapfs.py", "-z", "--plain", "fw", "--blocks", blocks,
             "--time", timestamp, "-o", rebuilt, f"PLQ110iOS={root}"], stdout=subprocess.DEVNULL)
        if digest(rebuilt) != digest(image):
            raise SystemExit("root tree does not reproduce md1 image; rebuild the volume and Mu package")
    return blocks, timestamp


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("version", help="vMAJOR.MINOR.PATCH")
    ap.add_argument("--mu-dir", type=Path, required=True, help="ace6-k90-mu-* directory")
    ap.add_argument("--root-dir", type=Path, required=True, help="unpacked md1 root directory")
    ap.add_argument("--ipsw-dir", type=Path, default=REPO / "out/ace6/inputs/ios26-23G90")
    ap.add_argument("--uefi-img", type=Path, default=REPO / "out/ace6/private/uefi.img",
                    help="local stock UEFI image matching the Mu build")
    ap.add_argument("-o", "--output", type=Path, default=REPO / "out/release")
    ap.add_argument("--allow-dirty", action="store_true")
    args = ap.parse_args()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", args.version):
        raise SystemExit("version must look like v0.1.0")

    mu_dir = args.mu_dir.resolve(strict=True)
    mu_man = json.loads((mu_dir / "manifest.json").read_text(encoding="utf-8"))
    if not mu_man.get("stock_qcom_drivers"):
        raise SystemExit("Mu manifest does not list the stock Qualcomm DXE drivers")
    fd_path = mu_dir / "SILICIUM_UEFI.fd"
    ram_path = mu_dir / "ram-verify.img"
    carrier_path = mu_dir / "carrier.xnup"
    kernel_path = Path(mu_man["kernel_path"])
    vols_dir = Path(mu_man["volumes_dir"])
    md0_path = vols_dir / "ace6-ios-md0.apfs"
    md1_path = vols_dir / "ace6-ios-md1.apfs"

    for p in (fd_path, ram_path, carrier_path, kernel_path, md0_path, md1_path, args.root_dir, ROOTFS_SLT, args.uefi_img):
        if not p.exists():
            raise SystemExit(f"{p}: missing required build artifact")
    for name in ANDROID_TOOLS:
        path = K / 'tools/android' / name
        if not path.is_file():
            raise SystemExit(f"{path}: missing; run tools/release/build-all.sh android")
    check_firmware_recipes(args.root_dir)
    for name in ("os", "systemos", "appos"):
        if not (args.ipsw_dir / f"{name}.dmg").is_file() or not IOS_VOLUMES[name].is_dir():
            raise SystemExit(f"missing {name}.dmg or extracted iOS {name} tree; prepare the IPSW inputs first")

    commits = sources(args.allow_dirty)
    volumes_manifest = json.loads((vols_dir / "manifest.json").read_text(encoding="utf-8"))
    md1_blocks, apfs_time = verify_root_image(args.root_dir, md1_path, volumes_manifest)
    fd_bytes = fd_path.read_bytes()
    try:
        fd_outer, fd_inner, fd_recipe = ace6_dxe.build_template(fd_bytes, args.uefi_img.read_bytes(),
                                                                 mu_man["stock_qcom_drivers"])
        ace6_dxe.restore(fd_outer, fd_inner, fd_recipe, args.uefi_img.read_bytes())
    except (ValueError, RuntimeError, OSError) as exc:
        raise SystemExit(f"cannot build DXE recipe: {exc}") from exc
    carrier_bytes = carrier_path.read_bytes()
    shim_bytes = extract_shim_from_ram_image(ram_path, fd_bytes, carrier_bytes)

    system = plistlib.loads((IOS_VOLUMES["os"] / "System/Library/CoreServices/SystemVersion.plist").read_bytes())
    recipes, review = split(args.root_dir)
    skeleton_text = run([sys.executable, IOS / "full-system.py", "skeleton", ROOTFS_SLT],
                        capture_output=True, text=True).stdout
    fill_edits(args.root_dir, recipes, skeleton_text)
    entries = localfiles.tree(args.root_dir)

    bundle = args.output / f"hackios-ace6-{args.version}"
    if bundle.exists():
        shutil.rmtree(bundle)
    (bundle / "root").mkdir(parents=True)
    for rel, kind, mode, _target in entries:
        dest = bundle / "root" / rel
        if kind == "dir":
            dest.mkdir(parents=True, exist_ok=True)
        elif kind == "link":
            # Links are recorded in manifest.json and created by mkapfs.py via manifest=.
            continue
        elif rel not in recipes:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(args.root_dir / rel, dest)
            os.chmod(dest, mode)

    (bundle / "payload").mkdir()
    shutil.copyfile(kernel_path, bundle / "payload/kernel.bin")
    shutil.copyfile(md0_path, bundle / "payload/flashboot.apfs")
    (bundle / "payload/uefi-outer.template").write_bytes(fd_outer)
    (bundle / "payload/uefi-inner.template").write_bytes(fd_inner)
    (bundle / "payload/boot-shim.bin").write_bytes(shim_bytes)

    for rel in BUNDLED_TOOLS:
        dst = bundle / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, dst)

    android_dir = bundle / 'hackios-xnu-kernel/tools/android'
    android_dir.mkdir(parents=True, exist_ok=True)
    for name in ANDROID_TOOLS:
        shutil.copyfile(K / 'tools/android' / name, android_dir / name)
        (android_dir / name).chmod(0o755)

    (bundle / "LICENSES").mkdir()
    for name, path in LICENSES.items():
        if not path.is_file():
            raise SystemExit(f"{path}: missing required license file")
        shutil.copyfile(path, bundle / "LICENSES" / name)
    (bundle / "LICENSES/THIRD_PARTY_PROVENANCE.json").write_text(
        json.dumps(THIRD_PARTY_PROVENANCE, indent=2) + "\n", encoding="utf-8"
    )
    (bundle / "local-files.plist").write_bytes(plistlib.dumps(
        {"format": localfiles.FORMAT, "files": [recipes[rel] for rel in sorted(recipes)]},
        fmt=plistlib.FMT_BINARY,
    ))

    manifest = {
        "version": args.version,
        "device": "PLQ110",
        "identity": mu_man.get("identity", "v54"),
        "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commits": commits,
        "ios": {
            "version": system["ProductVersion"],
            "build": system["ProductBuildVersion"],
            "device": "iPhone18,3",
            "ipsw": IPSW_SOURCE,
            "dmg_bytes": {n: (args.ipsw_dir / f"{n}.dmg").stat().st_size for n in ("os", "systemos", "appos")},
        },
        "volume": "PLQ110iOS",
        "md1_blocks": md1_blocks,
        "apfs_time": apfs_time,
        "apfs_image_name": md1_path.name,
        "requires_factory_wifi_mac": True,
        "dxe_recipe": fd_recipe,
        "shim": {
            "template_xnup_bytes": len(carrier_bytes),
            "fd_bytes": len(fd_bytes),
        },
        "root": {"entries": [list(e) for e in entries]},
        "expected": {
            "tree_sha256": localfiles.tree_digest_from_entries(args.root_dir, entries),
            "root_sha256": digest(md1_path),
            "zlib": zlib.ZLIB_RUNTIME_VERSION,
            "firmware_sha256": {r["name"]: r["sha256"] for r in recipes.values() if r["kind"] == "firmware"},
        },
        "files": {},
    }
    for path in sorted(p for p in bundle.rglob("*") if p.is_file() and not p.is_symlink()):
        manifest["files"][path.relative_to(bundle).as_posix()] = digest(path)
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")

    check_privacy(bundle)
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.output / f"{bundle.name}.tar.gz"
    write_tar(bundle, archive)
    (args.output / f"{archive.name}.sha256").write_text(f"{digest(archive)}  {archive.name}\n", encoding="utf-8")
    print(f"build-release: {archive} ({archive.stat().st_size} bytes)")
    for rel in review:
        print(f"build-release: review: {rel} is in the release under an Apple name")


if __name__ == "__main__":
    main()
