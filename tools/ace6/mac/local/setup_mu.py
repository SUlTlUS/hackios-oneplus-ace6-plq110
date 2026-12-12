#!/usr/bin/env python3
"""Bootstrap Mu-Silicium UEFI, EDK2 BaseTools, and Ace 6 stock QCOM DXEs for fresh clones."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))

import extract_stock_dxes  # noqa: E402
import host  # noqa: E402

MU_URL = "https://github.com/Project-Silicium/Mu-Silicium.git"
MU_COMMIT = "8471e47f5248ebbffc2e6196b683204163efe155"
MU_DIR = ROOT / "out/ace6/mu"
BASETOOLS_BIN = MU_DIR / "Mu_Basecore/BaseTools/Source/C/bin/GenFv"


def ensure_mu_repo(url: str, commit: str, update_submodules: bool = True) -> None:
    if (MU_DIR / ".git").exists():
        rev = subprocess.check_output(["git", "-C", str(MU_DIR), "rev-parse", "HEAD"], text=True).strip()
        if rev != commit:
            raise SystemExit(f"setup_mu: existing Mu checkout is {rev}, expected {commit}; use a clean build directory")
        print(f"setup_mu: existing Mu-Silicium checkout at {rev}")
    else:
        MU_DIR.parent.mkdir(parents=True, exist_ok=True)
        print(f"setup_mu: cloning {url} -> {MU_DIR}")
        subprocess.run(["git", "clone", url, str(MU_DIR)], check=True)
        subprocess.run(["git", "-C", str(MU_DIR), "checkout", commit], check=True)
    if update_submodules:
        print("setup_mu: updating Mu-Silicium submodules")
        subprocess.run(["git", "-C", str(MU_DIR), "submodule", "update", "--init", "--depth", "1"], check=True)
        core = MU_DIR / "Mu_Basecore"
        required = (
            "BaseTools/Source/C/BrotliCompress/brotli",
            "MdeModulePkg/Library/BrotliCustomDecompressLib/brotli",
            "MdeModulePkg/Universal/RegularExpressionDxe/oniguruma",
            "MdePkg/Library/BaseFdtLib/libfdt",
            "MdePkg/Library/MipiSysTLib/mipisyst",
        )
        subprocess.run(["git", "-C", str(core), "submodule", "update", "--init", "--depth", "1", "--", *required], check=True)


def ensure_basetools() -> None:
    if BASETOOLS_BIN.is_file() and os.access(BASETOOLS_BIN, os.X_OK):
        print(f"setup_mu: EDK2 BaseTools ready ({BASETOOLS_BIN})")
        return
    print("setup_mu: building EDK2 BaseTools")
    host.basetools()


def ensure_stock_dxes(uefi_img: Path) -> None:
    manifest = MU_DIR / "Binaries/ace6/manifest.json"
    if manifest.is_file():
        if not uefi_img.is_file():
            raise SystemExit(f"setup_mu: missing source UEFI image {uefi_img}")
        metadata = json.loads(manifest.read_text())
        if metadata.get('source_sha256') != hashlib.sha256(uefi_img.read_bytes()).hexdigest():
            raise SystemExit("setup_mu: existing DXE inputs came from a different UEFI image; use a clean build directory")
        print(f"setup_mu: stock QCOM DXEs already extracted ({manifest})")
        return
    if not uefi_img.is_file():
        raise SystemExit(
            f"setup_mu: {uefi_img} not found; capture it from your PLQ110 first:\n"
            f"  python3 tools/ace6/capture.py --firmware --out out/ace6/private"
        )
    print(f"setup_mu: extracting stock QCOM DXEs from {uefi_img}")
    extract_stock_dxes.UEFI_IMG = uefi_img
    extract_stock_dxes.main()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mu-url", default=MU_URL, help=f"Mu-Silicium Git URL (default: {MU_URL})")
    ap.add_argument("--mu-commit", default=MU_COMMIT, help=f"Pinned Mu-Silicium commit (default: {MU_COMMIT})")
    ap.add_argument("--uefi-img", type=Path, default=ROOT / "out/ace6/private/uefi.img",
                    help="Captured PLQ110 uefi.img (from tools/ace6/capture.py --firmware)")
    ap.add_argument("--skip-submodules", action="store_true", help="Skip git submodule update")
    ap.add_argument("--skip-basetools", action="store_true", help="Skip building EDK2 BaseTools")
    args = ap.parse_args()

    ensure_mu_repo(args.mu_url, args.mu_commit, update_submodules=not args.skip_submodules)
    if not args.skip_basetools:
        ensure_basetools()
    ensure_stock_dxes(args.uefi_img.expanduser().resolve())
    print("setup_mu: done")


if __name__ == "__main__":
    main()
