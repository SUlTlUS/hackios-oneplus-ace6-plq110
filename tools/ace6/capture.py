#!/usr/bin/env python3
"""Collect private PLQ110 board inputs from Android without changing the phone."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from hardware import check_dtb, check_iomem, check_elf


DEFAULT_DIR = Path(__file__).resolve().parents[2] / "out/ace6/private"


def command(args, **kwargs):
    return subprocess.run(args, check=True, timeout=90, stderr=subprocess.PIPE, **kwargs)


def select(adb, serial):
    listing = command([adb, "devices"], stdout=subprocess.PIPE).stdout.decode().splitlines()
    devices = {}
    for line in listing:
        if "\t" in line:
            key, state = line.split("\t", 1)
            if key.strip():
                devices[key] = state.strip()
    if not serial and len(devices) == 1:
        serial = next(iter(devices))
    if not serial or devices.get(serial) != "device":
        raise ValueError("connect one authorized Android device, or set ANDROID_SERIAL to its exact serial")
    return [adb, "-s", serial, "exec-out"]


def read_small(prefix, cmd):
    return command([*prefix, cmd], stdout=subprocess.PIPE).stdout.decode("ascii", "strict").strip()


def capture(adb, serial, dest, firmware):
    prefix = select(adb, serial)
    if read_small(prefix, "getprop ro.product.model") != "PLQ110":
        raise ValueError("ro.product.model is not PLQ110; no device files were read")
    if read_small(prefix, "su -c 'id -u'") != "0":
        raise ValueError("allow root for the ADB shell on the phone; su did not return uid 0")
    items = [("runtime.dtb", "/sys/firmware/fdt", 16 << 20, check_dtb),
             ("iomem.txt", "/proc/iomem", 4 << 20, check_iomem)]
    if firmware:
        slot = read_small(prefix, "getprop ro.boot.slot_suffix")
        if slot not in ("_a", "_b"):
            raise ValueError("unknown active slot; refusing to select firmware partitions")
        for name in ("uefi", "xbl_config"):
            path = f"/dev/block/by-name/{name}{slot}"
            count = read_small(prefix, f"su -c 'blockdev --getsize64 {path}'")
            if not re.fullmatch(r"[0-9]+", count) or not 64 <= int(count) <= 48_000_000:
                raise ValueError(f"{name} partition absent or unexpected size; capture without --firmware")
            def check_image(data, size=int(count), image=name):
                if len(data) != size:
                    raise ValueError(f"short read from {image}")
                check_elf(data, require_fd=(image == "uefi"))
            items.append((name + ".img", path, int(count), check_image))
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any((dest / name).exists() for name, *_ in items):
        raise ValueError("destination contains a previous capture; select a new --out directory")
    # Only publish complete, validated files. exec-out is binary-clean on Windows.
    with tempfile.TemporaryDirectory(dir=dest) as temp:
        for name, path, limit, validate in items:
            target = Path(temp) / name
            with target.open("wb") as out:
                command([*prefix, f"su -c 'head -c {limit + 1} {path}'"], stdout=out)
            if not 0 < target.stat().st_size <= limit:
                raise ValueError(f"{name}: empty or oversized response")
            validate(target.read_bytes())
        for name, *_ in items:
            # Exclusive publication even if two capture processes use the same directory.
            os.link(Path(temp) / name, dest / name)
            print(f"{name} OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default=os.getenv("ANDROID_SERIAL"))
    parser.add_argument("--out", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--firmware", action="store_true",
                        help="also read the active slot's uefi and xbl_config partitions")
    args = parser.parse_args()
    try:
        capture(args.adb, args.serial, args.out, args.firmware)
    except subprocess.SubprocessError as exc:
        # adb errors can include the serial, which should stay out of shared logs.
        print(f"ADB failed ({type(exc).__name__}); check USB authorization and root access", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"capture: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
