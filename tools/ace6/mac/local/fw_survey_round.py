"""Run one reviewed, fixed, firmware-only PLQ110 survey through the ordinary RAM boot path."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

import device
import fw_survey
from hardware import read_bounded
from layout import require, sha
from watch_log import collect_stream, query


# Only this previously inspected container, its assembled FD and its final driver.
REVIEWED_TAG = "vmsurveye"
REVIEWED_IMAGE_SHA256 = "f57bf48b16ede39f7173a1ce69f056d2e9230144e3de0f087e0bd4330653f56b"
REVIEWED_FD_SHA256 = "671c9974905bdc5a8ca160efd012370da0b62a95198033e73e972c6737de17c2"
REVIEWED_DRIVER_SHA256 = "0ba91219a58fb6e474dee2c635d00a41f98f01a0e06f473d8b8e277bbdcc2eaa"


def checked_profile():
    require(isinstance(REVIEWED_TAG, str) and re.fullmatch(r"[a-z0-9]{1,24}", REVIEWED_TAG)
            and isinstance(REVIEWED_IMAGE_SHA256, str)
            and re.fullmatch(r"[0-9a-f]{64}", REVIEWED_IMAGE_SHA256),
            "no reviewed firmware survey is pinned")
    _, _, folder = fw_survey.init(REVIEWED_TAG)
    image = folder / fw_survey.IMAGE
    require(sha(image) == REVIEWED_IMAGE_SHA256, "firmware survey image does not match its pin")
    review = fw_survey.inspect(REVIEWED_TAG)
    saved = json.loads(read_bounded(folder / "review.json", 256 << 10))
    require(json.loads(json.dumps(review)) == saved and review["kind"] == "firmware-survey"
            and review["image"] == image.name and review["sha256"] == REVIEWED_IMAGE_SHA256
            and review["board_sha256"] == fw_survey.FDT and review["subject_sha256"] == fw_survey.SUBJECT
            and review["fd_sha256"] == REVIEWED_FD_SHA256 and review["driver_sha256"] == REVIEWED_DRIVER_SHA256
            and review["original_dispatch_modules_match"] is True
            and all(review[k] is False for k in ("contains_xnu", "starts_child", "writes_storage", "cp20_authorized")),
            "survey review differs from the fixed standalone profile")
    token = review["token"]
    require(isinstance(token, str) and re.fullmatch(r"[A-F0-9]{16}", token)
            and review["serial"] == "AC6L" + token, "incorrect survey USB profile")
    return image, token, review["serial"]


def record_android_boot_ids(run, parent):
    """Save hashes of the existing identity checks before boot and after Android returns."""
    before = None
    after_recorded = False

    def observed(argv, timeout):
        nonlocal before, after_recorded
        rc, raw = run(argv, timeout)
        if (rc != 0 or len(argv) != 6 or argv[:2] != ["adb", "-s"]
                or argv[3:] != ["shell", "cat", "/proc/sys/kernel/random/boot_id"]):
            return rc, raw
        boot_id = raw.strip()
        if not re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_id):
            return rc, raw
        digest = hashlib.sha256(boot_id).hexdigest()
        if after_recorded or digest == before:
            return rc, raw
        record = {"sha256": digest, "observed_unix_seconds": time.time()}
        if before is None:
            path = parent / "boot-id-before.json"
            before = digest
        else:
            path = parent / "boot-id-after.json"
            record["changed_from_before"] = True
            after_recorded = True
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as out:
            json.dump(record, out)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        return rc, raw

    return observed


def run_round(dest, run=query, wait=device.until):
    image, token, serial = checked_profile()
    from fw_survey_decode import parse
    obs = (fw_survey.BASE / "observations").resolve(strict=True)
    dest = Path(dest).absolute()
    parent = dest.parent
    require(obs.is_dir() and parent.is_dir() and parent == parent.resolve(strict=True)
            and parent.parent == obs and stat.S_IMODE(parent.stat().st_mode) == 0o700
            and dest.name == "round" and not os.path.lexists(dest),
            "use a new private observations directory and an unused round output")
    binding = json.loads(read_bounded(fw_survey.BASE / "mac-transfer/macos-device-binding.json", 4096))
    # Persist the consumed round before even the identity probe. A crash, missing
    # device or inconclusive ACK must never implicitly authorize another launch.
    claim = obs / (".fw-survey-" + REVIEWED_IMAGE_SHA256 + ".claimed")
    with claim.open("x", encoding="ascii") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write("single operator invocation claimed\n")
        f.flush()
        os.fsync(f.fileno())

    def capture():
        return collect_stream(dest / "usb", "fastboot", 85, run, serial,
                              REVIEWED_IMAGE_SHA256, lambda rows: parse(rows, token))

    return device._roundtrip(image, REVIEWED_IMAGE_SHA256, dest, binding,
                             record_android_boot_ids(run, parent), wait, capture, check_image=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    os.umask(0o077)
    run_round(args.out)
    print("Firmware survey and original Android A recovery recorded.")
