"""Single fixed PLQ110 CP20 RAM diagnostic, with private USB and Android recovery receipts."""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

import device
from fw_survey_round import record_android_boot_ids
from hardware import read_bounded
from irq_observe import parse as parse_gic
from layout import ACE, require, sha
from watch_log import collect_stream, decode_transport, query


BASE = device.ROOT / ACE
CHECKPOINT = 20
BANNER = "PLQ110 XNU 26 RAM diagnostic"
FIRMWARE_ENTRY = "=== Ace6 DXE launcher checkpoint 20 ==="
KERNEL_STOP = "STOPPED AT CHECKPOINT 20"
KERNEL_RETURN = "ACE6 CHECKPOINT 20 PASS; XNU entry returned."
EFI_RETURN = "StartImage returned=Success"
TERMINAL = "PLQ110 CP20 RESULT "

# Positions are supplied in the order actually emitted by the reviewed driver.
# The source, CPU and page witnesses are unique complete lines from that build.
ANCHORS = {"firmware": FIRMWARE_ENTRY, "checkpoint": KERNEL_STOP,
           "kernel_return": KERNEL_RETURN, "efi_return": EFI_RETURN}


@dataclass(frozen=True)
class Candidate:
    image: str  # fixed path relative to out/ace6
    image_sha256: str
    token: str
    witnesses: tuple[tuple[str, str], ...]


REVIEWED_CANDIDATE = Candidate(
    "usb-log-rooted20b/ace6-xnu26-checkpoint20.img",
    "7f53f5236ae2fb304a4559fc5ca869b4294d8535d70f02953d9d8f05161dbcd5",
    "13D16FA5EE8703DD",
    (("firmware", FIRMWARE_ENTRY),
     ("source", "PLQ110 pinned stage0 carrier verified before CP20."),
     ("source", "PLQ110 copied 4 MiB APFS and /chosen/memory-map/RAMDisk verified before CP20."),
     ("cpu", "ROOT CPUs before on=1 off=fe"),
     ("page", "ROOT CP20 saved EFI frame and PAR verified."),
     ("checkpoint", KERNEL_STOP),
     ("cpu", "ROOT CPUs after on=1 off=fe"),
     ("page", "PLQ110 CP20 SecureDT globals match the EFI Apple DT after return."),
     ("page", "ROOT CP20 kernel VM globals and EFI PAR verified."),
     ("cpu", "PLQ110 bounded C checkpoint returned on the boot CPU."),
     ("kernel_return", KERNEL_RETURN),
     ("efi_return", EFI_RETURN)),
)


def validate_witnesses(candidate):
    """Reject incomplete or ambiguous pins before using the device."""
    witnesses = candidate.witnesses
    require(witnesses and all(isinstance(w, tuple) and len(w) == 2 for w in witnesses),
            "CP20 requires an ordered firmware proof")
    roles = [role for role, _ in witnesses]
    texts = [line for _, line in witnesses]
    require(all(isinstance(line, str) and line.isascii() and line.isprintable() and line.strip()
                for line in texts) and len(set(texts)) == len(texts)
            and BANNER not in texts and not any(line.startswith(TERMINAL) for line in texts),
            "invalid or repeated CP20 witness")
    require({"source", "cpu", "page"} <= set(roles), "missing CP20 source, CPU or page witness")
    for role, expected in ANCHORS.items():
        require(roles.count(role) == 1 and texts[roles.index(role)] == expected,
                "incorrect fixed CP20 " + role + " witness")
    anchors = [roles.index(role) for role in ANCHORS]
    require(anchors == sorted(anchors), "out-of-order CP20 milestones")


def checked_profile():
    candidate = REVIEWED_CANDIDATE
    require(isinstance(candidate, Candidate), "no reviewed CP20 image is pinned")
    require(isinstance(candidate.image_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", candidate.image_sha256)
            and isinstance(candidate.token, str) and re.fullmatch(r"[A-F0-9]{16}", candidate.token),
            "invalid CP20 image or USB pin")
    validate_witnesses(candidate)
    relative = Path(candidate.image)
    require(relative.parts and not relative.is_absolute() and ".." not in relative.parts,
            "invalid CP20 image path")
    base = BASE.resolve(strict=True)
    image = base / relative
    require(image.is_file() and image.resolve(strict=True) == image
            and sha(image) == candidate.image_sha256, "CP20 image differs from the reviewed file")
    return image, candidate


def decode(rows, candidate):
    blob, proof = decode_transport(rows, candidate.token)
    if proof["result"] == "STOP":
        # Retain a transport-authenticated STOP even when the driver stopped so
        # early that kernel/readback records are unavailable.
        lines = blob.splitlines()
        return blob, dict(**proof, target_checkpoint=CHECKPOINT, cp20_verified=False,
                          target_stop_text=lines[-1:] == [(TERMINAL + "STOP").encode("ascii")])
    require(proof["complete"] and proof["omitted_bytes"] == 0, "incomplete CP20 PASS")
    validate_witnesses(candidate)
    lines = blob.decode("ascii").splitlines()
    require(lines[-1:] == [TERMINAL + "PASS"], "wrong CP20 terminal record")
    launchers = [line for line in lines if re.fullmatch(r"=== Ace6 DXE launcher checkpoint [0-9]+ ===", line)]
    outcomes = [line for line in lines if re.fullmatch(r"PLQ110 CP[0-9]+ RESULT (?:STOP|PASS)", line)]
    stops = [line for line in lines if re.fullmatch(r"STOPPED AT CHECKPOINT [0-9]+", line)]
    returns = [line for line in lines if re.fullmatch(r"ACE6 CHECKPOINT [0-9]+ PASS; XNU entry returned\.", line)]
    require(launchers == [FIRMWARE_ENTRY] and outcomes == [TERMINAL + "PASS"]
            and stops == [KERNEL_STOP] and returns == [KERNEL_RETURN],
            "ambiguous CP20 outcome or kernel checkpoint")
    expected = [BANNER, *(line for _, line in candidate.witnesses), TERMINAL + "PASS"]
    require(all(lines.count(line) == 1 for line in expected), "missing or duplicate CP20 witness")
    positions = [lines.index(line) + 1 for line in expected]
    require(positions == sorted(positions), "out-of-order CP20 witnesses")
    gic = parse_gic(blob, CHECKPOINT)
    return blob, dict(**proof, target_checkpoint=CHECKPOINT, cp20_verified=True,
                      kernel_return_verified=True, efi_return_verified=True,
                      gic_survey=gic, ordered_witness_lines=dict(zip(expected, positions)))


def run_round(dest, run=query, wait=device.until):
    image, candidate = checked_profile()
    dest = Path(dest).absolute()
    parent = dest.parent
    obs = (BASE / "observations").resolve(strict=True)
    require(parent.is_dir() and parent == parent.resolve(strict=True) and parent.parent == obs
            and stat.S_IMODE(parent.stat().st_mode) == 0o700 and dest.name == "round"
            and not os.path.lexists(dest), "use an unused round in a new private observation directory")
    binding = json.loads(read_bounded(BASE / "mac-transfer/macos-device-binding.json", 4096))
    # This claim survives loss of the client process and is independent of the firmware survey.
    claim = obs / (".rooted-cp20-" + candidate.image_sha256 + ".claimed")
    fd = os.open(claim, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as log:
        log.write("single CP20 invocation claimed\n")
        log.flush()
        os.fsync(log.fileno())

    def capture():
        return collect_stream(dest / "usb", "fastboot", 85, run, "AC6L" + candidate.token,
                              candidate.image_sha256, lambda rows: decode(rows, candidate))

    old_mask = os.umask(0o077)
    try:
        return device._roundtrip(image, candidate.image_sha256, dest, binding,
                                 record_android_boot_ids(run, parent), wait, capture, check_image=True)
    finally:
        os.umask(old_mask)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", type=Path, required=True)
    run_round(cli.parse_args().out)
    print("CP20 and original Android A recovery recorded.")
