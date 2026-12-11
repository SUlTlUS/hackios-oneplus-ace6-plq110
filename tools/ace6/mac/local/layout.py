"""Fixed paths for the private, single-host Ace 6 handoff."""

import hashlib
from pathlib import Path

ACE = "out/ace6/"
MU = ACE + "mu"
CORE = MU + "/Mu_Basecore"
BASE = "returns/33693502a66c/"
GOLD = "usb-log-mc53369/"
OBS = "observations/mac3369-checkpoint5/"
IOS = "inputs/ios26-23G90/"
# name, checkout path, parent snapshot and gitlink (if any)
REPOS = (
    ("project", ".", None, None),
    ("kernel", "hackios-xnu-kernel", "project", "hackios-xnu-kernel"),
    ("userland", "hackios-xnu-userland", "project", "hackios-xnu-userland"),
    ("reference", "devices/ace6/reference", "project", "devices/ace6/reference"),
    ("common", ACE+"common", None, None),
    ("mu", MU, None, None),
    ("core", CORE, "mu", "Mu_Basecore"),
    ("mucommon", MU+"/Common/Mu", "mu", "Common/Mu"),
    ("oemsample", MU+"/Common/Mu_OEM_Sample", "mu", "Common/Mu_OEM_Sample"),
    ("mipisyst", CORE+"/MdePkg/Library/MipiSysTLib/mipisyst", "core", "MdePkg/Library/MipiSysTLib/mipisyst"),
    ("brotli", CORE+"/MdeModulePkg/Library/BrotliCustomDecompressLib/brotli", "core", "MdeModulePkg/Library/BrotliCustomDecompressLib/brotli"),
)
HOST_BROTLI = "BaseTools/Source/C/BrotliCompress/brotli"
PINS = {"mu":"8471e47f5248ebbffc2e6196b683204163efe155",
        "common":"63fc2b4633bac3af8e57dadab9f5a8d4cb940438"}
FILES = tuple(ACE+s for s in (
    "private/runtime.dtb","private/iomem.txt","private/uefi.img","private/xbl_config.img",
    "board/board.json","ram-stage0/ace6-stage0.apfs","ram-stage0/manifest.json","ram-stage0/window-review.json",
    "inputs/k90-v0.2.6.tar.gz","inputs/xnu26-release.bin",
    BASE+"ace6-xnu26-candidate.bin",BASE+"board-guard-host-replay.json",BASE+"host-page-tables.json",
    GOLD+"ace6-xnu26-checkpoint5.img",GOLD+"manifest.json",
    OBS+"verified.json",OBS+"run.jsonl",OBS+"usb-capture/getvar-001.raw.log",
    OBS+"usb-capture/result.json",OBS+"usb-capture/firmware.log",
    "observations/mac3369-checkpoint1/usb-capture/firmware.log",
    "observations/mac3369-checkpoint2/usb-capture/firmware.log",
    "mac-transfer/macos-device-binding.json",
    IOS+"BuildManifest.plist",IOS+"official-range-map.json",IOS+"appos.dmg",
))
ENTRIES = ("start.py","layout.py","HANDOFF.md")


def sha(path, algorithm="sha256"):
    h=hashlib.new(algorithm)
    with Path(path).open("rb") as stream:
        for part in iter(lambda: stream.read(1024*1024), b""):
            h.update(part)
    return h.hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)
