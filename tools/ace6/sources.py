"""Stage only the named, pinned upstream inputs into a disposable build tree."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess

from board import COMMON_REV, DEVICE_REV, REFERENCE


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def verify_reference():
    if not (REFERENCE / "device.conf").is_file() or git(REFERENCE, "rev-parse", "HEAD").decode().strip() != DEVICE_REV:
        raise ValueError("initialize devices/ace6/reference at the workspace gitlink")
    if git(REFERENCE, "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("the pinned Ace 6 reference has tracked modifications")


def common_file(common, name, output):
    data = git(common, "show", f"{COMMON_REV}:{name}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)


def copy_reference(target, names):
    for name in names:
        dest = target / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(git(REFERENCE, "show", f"{DEVICE_REV}:{name}"))


def replace_once(path, old, new):
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise ValueError(f"{path.name}: unexpected upstream source, re-audit the board overlay")
    path.write_bytes(text.replace(old, new).encode())


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tool(name):
    found = shutil.which(name)
    if not found:
        raise ValueError(f"{name} is required on PATH")
    return os.path.abspath(found)
