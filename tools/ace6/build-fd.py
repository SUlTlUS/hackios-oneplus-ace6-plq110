#!/usr/bin/env python3
"""Build a staged Ace 6 Mu firmware volume with CLANGPDB and the pinned BaseTools."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

from board import MU_REV
from sources import git
from profiles import names


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mu", required=True, type=Path)
    p.add_argument("--basetools-bin", required=True, type=Path)
    p.add_argument("--make-dir", type=Path, help="directory containing GNU make")
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--checkpoint", action="store_true")
    p.add_argument("--usb-log", action="store_true")
    p.add_argument("--build-tag", default="")
    p.add_argument("--result-screen", action="store_true", help="build the 30-second checkpoint result display")
    a = p.parse_args()
    mu, bins = a.mu.resolve(), a.basetools_bin.resolve()
    if git(mu, "rev-parse", "HEAD").decode().strip() != MU_REV:
        p.exit(1, "wrong Mu revision\n")
    try:
        vendor, _ = names(a.checkpoint,a.result_screen,a.usb_log,a.build_tag)
    except ValueError as e:
        p.error(str(e))
    platform = "Platforms/"+vendor
    if a.usb_log and not (mu/platform/"ace6Pkg/usb-log.json").is_file():
        p.exit(1, "USB profile was not fully staged\n")
    if not (mu / platform / "ace6Pkg/board-inputs.json").is_file():
        p.exit(1, "stage the board package first\n")
    bt = mu / "Mu_Basecore/BaseTools"
    paths = ["Mu_Basecore", "Common/Mu", "Common/Mu_OEM_Sample", "Silicon/Silicium", platform]
    wrappers = bt / "BinWrappers" / ("WindowsLike" if os.name == "nt" else "PosixLike")
    env = os.environ.copy()
    env.update(WORKSPACE=str(mu), EDK_TOOLS_PATH=str(bt), BASE_TOOLS_PATH=str(bt),
               EDK_TOOLS_BIN=str(bins), PYTHON_COMMAND=sys.executable,
               PYTHONPATH=str(bt / "Source/Python"),
               PACKAGES_PATH=os.pathsep.join(str(mu / s) for s in paths))
    env["PATH"] = os.pathsep.join([str(bins), str(wrappers)] +
                                 ([str(a.make_dir.resolve())] if a.make_dir else []) + [env["PATH"]])
    if not shutil.which("make", path=env["PATH"]) or not shutil.which("GenFw", path=env["PATH"]):
        p.exit(1, "GNU make and the Mu GenFw binary are required\n")
    conf = mu / "Conf"
    conf.mkdir(exist_ok=True)
    for name in ("target", "tools_def", "build_rule"):
        dst = conf / (name + ".txt")
        if not dst.exists():
            shutil.copyfile(bt / "Conf" / (name + ".template"), dst)
    cmd = [sys.executable, str(bt / "Source/Python/build/build.py"), "-p", "ace6Pkg/ace6.dsc",
           "-a", "AARCH64", "-b", "DEBUG", "-t", "CLANGPDB", "-D", "FD_BASE=0xA7000000",
           "-D", "FD_SIZE=0x400000", "-D", "FD_BLOCKS=0x400", "-D", "ENABLE_SECUREBOOT=0",
           "-n", str(a.jobs)]
    log = mu.parent / ("ace6-usb-log-"+(a.build_tag+"-" if a.build_tag else "")+"build.log" if a.usb_log else "ace6-screen-timer-build.log" if a.result_screen else "ace6-entry-timer-build.log" if a.checkpoint else "ace6-diagnostic-build.log")
    with log.open("wb") as out:
        status = subprocess.run(cmd, cwd=mu, env=env, stdout=out, stderr=subprocess.STDOUT).returncode
    print(f"Mu build exit {status}, log {log}")
    return status


if __name__ == "__main__":
    sys.exit(main())
