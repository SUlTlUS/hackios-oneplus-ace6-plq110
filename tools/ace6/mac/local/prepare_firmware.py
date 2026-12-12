#!/usr/bin/env python3
"""Prepare local Ace 6 build inputs from the files collected by assemble.py pull-fw."""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'tools/release'))
import ace6_camera

PROFILES = (
    ('front', 'com.qti.sensormodule.ktmFront.bin', 'camera-imx471-front-mode1.tab'),
    ('back', 'com.qti.sensormodule.ktmMain.bin', 'camera-imx906-back-mode10.tab'),
    ('ultrawide', 'com.qti.sensormodule.ktmWideF.bin', 'camera-ov08d10-uw-mode2.tab'),
)
TUNINGS = (
    ('com.qti.tuned.ktmFront.bin', 'camera-imx471.isp'),
    ('com.qti.tuned.ktmMain.bin', 'camera-imx906.isp'),
    ('com.qti.tuned.ktmWide.bin', 'camera-ov08d10.isp'),
)
GPU = ('gen80000_aqe.fw', 'gen80000_gmu.bin', 'gen80000_sqe.fw')


def prepare(fw: Path, inputs: Path, private: Path) -> None:
    files = [fw / 'private/runtime.dtb', fw / 'private/uefi.img', fw / 'gen80000_zap.mbn',
             fw / 'modem_a.img.gz', fw / 'bluetooth_a.img.gz', fw / 'vpu35_4v.mbn',
             *(fw / 'gpu' / n for n in GPU), *(fw / 'camera' / n for _, n, _ in PROFILES),
             *(fw / 'camera' / n for n, _ in TUNINGS)]
    for path in files:
        if not path.is_file():
            raise SystemExit(f'missing device input {path}; run assemble.py pull-fw first')
    dirs = [inputs / ('plq110-' + n + '-fw') for n in ('gpu', 'wifi', 'bt', 'vpu', 'cam')]
    if any(p.exists() for p in dirs) or any((private / n).exists() for n in ('runtime.dtb', 'uefi.img')):
        raise SystemExit('destination firmware inputs already exist; select a new build directory')
    gpu, wifi, bt, vpu, cam = dirs
    for path in (gpu, vpu, cam, private):
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
    for name in ('runtime.dtb', 'uefi.img'):
        shutil.copyfile(fw / 'private' / name, private / name)
        (private / name).chmod(0o600)
    for name in GPU:
        shutil.copyfile(fw / 'gpu' / name, gpu / name)
    shutil.copyfile(fw / 'gen80000_zap.mbn', gpu / 'gen80000_zap.mbn')
    shutil.copyfile(fw / 'vpu35_4v.mbn', vpu / 'vpu35_4v.mbn')
    for name, image, out in (('mk-fw-wifi.py', 'modem_a.img.gz', wifi),
                             ('mk-fw-bt.py', 'bluetooth_a.img.gz', bt)):
        subprocess.run([sys.executable, str(ROOT / 'hackios-xnu-kernel/tools' / name),
                        'extract', str(fw / image), str(out)], check=True)
    for role, source, dest in PROFILES:
        blob, _ = ace6_camera.build_profile(fw / 'camera' / source, role)
        (cam / dest).write_bytes(blob)
    for source, dest in TUNINGS:
        subprocess.run([sys.executable, str(ROOT / 'hackios-xnu-kernel/tools/camtuning.py'),
                        str(fw / 'camera' / source), str(cam / dest)], check=True,
                       stdout=subprocess.DEVNULL)
    print('Prepared device firmware and camera recipes for the Ace 6 build.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', required=True, type=Path, help='directory from assemble.py pull-fw')
    args = parser.parse_args()
    prepare(args.firmware, ROOT / 'out/ace6/inputs', ROOT / 'out/ace6/private')


if __name__ == '__main__':
    main()
