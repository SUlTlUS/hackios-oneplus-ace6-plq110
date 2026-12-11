"""Build and statically verify the batch 13 slot 3 Apple launchd + MiniAppleKeyStore + RO UFS RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_launchd2_package as prev
import os_launchd_package as pkg

TAG = 'oslaunchd3'
KERNEL = 'fa59888d0a2ac9fb5a6a17ed3ccffd9dbee9c96dd95de83cc14a1951f94dc204'
IMAGE_PIN = '8adaa617631a2fb0ea859ba0b009fdb62d22d3f413fb2a6b318c4f653fd76f77'
ADMISSION = '53c28cf52c47a38cfa23873bd6e22911f1eaac75d3649470539f11c42230da74'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=13,
    slot=3,
    schema='ace6-os-launchd-v3',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-launchd1-n9buezwv'),
    profile='ec8effa66450ae7113834e90857e00fb0f2b756baf68a4139f1f166bffb2a499',
    head='5b20ed68c4c6acedbe5d27c8d520147f06e242ed607ca5dd73d9ec2bd7519fa8',
    root_head='65da870bee1acfbf57b32b19b17052585cec0009e0f87cc69e0b034280e4b8f5',
    efi_sha='2f8934e69c2dd0eb9225a16c50baeaa99b36f0a761a523c7ca7b8abc02c2a4bc',
    fwd_asm_sha='717f5388ce0374e9d2941f76cc85ca4f4d2e1f1170fbaf176a0a23c4b2e22306',
    carrier_sha='0bd521591569adb37a0bc9f4ef6e493da74c834840152a9ace4041a7f5ef7485',
    tree_sha='8664b3d9a6567b3228c376a2971c1ff0e58080fc4b31c3a9e6dd881440bdcfc1',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-u65crszd/review.json'),
    kreview='10c49492b71d7dafbacebc04e5769d3fe6c858b627ab8732b559bb7fc099dcc6',
    public_run_id='034dd0846a327f8c',
    image_pin=IMAGE_PIN,
    admission=ADMISSION,
)


def build():
    return pkg.build_with_spec(SPEC)


def verified(base: Path):
    return pkg.verified_with_spec(base, SPEC)


if __name__ == '__main__':
    os.umask(0o077)
    os.environ['PATH'] = str(pkg.old.D / 'mac-tools/bin') + os.pathsep + os.environ['PATH']
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=('build', 'verify'))
    args = ap.parse_args()
    if args.action == 'build':
        print(json.dumps(build(), indent=2))
    else:
        img, dig = verified(pkg.old.D)
        print(json.dumps({'image': str(img), 'image_sha256': dig, 'verified': True}, indent=2))
