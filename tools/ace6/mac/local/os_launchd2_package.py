"""Build and statically verify the batch 13 slot 2 dual-zone ramoops Apple launchd + RO UFS RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_launchd_package as pkg

TAG = 'oslaunchd2'
KERNEL = '922a5c06dc1f4093743b67adb6d8ed905d0067d85bf05db394eea07b574163ba'
IMAGE_PIN = 'f7641826855db1a65c84da8a646786cb4ca69b1de8b6476e8f0da1ca762a460b'
ADMISSION = 'b79c32ef693977ba5e5d6138a6de31582d2972667cc0e97a6ecdd5295597be27'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=13,
    slot=2,
    schema='ace6-os-launchd-v2',
    previous_image_sha256=pkg.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-launchd1-pjiru933'),
    profile='b5d18dad624e8b6ad0d158ca19ce4eadb439821c2ab65ab3026da6a341d31aa9',
    head='5b20ed68c4c6acedbe5d27c8d520147f06e242ed607ca5dd73d9ec2bd7519fa8',
    root_head='e87659831aa84322ae0834fead495b91c84cacae7e9cb3d08b7ce831e5ba26fc',
    efi_sha='a942ac89f55b020ddf9505f57979bab3809d03059ec69c7e5447c9db7c7f3144',
    fwd_asm_sha='82ce0dc8c6848d58b4250a514e1cbe3b8ba2d3be6c55ae4ab38873b6acdd4474',
    carrier_sha='2a191b55e3de5a550f2cc87508d295da284063d3eaf11c5ec94d44d3cb506a57',
    tree_sha='e6a5dcb6f6d466093eba2748bbd4a6a7931412160c06963b3f2feb03a8916b75',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-h5n37hj1/review.json'),
    kreview='6b282edff3ab4566c54e6e9279cc166ca18cc467078500b25e4c2bf016b82615',
    public_run_id='90b8a57b068b6bc4',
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
