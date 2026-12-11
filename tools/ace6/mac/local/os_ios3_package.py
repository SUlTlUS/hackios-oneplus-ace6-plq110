"""Build and statically verify the batch 14 slot 3 full iOS 26 SpringBoard RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios2_package as prev
import os_launchd_package as pkg

TAG = 'osios3'
KERNEL = 'e1f39c7bea6edef2f729ddec8a223413540ed77fd76aeac029fa9ef89d194d54'
IMAGE_PIN = 'c45bfd0ccd3dfbfef56ce2ccc146a97b0175290c3bdb6f5375e50cb1d291a63d'
ADMISSION = '4cd5353baab0fa156d792057fc604e50c5571501fb761cf2768ecdf2c69e0720'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=14,
    slot=3,
    schema='ace6-os-ios-v3',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios3-gv5b3le4'),
    profile='8a2ad449f41f53c3f32029cde9c301201fc3563e1e4281c7768d681dca0e12db',
    head='ca42c83e8a5039bb0d69c71a19f9ba5a8dddb21f2046f45acaaaff4bba8a7c8e',
    root_head='ada736009539a7f07e23713d3f03bf2be2008d534a0778dd4643b5ae0c5d6b5b',
    efi_sha='d46df1b5b6559aa009dad408651b49260b460c39bb235b651f5a46f7c1b42b33',
    fwd_asm_sha='1713032d24230ca516edbae9b36be39db1c185147e033da5ac5d94aa4a1c3281',
    carrier_sha='db5b78f7b7fdee750211414ea00b1f663b4617012868977e880f86c40dc602c9',
    carrier_bytes=29122968,
    tree_sha='cfe2eb69aa624c81f6e6afe7c0addf96b605013e38a17d5dd15abfa79eb81690',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-o3vqeutz/review.json'),
    kreview='db9a50f507438817e9f374944fc76aca7f72b262bc1587fe3c81767ba51732bb',
    vreport=Path('mac-build/ios-volumes-caa5y9cr/manifest.json'),
    vreview='9b9161402d0a252d58e4d90cd233ea12171830e226037bd069ada30d25774598',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='95dc1c5e89a9b0aa42d0b2a61c22e731ed8f1b9ffffe19fd4b579e51741446ca',
    md1_pa=0x905d58000,
    md1_offset=24928416,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=1 bootcpu=0 fb_dcs=0 fbscale=2 fb_threads=1 touchscreen=1 ace6_buttons=1 autounlock=1 -v\0',
    public_run_id='97276748e0eb60aa',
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
