"""Build and statically verify the batch 15 slot 1 full iOS 26 (touch + SMP + Adreno 830 Metal) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios3_package as prev
import os_launchd_package as pkg

TAG = 'osios4'
KERNEL = 'e2fbde3e7d29b8841c831c770a4a22e0a8a9d9516c25ac00db49d2e67abee18f'
IMAGE_PIN = '253c1a4417dca3801f07a3bb0a99be00e4d4c79bc2448bb697d2d9f066e3c078'
ADMISSION = 'cf3952634f4ee0c0537e12192b2a85d5a426f82771cd8293990a274e782ad802'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=15,
    slot=1,
    schema='ace6-os-ios-v4',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios4-_sfrtjdr'),
    profile='cf57c60eed59cd6a4b833f5c1150ed5c1c80013d35477725baf9f87f9f7ad765',
    head='48531cec67c8719176bea51630795f1b59795e47de573639769804e39c90a010',
    root_head='6fb677645cd5dabac8921ee4ea7f34d986c82b089a487ff9a4bcf760b0a44e2a',
    efi_sha='681251f7a6e82020875ea84d0030191f842aa888ffaf477e8d5d57445143f489',
    fwd_asm_sha='394980fbce980faa2963a6e06ae8956e970a5cd231fa50f8586a992da9fc36d4',
    carrier_sha='6bfa4cc4d148eabd57635da6f730ad7aa6960f77dd6959021523b836e1915e95',
    carrier_bytes=29123240,
    tree_sha='5630417f80f08a24602a3b7cd7b7327b2462bb5ded2703c456d82ba51cf77180',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-idzvjtfa/review.json'),
    kreview='155e4ce62c59df492f5b606e6f7a72cd86b3927c90e981b562728c8c0ba54b99',
    vreport=Path('mac-build/ios-volumes-1cdui49a/manifest.json'),
    vreview='98a72598d742ad64b56b3d7d13201fb7d2f6a90493a0b95d413dad4157dc56b4',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='1b45c4503a12466345c7a173f2a7a1c2adbfb8fafccc69777d4cc31c80d7126e',
    md1_pa=0x905d58000,
    md1_offset=24928512,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=3 adreno8_secure_preflight=4 gpu_coherent=1 metal=1 fb_dcs=0 fbscale=2 fb_threads=3 fb_hz=60 touchscreen=1 ace6_buttons=1 -v\0',
    public_run_id='f4b9db20a657ee68',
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
