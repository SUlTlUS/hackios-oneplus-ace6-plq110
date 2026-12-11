"""Build and statically verify the batch 15 slot 2 full iOS 26 (early ramoops + touch + SMP + Adreno 830 Metal) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios4_package as prev
import os_launchd_package as pkg

TAG = 'osios5'
KERNEL = '10f41507991d5ff1e0ea571c9e25192614b99072cdd16ecb4582d00c82af0ce2'
IMAGE_PIN = 'e2e835eb3b823aa151c98c1afa7a88604e748f8f5f82df1d1497cb5566c85c0e'
ADMISSION = '41b850ea4b7b33390fc84e4dbe7d278c73370c102d67c705dc868c1ee8604345'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=15,
    slot=2,
    schema='ace6-os-ios-v5',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios5-sfj62zho'),
    profile='c9fbffeebeb8c154b11c483c7d8454020457e93a1edf86902d1427a546736422',
    head='48531cec67c8719176bea51630795f1b59795e47de573639769804e39c90a010',
    root_head='5aeace5f18b340714c2ce1b8322a68e59967c05035236ff4edaed1313fba53bc',
    efi_sha='d0454c179153c4ec5387d92f52229453be19c7782ead9ff97b961f323e18b5c0',
    fwd_asm_sha='c8c55b30f19d0c187eefeb531fb558150348ddd34fb7339b7d5c0522fbe9e39f',
    carrier_sha='98e69658223b2d9bf2864b9fe5f41d7bb57270ca4de958f6162ff6a3e2ce644f',
    carrier_bytes=29123192,
    tree_sha='82dab37fd8b4d132f76539d9bcd0aac64f669a06ef28a5ac67178b1dcba0b64d',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-3yz0c_ek/review.json'),
    kreview='e734c53c5a5ae10d812c0bb8d531a9e72028166edcbd9984171593c15d302e34',
    vreport=Path('mac-build/ios-volumes-1cdui49a/manifest.json'),
    vreview='98a72598d742ad64b56b3d7d13201fb7d2f6a90493a0b95d413dad4157dc56b4',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='1b45c4503a12466345c7a173f2a7a1c2adbfb8fafccc69777d4cc31c80d7126e',
    md1_pa=0x905d58000,
    md1_offset=24928464,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=3 adreno8_secure_preflight=4 gpu_coherent=1 metal=1 fb_dcs=0 fbscale=2 fb_threads=3 fb_hz=60 touchscreen=1 ace6_buttons=1 -v\0',
    public_run_id='986267f4d37ac0e5',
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
