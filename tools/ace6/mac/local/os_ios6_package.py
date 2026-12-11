"""Build and statically verify the batch 15 slot 3 full iOS 26 (8 MiB md1 + Adreno 830 Metal compiler + touch + SMP) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios5_package as prev
import os_launchd_package as pkg

TAG = 'osios6'
KERNEL = '4c5300f8ee00a6749dca3d72b9a7bc8fbdbe5fb155180700ef4344ed02bdb6c7'
IMAGE_PIN = '9d17c3bc31a2e5a4de64da2ff138bc143e7971768adc9b79b1ecf594d24fdff8'
ADMISSION = 'cbb26e38b6ff1dd257454e89059b4f369efe71f6ee941598e452d5aa051555a0'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=15,
    slot=3,
    schema='ace6-os-ios-v6',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios6-uk1jphcm'),
    profile='2a1f61ccfbd4d1c18b985dc2d466a9810758edd51c61bf513fc41f1d45183508',
    head='48531cec67c8719176bea51630795f1b59795e47de573639769804e39c90a010',
    root_head='8c581ab5a024eb0b4dc2158d34b69478b7d581565fb3d299712f4c38bbf609e2',
    efi_sha='02e8fa039cdbb99f183b605c0c1180a63d3928982d7aad46636102c8a4b727f4',
    fwd_asm_sha='b49174c16b9ce503d1812f1199c375fd5521238ec54be447fa8eada3af40dffe',
    carrier_sha='3a51a89b852658134fceab6315ae17657ae6214b6b77ba8ec890ff5975054dc7',
    carrier_bytes=33317496,
    tree_sha='8ee838543ae2ff6b264df9cad5224544731f8be8929f3a6b0a9410be6d147c1a',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-37si0ykc/review.json'),
    kreview='c4ecdcebe1705ee0c5aed537121fe7f1a83af93add7d8590d60fec131c14e6f9',
    vreport=Path('mac-build/ios-volumes-dl4_386d/manifest.json'),
    vreview='bcf9559495a5f75ac758ff92a627e13d63c899b3df7be988ffd13d811e708df3',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='b416c18c5212fc1eece0e65f8d783087dc09544511110b342374a906650072be',
    md1_pa=0x905d58000,
    md1_size=8 << 20,
    md1_offset=24928464,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=3 adreno8_secure_preflight=4 gpu_coherent=1 metal=1 fb_dcs=0 fbscale=2 fb_threads=3 fb_hz=60 touchscreen=1 ace6_buttons=1 -v\0',
    public_run_id='7c9003276cb31d9b',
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
