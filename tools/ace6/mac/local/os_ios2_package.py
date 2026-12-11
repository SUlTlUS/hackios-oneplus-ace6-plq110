"""Build and statically verify the batch 14 slot 2 full iOS 26 SpringBoard RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios1_package as prev
import os_launchd_package as pkg

TAG = 'osios2'
KERNEL = '25cccdd1afb8be23d278e5c9f6b2ee25790010cb33e2ae5adfbdc71fd840abd4'
IMAGE_PIN = '8333c32546dab31b1bb9e131f2adefecff0d9a442424f3046f9adacccf173e7a'
ADMISSION = '05b4065f82134631327d43996ea76090423f887f2e0138ae24ac62e694d350b3'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=14,
    slot=2,
    schema='ace6-os-ios-v2',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios2-neac2vla'),
    profile='10f59392b8ea393e5b68b19eb22936495b16575e94366a9fbcda5e52095c4fbf',
    head='79012199b6ce0216c58dc0a690384ba9e13e7ad0cd770dc857cd8eb012d081b4',
    root_head='62910bb6daec77b6dd9ea522315ec17db692e32ccdffaa661371a2ceb0da6bc1',
    efi_sha='25fd9a13c0eb466059d12232402ebc17f5960b5732b73a1b4cdd1adb97e90286',
    fwd_asm_sha='e451795bbb0a16c6a268a1abe06425debc9f491df461a3bb9ee6d6d9374f9208',
    carrier_sha='c5e74ee93a65a5821816f16633ce291fc112e7aa9061e3cffc846d4bf90c2615',
    carrier_bytes=29119608,
    tree_sha='a30f9dbb14005a97296ad11ae3c4d8469edf4b14f244615fbce29d057e6925e6',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-houszlhe/review.json'),
    kreview='1110456a1bef506cde76e9480d1382783c57fc007538f6ee437d528d40647385',
    vreport=Path('mac-build/ios-volumes-6qdwrr21/manifest.json'),
    vreview='53f8c0f0e6c4e29fa803e5dd4719ee6de231dc3a6a6b4374f9e70e495006d5f0',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='389460415dd3329e12c52cbb9d18817d092b74fcf7ecd635218f1a6e6d967635',
    md1_pa=0x905d58000,
    md1_offset=24925104,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=1 bootcpu=0 fb_dcs=0 fbscale=2 fb_threads=1 -v\0',
    public_run_id='90567ed4b8b20f65',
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
