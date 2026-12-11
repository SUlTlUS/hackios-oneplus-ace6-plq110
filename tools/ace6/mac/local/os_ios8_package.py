"""Build and statically verify the batch 16 slot 2 full iOS 26 (fb_flip=2 + 120Hz + 1206x2622@460 + adreno8_speed=14 + 250Hz touch) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios7_package as prev
import os_launchd_package as pkg

TAG = 'osios8'
KERNEL = '22886246abedff790ac095268dd8c61877261c3d794af6625dbf531204e8a452'
IMAGE_PIN = 'f2a4560b3e64dd0efef5157c81d26f33ec931dc9549f6e267cda1926424365ad'
ADMISSION = 'c4295191337562f30fac0f96b91c784007b73d411ee7f87190220563b0013697'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=16,
    slot=2,
    schema='ace6-os-ios-v8',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios8-xivnfgax'),
    profile='0b3655c0e59edea0ae17041ec2dd317a1abd7babe01e9878d9b23a2b44262bd1',
    head='882a3ab8238bc15876838111f28c4bd6c5b2e50a20e7bd8eeae94fe7ad4439a6',
    root_head='490bbaced9b8d3e4dff490aac33f9b99b529ba940210e4f22957e92b91438e0f',
    efi_sha='447eee2d988bea5395f9a0266e7e2bb131f7b032c114fdcc870c5ec3938c3925',
    fwd_asm_sha='1843af5c1d52bff2157cc424d34568699fa944bcd79885e05b26fa58dfba6852',
    carrier_sha='aa955dbc5c16a9b408f648cb4dd0cdc106e6d7c783df2acd0f90dc4e171c6bdd',
    carrier_bytes=33317560,
    tree_sha='d7d13d47e17d05eba7cb14f121af781114ffafb3eeff9e1399d5e9f5d44a1e17',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-mvwblc6b/review.json'),
    kreview='daf902818797ccebebc4fabba49adb6d4d89c3973103d1b623a367728098f338',
    vreport=prev.SPEC.vreport,
    vreview=prev.SPEC.vreview,
    root_sha=prev.SPEC.root_sha,
    root_fnv1a64=prev.SPEC.root_fnv1a64,
    aux_sha=prev.SPEC.aux_sha,
    md1_pa=0x905d58000,
    md1_size=8 << 20,
    md1_offset=24928464,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 gpu_coherent=1 metal=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_threads=3 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1206 fbheight=2622 fbpitch=460 touchscreen=1 ace6_buttons=1 -v\0',
    public_run_id='2ec9d0587ef43295',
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
