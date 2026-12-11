"""Build and statically verify the batch 16 slot 1 full iOS 26 (ANNIBALE_SB_METAL=1 + PosterBoard + 8 MiB md1 + Adreno 830 Metal + touch + SMP) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios6_package as prev
import os_launchd_package as pkg

TAG = 'osios7'
KERNEL = prev.KERNEL
IMAGE_PIN = 'f637358c00bc81634eb3512b953c379b294a278a9cae8081acf243a64c11adc2'
ADMISSION = '032e87041013711af88531bbf0901bf7c6e59c5c418639adabebc870bd343a46'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=16,
    slot=1,
    schema='ace6-os-ios-v7',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios7-d966dbs0'),
    profile='b23556525c6781e1dbbb72aa6f8c1be2839a2dac2d8b33ba3db7ed2ddb15e6c1',
    head='48531cec67c8719176bea51630795f1b59795e47de573639769804e39c90a010',
    root_head='7e0c82affdfb4a5c06e4cce6a88a76ea59162cc61657dd2ac342519461b34fa9',
    efi_sha='9faf35a85dd323ce74027e06a42869cf084169b01489b7ba7128ab755e95b859',
    fwd_asm_sha='bfc3808a1fcf5476851482227241ae0680f5a1d88d7f2a1b722de3147d4f744a',
    carrier_sha='53a8e6001199c3216fc46e91987001c8726568032ee3a783aaeadd03adbf84e1',
    carrier_bytes=33317496,
    tree_sha='fe4b4f59759eca4b14fcbec6af69241585fb2082d0398b56e397b308b5a2779b',
    kernel=KERNEL,
    kreport=prev.SPEC.kreport,
    kreview=prev.SPEC.kreview,
    vreport=Path('mac-build/ios-volumes-2_k9zdvo/manifest.json'),
    vreview='f7a8ea9bfe5d224351d1f9ee6071605cff8ab4b8bbafec233e24a6c2de8b1aaf',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='28b4c256182f05bb70a4491741677e3afa44b62702474e4ed7b368d3089bde9a',
    md1_pa=0x905d58000,
    md1_size=8 << 20,
    md1_offset=24928464,
    cmdline=prev.SPEC.cmdline,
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
