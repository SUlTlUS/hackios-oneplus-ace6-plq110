"""Build and statically verify the batch 14 slot 1 full iOS 26 SpringBoard RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_launchd3_package as prev
import os_launchd_package as pkg

TAG = 'osios1'
KERNEL = 'd90ab4bc8ce5e9410000456f8696359ad54d779e2709ea37489ec45d32a5e7b4'
IMAGE_PIN = 'eb561f75b3aff6a573cb3cde78abbe8743825eab040f9458528256d950182c2c'
ADMISSION = 'b7e8cb87c7d7b0dfa9ecafea249e640390a267ffa9146aa045a81145d9be339c'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=14,
    slot=1,
    schema='ace6-os-ios-v1',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios1-yy1bo04k'),
    profile='c95799831b64558e66761de84c68acc28bb70bc38b47c7386300836844e09236',
    head='79012199b6ce0216c58dc0a690384ba9e13e7ad0cd770dc857cd8eb012d081b4',
    root_head='7cf05341d0b1da5775fe7813deae9afe635a843be00cba8c3aaa5ef1cf64711c',
    efi_sha='b511e82e366d1fdef7e72dee602d06f56619ce7076dada7882a7cdadc461528a',
    fwd_asm_sha='95a2a7a94eeea267bad2c0a33ef36705014c209559304cfe79d519600a4f2b4d',
    carrier_sha='519824ae75e8c0e584b20a991ba92c65871d18be3ff2fffafce1172326a6c7be',
    carrier_bytes=29119608,
    tree_sha='3c253db05108761fdd4299ae15b5ee0de6c28e29e510ce39d8b5f3b406d11139',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-z446fukj/review.json'),
    kreview='5806ff0bb91fd78b6841c63000dfc78540eff1fd907fcc35e3c3607f24e17b05',
    vreport=Path('mac-build/ios-volumes-pd5dx5wi/manifest.json'),
    vreview='f3847f6e52f21728a4235973b3bff32cb27c36112b8ec98d1877885ba8339207',
    root_sha='e84138b2e002ec40ddae39fcae046f5072e6c34843ef3947c4900abdc9fefc79',
    root_fnv1a64=0xcf9146fe603a552a,
    aux_sha='86f9703de7927e41f6d3c4671e71e2c12ac10ebf5417b6a7fc4a6fabded92ada',
    md1_pa=0x905d58000,
    md1_offset=24925104,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=1 bootcpu=0 fb_dcs=0 fbscale=2 fb_threads=1 -v\0',
    public_run_id='a39acb17c3954abd',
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
