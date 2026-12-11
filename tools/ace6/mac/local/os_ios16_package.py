"""Build and statically verify the batch 19 slot 1 full iOS 26 (SPMI spinlock-wfe fix + PMK8550 WARM_RESET + 256B diag lines) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios15_package as prev
import os_launchd_package as pkg

TAG = 'osios16'
KERNEL = 'a49d62391e04be982e2193d23b7cb549fa8d866c6bfcae75be2ad778e0c656d9'
IMAGE_PIN = 'f71adf78c3d7a5dc421fa2e4a669a9bd6bde955c8277340848ef0e3369b13fc5'
ADMISSION = '44a6420c0fbf36935bc57b58d092a8c77bc409e7ab47bf3dbae8db11b82cf613'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=19,
    slot=1,
    schema='ace6-os-ios-v16',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios16-9p_57iv8'),
    profile='00e8844b9de3f5a567abcc5ea751d541a70c70d38c42a57d820a7ca3efb63a0d',
    head='15ac2e7ad7b7ee2b08d69fe1487d56ee0476831c2bae001cef0172b2abc3d9c3',
    root_head='0d635e156084b5e55cde724e0f9d100819760e755474fb341b1219670107825e',
    efi_sha='efcc070b0d89239ab50449dd943bd0c168010a55c909121f2d3afe9343a415ab',
    fwd_asm_sha='ac8b3938c913b5b1bb8c94846841954855a79e7d20cbb67ca80cfec5d2b53dff',
    carrier_sha='47fff6a03e7783b0bd0de258215e77aa57315c6bdff8ff15a859ee3b0f2a8ca0',
    carrier_bytes=41242696,
    tree_sha='b024bb138c3e5fa3e073000f3b21fbb46923d6889097024c3ed90405bc9568f1',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-d5lm03ac/review.json'),
    kreview='fbee76c89376a6ee48513e96c0d27015d4527cb6a0e0da443f737daf6788afb9',
    vreport=Path('mac-build/ios-volumes-er8bbecc/manifest.json'),
    vreview='1864adaf5e11ac9d487a42dd01d34d77aaaf6463fee9649f0e4b9c4b68cbe0e0',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='e981c8f5a8b8b9fc7cd3cab0d06080b33b990aaee5e016699b0efafe1e226189',
    md1_pa=0x905e00000,
    md1_size=15 << 20,
    md1_offset=25513296,
    cmdline=prev.SPEC.cmdline,
    public_run_id='599a6d3916577e97',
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
