"""Admit the one batch 18 slot 3 fixed-mode full iOS 26 (PMK8550 PON_HLOS WARM_RESET + 120s watchdog) RAM boot on PLQ110."""
import argparse
import os
from pathlib import Path
import re

import os_ios14_round as b18_slot2_round
import os_round as gate
from layout import require

BATCH, SLOT, PROFILE = 18, 3, 'osios15'
IMAGE = 'os-image-osios15/ace6-os-stage0.img'
IMAGE_PIN = '56128c602b637efbaa8574607544e34f71150a649ca43421dded9c102e1f9c73'
KERNEL_PIN = '4280f7fd179eb6c3ac465f7a7de02e9bf5a9f26f729ead38c49e2856c3da5a0f'

SLOT2_OBS = 'observations/mac-os-stage0-ios14-90e5ca8e7b71'
SLOT2_BOOT_AFTER_SHA = '662e68d6621acf745ba8dd09f0f44a158e2f6a7ec80c612a026ddd125bbf6245'


def previous_recovery(base):
    """Verify batch 18 slot 2 recovery on Android A alongside prior rounds and LUN 0 health."""
    b18_slot2_round.previous_recovery(base)
    obs = base / SLOT2_OBS
    rec = gate.checked_json(obs / 'recovery.json', 8192)
    boot_after = gate.checked_json(obs / 'boot-id-after.json', 4096)
    require(
        rec['batch'] == 18
        and rec['slot'] == 2
        and rec['image_sha256'] == b18_slot2_round.IMAGE_PIN
        and rec['acknowledged']
        and rec['returned_to_original_android_a']
        and rec['no_partition_command']
        and boot_after['changed_from_before']
        and boot_after['sha256'] == SLOT2_BOOT_AFTER_SHA,
        'prior batch 18 slot 2 recovery incomplete',
    )
    return SLOT2_BOOT_AFTER_SHA


def _check_pins(image, kernel):
    b18_1 = b18_slot2_round.b18_slot1_round
    b17_3 = b18_1.b17_slot3_round
    b17_2 = b17_3.b17_slot2_round
    b17_1 = b17_2.b17_slot1_round
    b16_3 = b17_1.b16_slot3_round
    b16_2 = b16_3.b16_slot2_round
    b16_1 = b16_2.b16_slot1_round
    b15_3 = b16_1.b15_slot3_round
    b15_2 = b15_3.b15_slot2_round
    b15_1 = b15_2.b15_slot1_round
    b14_3 = b15_1.b14_slot3_round
    b14_2 = b14_3.b14_slot2_round
    b14_1 = b14_2.b14_slot1_round
    b13_3 = b14_1.b13_slot3_round
    b13_2 = b13_3.b13_slot2_round
    b13_1 = b13_2.b13_slot1_round
    b12 = b13_1.b12_slot3_round
    excluded = {
        b18_slot2_round.IMAGE_PIN, b18_slot2_round.KERNEL_PIN,
        b18_1.IMAGE_PIN, b18_1.KERNEL_PIN,
        b17_3.IMAGE_PIN, b17_3.KERNEL_PIN,
        b17_2.IMAGE_PIN, b17_2.KERNEL_PIN,
        b17_1.IMAGE_PIN, b17_1.KERNEL_PIN,
        b16_3.IMAGE_PIN, b16_3.KERNEL_PIN,
        b16_2.IMAGE_PIN, b16_2.KERNEL_PIN,
        b16_1.IMAGE_PIN, b16_1.KERNEL_PIN,
        b15_3.IMAGE_PIN, b15_3.KERNEL_PIN,
        b15_2.IMAGE_PIN, b15_2.KERNEL_PIN,
        b15_1.IMAGE_PIN, b15_1.KERNEL_PIN,
        b14_3.IMAGE_PIN, b14_3.KERNEL_PIN,
        b14_2.IMAGE_PIN, b14_2.KERNEL_PIN,
        b14_1.IMAGE_PIN, b14_1.KERNEL_PIN,
        b13_3.IMAGE_PIN, b13_3.KERNEL_PIN,
        b13_2.IMAGE_PIN, b13_2.KERNEL_PIN,
        b13_1.IMAGE_PIN, b13_1.KERNEL_PIN,
        b12.IMAGE_PIN, b12.KERNEL_PIN,
        b12.b12_slot2_round.IMAGE_PIN, b12.b12_slot2_round.KERNEL_PIN,
        b12.b12_slot1_round.IMAGE_PIN, b12.b12_slot1_round.KERNEL_PIN,
        b12.b11_slot3_round.IMAGE_PIN, b12.b11_slot3_round.KERNEL_PIN,
        b12.b11_slot2_round.IMAGE_PIN, b12.b11_slot2_round.KERNEL_PIN,
        b12.b11_slot1_round.IMAGE_PIN, b12.b11_slot1_round.KERNEL_PIN,
        b12.slot3_round.IMAGE_PIN, b12.slot3_round.KERNEL_PIN,
        b12.slot2_round.IMAGE_PIN, b12.slot2_round.KERNEL_PIN,
        b12.slot1_round.IMAGE_PIN, b12.slot1_round.KERNEL_PIN,
        b12.slot1_round.prior_apfs.package.IMAGE_PIN,
        b12.slot1_round.prior_apfs.package.KERNEL,
        b12.slot1_round.prior_apfs.package.passed.IMAGE_PIN,
        b12.slot1_round.prior_apfs.package.passed.KERNEL,
    }
    require(
        all(gate.digest(x) and len(set(x)) > 1 and x not in excluded for x in (image, kernel))
        and image != kernel,
        'the reviewed osios15 image and kernel are not both pinned',
    )


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_ios15_package import verified

    image, digest = verified(base)
    require(
        isinstance(image, Path)
        and image == base / IMAGE
        and image.resolve(strict=True) == image
        and image.is_file()
        and 0 < image.stat().st_size <= (24 << 20)
        and gate.sha(image) == digest == IMAGE_PIN,
        'the operator and the reviewed osios15 package disagree',
    )
    manifest = gate.checked_json(image.parent / 'manifest.json', 16384)
    require(
        manifest['sha256']['kernel'] == KERNEL_PIN
        and manifest['sha256']['image'] == digest
        and manifest['bytes'] == image.stat().st_size,
        'wrong reviewed XNU kernel or Android image',
    )
    return image, digest


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (18, 3, 3), 'osios15 requires batch 18 slot 3')
    if any(
        os.path.lexists(path)
        for path in (
            obs / ('.normal-os-' + pin + '.claimed'),
            obs / '.normal-os-batch18-closed.json',
            *(gate.batch_slot(obs, i, batch=BATCH) for i in range(SLOT, gate.MAX_BATCH_SLOTS + 1)),
        )
    ):
        raise FileExistsError('batch 18 slot 3 or this image has already been used')


def prepared(base, output):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    obs = b18_slot2_round.b18_slot1_round.b17_slot3_round.b17_slot2_round.b17_slot1_round.b16_slot3_round.b16_slot2_round.b16_slot1_round.b15_slot3_round.b15_slot2_round.b15_slot1_round.b14_slot3_round.b14_slot2_round.b14_slot1_round.b13_slot3_round.b13_slot2_round.b13_slot1_round.b12_slot3_round.slot1_round.prior_apfs.physical.previous.aux._private_observations(base)
    require(
        output.parent == obs
        and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}', output.name)
        and not os.path.lexists(output),
        'a new named private observation directory is required',
    )
    available(obs, IMAGE_PIN)
    image, digest = static(base)
    return image, obs, digest, previous_recovery(base)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prior', 'static', 'check', 'boot'))
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    if args.action == 'prior':
        previous_recovery(gate.BASE)
        print('Verified prior batch 18 slot 2 recovery and LUN 0 Android A health. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed osios15 RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior recovery, and unused batch 18 slot 3. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
