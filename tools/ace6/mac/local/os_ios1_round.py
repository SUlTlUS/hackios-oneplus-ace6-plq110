"""Admit the one batch 14 slot 1 full iOS 26 SpringBoard + RO UFS RAM boot on PLQ110."""
import argparse
import os
from pathlib import Path
import re

import os_launchd3_round as b13_slot3_round
import os_round as gate
from layout import require

BATCH, SLOT, PROFILE = 14, 1, 'osios1'
IMAGE = 'os-image-osios1/ace6-os-stage0.img'
IMAGE_PIN = 'eb561f75b3aff6a573cb3cde78abbe8743825eab040f9458528256d950182c2c'
KERNEL_PIN = 'd90ab4bc8ce5e9410000456f8696359ad54d779e2709ea37489ec45d32a5e7b4'

SLOT3_OBS = 'observations/mac-os-stage0-launchd3-8adaa617631a'
SLOT3_BOOT_AFTER_SHA = '870e063baf204ca25cdd4c2661dec3cfaff7d9e0f7ad6905ad78ebc4fa585670'


def previous_recovery(base):
    """Verify batch 13 slot 3 recovery on Android A alongside prior rounds and LUN 0 health."""
    b13_slot3_round.previous_recovery(base)
    obs = base / SLOT3_OBS
    rec = gate.checked_json(obs / 'recovery.json', 8192)
    boot_after = gate.checked_json(obs / 'boot-id-after.json', 4096)
    require(
        rec['batch'] == 13
        and rec['slot'] == 3
        and rec['image_sha256'] == b13_slot3_round.IMAGE_PIN
        and rec['acknowledged']
        and rec['returned_to_original_android_a']
        and rec['no_partition_command']
        and boot_after['changed_from_before']
        and boot_after['sha256'] == SLOT3_BOOT_AFTER_SHA,
        'prior batch 13 slot 3 recovery incomplete',
    )
    return SLOT3_BOOT_AFTER_SHA


def _check_pins(image, kernel):
    b13_2 = b13_slot3_round.b13_slot2_round
    b13_1 = b13_2.b13_slot1_round
    b12 = b13_1.b12_slot3_round
    excluded = {
        b13_slot3_round.IMAGE_PIN, b13_slot3_round.KERNEL_PIN,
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
        'the reviewed osios1 image and kernel are not both pinned',
    )


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_ios1_package import verified

    image, digest = verified(base)
    require(
        isinstance(image, Path)
        and image == base / IMAGE
        and image.resolve(strict=True) == image
        and image.is_file()
        and 0 < image.stat().st_size <= (16 << 20)
        and gate.sha(image) == digest == IMAGE_PIN,
        'the operator and the reviewed osios1 package disagree',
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
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (14, 1, 3), 'osios1 requires batch 14 slot 1')
    if any(
        os.path.lexists(path)
        for path in (
            obs / ('.normal-os-' + pin + '.claimed'),
            obs / '.normal-os-batch14-closed.json',
            gate.batch_slot(obs, SLOT, batch=BATCH),
        )
    ):
        raise FileExistsError('batch 14 slot 1 or this image has already been used')


def prepared(base, output):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    obs = b13_slot3_round.b13_slot2_round.b13_slot1_round.b12_slot3_round.slot1_round.prior_apfs.physical.previous.aux._private_observations(base)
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
        print('Verified prior batch 13 slot 3 recovery and LUN 0 Android A health. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed osios1 RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior recovery, and unused batch 14 slot 1. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
