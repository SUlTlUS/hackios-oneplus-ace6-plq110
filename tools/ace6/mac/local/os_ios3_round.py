"""Admit the one batch 14 slot 3 fixed-mode full iOS 26 SpringBoard + RO UFS RAM boot on PLQ110."""
import argparse
import os
from pathlib import Path
import re

import os_ios2_round as b14_slot2_round
import os_round as gate
from layout import require

BATCH, SLOT, PROFILE = 14, 3, 'osios3'
IMAGE = 'os-image-osios3/ace6-os-stage0.img'
IMAGE_PIN = 'c45bfd0ccd3dfbfef56ce2ccc146a97b0175290c3bdb6f5375e50cb1d291a63d'
KERNEL_PIN = 'e1f39c7bea6edef2f729ddec8a223413540ed77fd76aeac029fa9ef89d194d54'

SLOT2_OBS = 'observations/mac-os-stage0-ios2-8333c32546da'
SLOT2_BOOT_AFTER_SHA = 'fa2930d35b4f931f559bba027cc360d817744f47994665dbcb6b5a9e8bf98181'


def previous_recovery(base):
    """Verify batch 14 slot 2 recovery on Android A alongside prior rounds and LUN 0 health."""
    b14_slot2_round.previous_recovery(base)
    obs = base / SLOT2_OBS
    rec = gate.checked_json(obs / 'recovery.json', 8192)
    boot_after = gate.checked_json(obs / 'boot-id-after.json', 4096)
    require(
        rec['batch'] == 14
        and rec['slot'] == 2
        and rec['image_sha256'] == b14_slot2_round.IMAGE_PIN
        and rec['acknowledged']
        and rec['returned_to_original_android_a']
        and rec['no_partition_command']
        and boot_after['changed_from_before']
        and boot_after['sha256'] == SLOT2_BOOT_AFTER_SHA,
        'prior batch 14 slot 2 recovery incomplete',
    )
    return SLOT2_BOOT_AFTER_SHA


def _check_pins(image, kernel):
    b14_1 = b14_slot2_round.b14_slot1_round
    b13_3 = b14_1.b13_slot3_round
    b13_2 = b13_3.b13_slot2_round
    b13_1 = b13_2.b13_slot1_round
    b12 = b13_1.b12_slot3_round
    excluded = {
        b14_slot2_round.IMAGE_PIN, b14_slot2_round.KERNEL_PIN,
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
        'the reviewed osios3 image and kernel are not both pinned',
    )


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_ios3_package import verified

    image, digest = verified(base)
    require(
        isinstance(image, Path)
        and image == base / IMAGE
        and image.resolve(strict=True) == image
        and image.is_file()
        and 0 < image.stat().st_size <= (16 << 20)
        and gate.sha(image) == digest == IMAGE_PIN,
        'the operator and the reviewed osios3 package disagree',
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
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (14, 3, 3), 'osios3 requires batch 14 slot 3')
    if any(
        os.path.lexists(path)
        for path in (
            obs / ('.normal-os-' + pin + '.claimed'),
            obs / '.normal-os-batch14-closed.json',
            gate.batch_slot(obs, SLOT, batch=BATCH),
        )
    ):
        raise FileExistsError('batch 14 slot 3 or this image has already been used')


def prepared(base, output):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    obs = b14_slot2_round.b14_slot1_round.b13_slot3_round.b13_slot2_round.b13_slot1_round.b12_slot3_round.slot1_round.prior_apfs.physical.previous.aux._private_observations(base)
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
        print('Verified prior batch 14 slot 2 recovery and LUN 0 Android A health. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed osios3 RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior recovery, and unused batch 14 slot 3. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
