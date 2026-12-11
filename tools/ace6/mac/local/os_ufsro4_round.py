"""Admit the one batch 11 slot 3 strictly read-only UFSHCI 4.0 ramoops-logged RAM boot on PLQ110."""
import argparse
import os
from pathlib import Path
import re

import os_round as gate
import os_ufsp_round as slot1_round
import os_ufsp2_round as slot2_round
import os_ufsro_round as slot3_round
import os_ufsro2_round as b11_slot1_round
import os_ufsro3_round as b11_slot2_round
from layout import require


BATCH, SLOT, PROFILE = 11, 3, 'osufsro4'
IMAGE = 'os-image-osufsro4/ace6-os-stage0.img'
IMAGE_PIN = 'ce243f7c25cb86055b24e0e91daca62a11379c85b194943117a64a0cd0bd41c0'
KERNEL_PIN = 'c80620599f2d739242f32a61c63129afb6d79f28f77b210c3db7b822cdff848d'

SLOT2_OBS = 'observations/mac-os-stage0-ufsro3-3bff4170a884'
CURRENT_ANDROID_A_BOOT_SHA = 'c105d7de403a2bbaf36b6710075c72d720a20672d33cdd329ebb969192b5b48a'


def previous_recovery(base):
    """Verify batch 11 slot 2 recovery on Android A alongside prior rounds and LUN 0 health."""
    b11_slot2_round.previous_recovery(base)
    obs = base / SLOT2_OBS
    rec = gate.checked_json(obs / 'recovery.json', 8192)
    boot_after = gate.checked_json(obs / 'boot-id-after.json', 4096)
    require(rec['batch'] == 11 and rec['slot'] == 2 and
            rec['image_sha256'] == b11_slot2_round.IMAGE_PIN and
            rec['acknowledged'] and rec['returned_to_original_android_a'] and
            rec['no_partition_command'] and
            boot_after['changed_from_before'] and
            boot_after['sha256'] == CURRENT_ANDROID_A_BOOT_SHA,
            'prior batch 11 slot 2 recovery incomplete')
    return CURRENT_ANDROID_A_BOOT_SHA


def _check_pins(image, kernel):
    excluded = {b11_slot2_round.IMAGE_PIN, b11_slot2_round.KERNEL_PIN,
                b11_slot1_round.IMAGE_PIN, b11_slot1_round.KERNEL_PIN,
                slot3_round.IMAGE_PIN, slot3_round.KERNEL_PIN,
                slot2_round.IMAGE_PIN, slot2_round.KERNEL_PIN,
                slot1_round.IMAGE_PIN, slot1_round.KERNEL_PIN,
                slot1_round.prior_apfs.package.IMAGE_PIN, slot1_round.prior_apfs.package.KERNEL,
                slot1_round.prior_apfs.package.passed.IMAGE_PIN, slot1_round.prior_apfs.package.passed.KERNEL}
    require(all(gate.digest(x) and len(set(x)) > 1 and x not in excluded for x in (image, kernel)) and
            image != kernel, 'the reviewed osufsro4 image and kernel are not both pinned')


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_ufsro4_package import verified
    image, digest = verified(base)
    require(isinstance(image, Path) and image == base / IMAGE and image.resolve(strict=True) == image and
            image.is_file() and 0 < image.stat().st_size <= 16 << 20 and gate.sha(image) == digest == IMAGE_PIN,
            'the operator and the reviewed osufsro4 package disagree')
    manifest = gate.checked_json(image.parent / 'manifest.json', 8192)
    require(manifest['sha256']['kernel'] == KERNEL_PIN and manifest['sha256']['image'] == digest and
            manifest['bytes'] == image.stat().st_size, 'wrong reviewed XNU kernel or Android image')
    return image, digest


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (11, 3, 3), 'osufsro4 requires batch 11 slot 3')
    if any(os.path.lexists(path) for path in (obs / ('.normal-os-' + pin + '.claimed'),
           obs / '.normal-os-batch11-closed.json', gate.batch_slot(obs, SLOT, batch=BATCH))):
        raise FileExistsError('batch 11 slot 3 or this image has already been used')


def prepared(base, output):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    obs = slot1_round.prior_apfs.physical.previous.aux._private_observations(base)
    require(output.parent == obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}', output.name) and
            not os.path.lexists(output), 'a new named private observation directory is required')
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
        print('Verified prior batch 11 slot 2 recovery and LUN 0 Android A health. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed UFS RO4 RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior recovery, and unused batch 11 slot 3. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
