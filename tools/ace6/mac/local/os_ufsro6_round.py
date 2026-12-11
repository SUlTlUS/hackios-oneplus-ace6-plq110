"""Admit the one batch 12 slot 2 strictly read-only UFSHCI 4.0 SSU-wake RAM boot on PLQ110."""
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
import os_ufsro4_round as b11_slot3_round
import os_ufsro5_round as b12_slot1_round
from layout import require


BATCH, SLOT, PROFILE = 12, 2, 'osufsro6'
IMAGE = 'os-image-osufsro6/ace6-os-stage0.img'
IMAGE_PIN = '14eaa4d680eb8f4d37a3674e8057c9847319a59ba5ed7a577d92f17384843260'
KERNEL_PIN = 'f629413c556efabba9a83dee212aa867929a2788dbd2d4a408b8313ad5cf3505'

SLOT1_OBS = 'observations/mac-os-stage0-ufsro5-4114e0c6166d'
CURRENT_ANDROID_A_BOOT_SHA = 'fa1b0cc8ae4b29a3c991fc5d435b1416abd5e1002aeed32f87db913caf421411'


def previous_recovery(base):
    """Verify batch 12 slot 1 recovery on Android A alongside prior rounds and LUN 0 health."""
    b12_slot1_round.previous_recovery(base)
    obs = base / SLOT1_OBS
    rec = gate.checked_json(obs / 'recovery.json', 8192)
    boot_after = gate.checked_json(obs / 'boot-id-after.json', 4096)
    require(rec['batch'] == 12 and rec['slot'] == 1 and
            rec['image_sha256'] == b12_slot1_round.IMAGE_PIN and
            rec['acknowledged'] and rec['returned_to_original_android_a'] and
            rec['no_partition_command'] and
            boot_after['changed_from_before'] and
            boot_after['sha256'] == CURRENT_ANDROID_A_BOOT_SHA,
            'prior batch 12 slot 1 recovery incomplete')
    return CURRENT_ANDROID_A_BOOT_SHA


def _check_pins(image, kernel):
    excluded = {b12_slot1_round.IMAGE_PIN, b12_slot1_round.KERNEL_PIN,
                b11_slot3_round.IMAGE_PIN, b11_slot3_round.KERNEL_PIN,
                b11_slot2_round.IMAGE_PIN, b11_slot2_round.KERNEL_PIN,
                b11_slot1_round.IMAGE_PIN, b11_slot1_round.KERNEL_PIN,
                slot3_round.IMAGE_PIN, slot3_round.KERNEL_PIN,
                slot2_round.IMAGE_PIN, slot2_round.KERNEL_PIN,
                slot1_round.IMAGE_PIN, slot1_round.KERNEL_PIN,
                slot1_round.prior_apfs.package.IMAGE_PIN, slot1_round.prior_apfs.package.KERNEL,
                slot1_round.prior_apfs.package.passed.IMAGE_PIN, slot1_round.prior_apfs.package.passed.KERNEL}
    require(all(gate.digest(x) and len(set(x)) > 1 and x not in excluded for x in (image, kernel)) and
            image != kernel, 'the reviewed osufsro6 image and kernel are not both pinned')


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_ufsro6_package import verified
    image, digest = verified(base)
    require(isinstance(image, Path) and image == base / IMAGE and image.resolve(strict=True) == image and
            image.is_file() and 0 < image.stat().st_size <= 16 << 20 and gate.sha(image) == digest == IMAGE_PIN,
            'the operator and the reviewed osufsro6 package disagree')
    manifest = gate.checked_json(image.parent / 'manifest.json', 8192)
    require(manifest['sha256']['kernel'] == KERNEL_PIN and manifest['sha256']['image'] == digest and
            manifest['bytes'] == image.stat().st_size, 'wrong reviewed XNU kernel or Android image')
    return image, digest


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (12, 2, 3), 'osufsro6 requires batch 12 slot 2')
    if any(os.path.lexists(path) for path in (obs / ('.normal-os-' + pin + '.claimed'),
           obs / '.normal-os-batch12-closed.json', gate.batch_slot(obs, SLOT, batch=BATCH))):
        raise FileExistsError('batch 12 slot 2 or this image has already been used')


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
        print('Verified prior batch 12 slot 1 recovery and LUN 0 Android A health. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed UFS RO6 RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior recovery, and unused batch 12 slot 2. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
