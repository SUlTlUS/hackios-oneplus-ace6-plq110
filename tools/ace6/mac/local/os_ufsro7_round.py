"""Admit the one batch 12 slot 3 live read-only UFSHCI 4.0 BSD block device + physical 23G90 APFS RAM boot on PLQ110."""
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
import os_ufsro6_round as b12_slot2_round
from layout import require


BATCH, SLOT, PROFILE = 12, 3, 'osufsro7'
IMAGE = 'os-image-osufsro7/ace6-os-stage0.img'
IMAGE_PIN = '876cbe26064c6d3f8e1833a54145bf6346c86f38d4af34255f4287ef4c9cc769'
KERNEL_PIN = '78b354bd61026fbd7b6580deb33e3682975d9f8452295dd4f579a1f5a1477fe2'

SLOT2_OBS = 'observations/mac-os-stage0-ufsro6-14eaa4d680eb'
SLOT2_BOOT_AFTER_SHA = '147af6313243a1257d36f21c09f7baf87e9080abab59f2d821902900d0851bc2'
CURRENT_ANDROID_A_BOOT_SHA = 'dfcee31139ca5c4c3054138935f3aa9f38dd1c658c35f7bf502c228607d2e80e'


def previous_recovery(base):
    """Verify batch 12 slot 2 recovery on Android A alongside prior rounds and LUN 0 health."""
    b12_slot2_round.previous_recovery(base)
    obs = base / SLOT2_OBS
    rec = gate.checked_json(obs / 'recovery.json', 8192)
    boot_after = gate.checked_json(obs / 'boot-id-after.json', 4096)
    require(rec['batch'] == 12 and rec['slot'] == 2 and
            rec['image_sha256'] == b12_slot2_round.IMAGE_PIN and
            rec['acknowledged'] and rec['returned_to_original_android_a'] and
            rec['no_partition_command'] and
            boot_after['changed_from_before'] and
            boot_after['sha256'] == SLOT2_BOOT_AFTER_SHA,
            'prior batch 12 slot 2 recovery incomplete')
    return CURRENT_ANDROID_A_BOOT_SHA


def _check_pins(image, kernel):
    excluded = {b12_slot2_round.IMAGE_PIN, b12_slot2_round.KERNEL_PIN,
                b12_slot1_round.IMAGE_PIN, b12_slot1_round.KERNEL_PIN,
                b11_slot3_round.IMAGE_PIN, b11_slot3_round.KERNEL_PIN,
                b11_slot2_round.IMAGE_PIN, b11_slot2_round.KERNEL_PIN,
                b11_slot1_round.IMAGE_PIN, b11_slot1_round.KERNEL_PIN,
                slot3_round.IMAGE_PIN, slot3_round.KERNEL_PIN,
                slot2_round.IMAGE_PIN, slot2_round.KERNEL_PIN,
                slot1_round.IMAGE_PIN, slot1_round.KERNEL_PIN,
                slot1_round.prior_apfs.package.IMAGE_PIN, slot1_round.prior_apfs.package.KERNEL,
                slot1_round.prior_apfs.package.passed.IMAGE_PIN, slot1_round.prior_apfs.package.passed.KERNEL}
    require(all(gate.digest(x) and len(set(x)) > 1 and x not in excluded for x in (image, kernel)) and
            image != kernel, 'the reviewed osufsro7 image and kernel are not both pinned')


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_ufsro7_package import verified
    image, digest = verified(base)
    require(isinstance(image, Path) and image == base / IMAGE and image.resolve(strict=True) == image and
            image.is_file() and 0 < image.stat().st_size <= 16 << 20 and gate.sha(image) == digest == IMAGE_PIN,
            'the operator and the reviewed osufsro7 package disagree')
    manifest = gate.checked_json(image.parent / 'manifest.json', 8192)
    require(manifest['sha256']['kernel'] == KERNEL_PIN and manifest['sha256']['image'] == digest and
            manifest['bytes'] == image.stat().st_size, 'wrong reviewed XNU kernel or Android image')
    return image, digest


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (12, 3, 3), 'osufsro7 requires batch 12 slot 3')
    if any(os.path.lexists(path) for path in (obs / ('.normal-os-' + pin + '.claimed'),
           obs / '.normal-os-batch12-closed.json', gate.batch_slot(obs, SLOT, batch=BATCH))):
        raise FileExistsError('batch 12 slot 3 or this image has already been used')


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
        print('Verified prior batch 12 slot 2 recovery and LUN 0 Android A health. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed UFS RO7 RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior recovery, and unused batch 12 slot 3. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
