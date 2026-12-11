"""Admit the one batch 10 slot 1 read-only UFS MMIO probe RAM boot on PLQ110."""
import argparse
import os
from pathlib import Path
import re

import os_apfs_result as prior_apfs
import os_round as gate
from layout import require


BATCH, SLOT, PROFILE = 10, 1, 'osufsp'
IMAGE = 'os-image-osufsp/ace6-os-stage0.img'
IMAGE_PIN = 'e38ba8e80548bfa9b6f0da48a26c37c3ae96d012a183b86f002a6a0727bba18d'
KERNEL_PIN = '31429e6bd179f696191e5e4884337210ce7e5ead01f8c180e78cfa8c580f652d'

COMMIT_RECEIPT = 'observations/mac-darwin-32g-commit-20261204T090126919493Z/post-reboot-verification.json'
COMMIT_SHA = '553fa4a6712d842721d71761abc29f3f89a630335799d3914d7b7b1dabbbb1c5'
POPULATE_RECEIPT = 'observations/mac-darwin-32g-populate-20261204T091334924435Z/darwin-populate-verification.json'
POPULATE_SHA = '92f1d15acb2e05d3184b4ae23b667556617b1ccf2e7bd40f025243b23bacf92b'
CURRENT_ANDROID_A_BOOT_SHA = 'a90870f1c3de251486aae11ca828ad6af8dfc2147e9a61581c0221874dcf4c8c'


def previous_recovery(base):
    """Verify batch 9 closure and the committed/populated 32 GiB LUN 0 Android A state."""
    prior_res = prior_apfs.verify(base)
    require(prior_res['batch_closed'] and prior_res['original_android_a_elapsed_seconds'] > 0,
            'prior batch 9 result incomplete')
    commit = gate.checked_json(base / COMMIT_RECEIPT, 16384, COMMIT_SHA)
    pop = gate.checked_json(base / POPULATE_RECEIPT, 16384, POPULATE_SHA)
    require(commit['device']['model'] == 'PLQ110' and commit['device']['slot'] == '_a' and
            commit['device']['boot_completed'] and commit['device']['boot_id_changed'] and
            not commit['f2fs_post_reboot']['probe2_after_sync_15s']['sbi_need_fsck'] and
            not commit['f2fs_post_reboot']['probe2_after_sync_15s']['cp_fsck_flag'] and
            commit['f2fs_post_reboot']['probe2_after_sync_15s']['sit_warn_count'] == 0 and
            pop['darwin']['full_readback_verified'] and pop['darwin_var']['apfs_nxsb'] and
            pop['darwin_var']['apfsck_clean'] and pop['post_write_health']['gpt_sectors_unchanged'] and
            not pop['post_write_health']['sbi_need_fsck'] and not pop['post_write_health']['cp_fsck_flag'],
            'LUN 0 partition commit or populate receipt failed health invariants')
    return CURRENT_ANDROID_A_BOOT_SHA


def _check_pins(image, kernel):
    excluded = {prior_apfs.package.IMAGE_PIN, prior_apfs.package.KERNEL,
                prior_apfs.package.passed.IMAGE_PIN, prior_apfs.package.passed.KERNEL}
    require(all(gate.digest(x) and len(set(x)) > 1 and x not in excluded for x in (image, kernel)) and
            image != kernel, 'the reviewed osufsp image and kernel are not both pinned')


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_ufsp_package import verified
    image, digest = verified(base)
    require(isinstance(image, Path) and image == base / IMAGE and image.resolve(strict=True) == image and
            image.is_file() and 0 < image.stat().st_size <= 16 << 20 and gate.sha(image) == digest == IMAGE_PIN,
            'the operator and the reviewed osufsp package disagree')
    manifest = gate.checked_json(image.parent / 'manifest.json', 8192)
    require(manifest['sha256']['kernel'] == KERNEL_PIN and manifest['sha256']['image'] == digest and
            manifest['bytes'] == image.stat().st_size, 'wrong reviewed XNU kernel or Android image')
    return image, digest


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (10, 1, 3), 'osufsp requires batch 10 slot 1')
    if any(os.path.lexists(path) for path in (obs / ('.normal-os-' + pin + '.claimed'),
           obs / '.normal-os-batch10-closed.json', gate.batch_slot(obs, SLOT, batch=BATCH))):
        raise FileExistsError('batch 10 slot 1 or this image has already been used')


def prepared(base, output):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    obs = prior_apfs.physical.previous.aux._private_observations(base)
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
        print('Verified prior batch 9 closure and LUN 0 Android A health. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed UFS probe RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior recovery, and unused batch 10 slot 1. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
