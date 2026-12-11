"""One batch 9 slot 3 RAM boot after genuine auxiliary init and original Android A recovery."""
import argparse
import json
import os
from pathlib import Path
import re

import os_auxpe_round as previous
import os_aux_result as result
import os_round as gate
from layout import require


BATCH, SLOT, PROFILE = 9, 3, 'osapfs'
IMAGE = 'os-image-osapfs/ace6-os-stage0.img'
IMAGE_PIN = 'a8871fd55647fb50b9deaba493088411256d09e2bec04ded7c42424d398660c2'
KERNEL_PIN = '8292abfc7556510c007fbffa9741d39900f8f430486bd4dfff83ae4744fa85a5'
RESULT_PIN = '8c2d30997512838da1e12358ff48a6576f7850553bdd718c0bedb647201bbc51'
STOCK_PIN = '622f3f3fdf4314a06ffe17a1f921275ac9b571d35e0e0c744aaa3810dbeefb7a'
EVENT_PIN = '84d0120af047bb7bd31d4d510cd61824ce2864e2f2cfd670657bad04ea5e07f3'


def previous_recovery(base):
    obs = previous.aux._private_observations(base)
    expected_before = previous.previous_recovery(base)
    # The prior verifier reopens the original photo, transcript, transport
    # bytes, packaged init, both memory disks and original Android A receipt.
    finding = result.verify(base)
    sealed = gate.checked_json(base / result.fixed.DIR / 'physical-stage2-result.json', 2048, RESULT_PIN)
    require(finding == sealed and finding['real_project_stage2_init_pid1'] is True and
            finding['real_md1_mounted_readonly_at'] == '/annibale' and
            finding['auxiliary_configuration_contents_verified_from_EL0'] is True and
            finding['planned_halt_visible'] is True and finding['photo_code_claimed'] is False and
            finding['apple_launchd_executed'] is False and finding['springboard_observed'] is False,
            'the previously photographed result or its evidence limits changed')
    d = gate.claimed_round(obs, previous.IMAGE_PIN)
    before, after = gate.boot_change(d)
    stock = gate.checked_json(d / 'independent-stock.json', 2048, STOCK_PIN)
    receipt = gate.checked_json(d / 'independent-recovery.json', 2048, result.RECOVERY)
    ev = [json.loads(line) for line in previous._sealed(d / 'events.jsonl', 4096, EVENT_PIN).splitlines()]
    require([e['event'] for e in ev] == ['qualified', 'one RAM boot submitted', 'boot response',
                                         'original Android A completed new boot'] and
            (stock['batch'], stock['slot'], stock['image_sha256'], stock['original_qualified_slot']) ==
            (9, 2, previous.IMAGE_PIN, 'a') and all(stock[k] is True for k in
                ('sending_okay', 'booting_okay', 'independently_read_original_raw_response')) and
            stock['raw_sha256'] == receipt['stock_raw_sha256'] and
            stock['raw_crc32'] == ev[2]['raw_crc32'] == receipt['stock_raw_crc32'] == '5df640dc' and
            stock['raw_bytes'] == ev[2]['raw_bytes'] == receipt['stock_raw_bytes'] == 163 and
            stock['sent_at'] == ev[1]['elapsed_seconds'] < ev[2]['elapsed_seconds'] == stock['stock_reply_at'] and
            ev[3]['elapsed_seconds'] == finding['original_android_a_completed_seconds'] and ev[3]['adb_verified'] is True
            and receipt['changed_boot_id_verified'] is True and before == expected_before,
            'the two physical rounds do not form the recovered original Android A chain')
    return after


def _check_pins(image, kernel):
    old = {previous.IMAGE_PIN, previous.PRIOR_IMAGE, previous.KERNEL_PIN, previous.PRIOR_KERNEL}
    require(all(gate.digest(x) and len(set(x)) > 1 and x not in old for x in (image, kernel)) and
            image != kernel, 'the reviewed osapfs image and kernel are not both pinned')


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    from os_apfs_package import verified
    image, digest = verified(base)
    require(isinstance(image, Path) and image == base / IMAGE and image.resolve(strict=True) == image and
            image.is_file() and 0 < image.stat().st_size <= 16 << 20 and gate.sha(image) == digest == IMAGE_PIN,
            'the operator and the reviewed normal OS package disagree')
    manifest = gate.checked_json(image.parent / 'manifest.json', 8192)
    require(manifest['sha256']['kernel'] == KERNEL_PIN and manifest['sha256']['image'] == digest and
            manifest['bytes'] == image.stat().st_size, 'wrong reviewed XNU kernel or Android image')
    return image, digest


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (9, 3, 3), 'osapfs requires the last slot of batch 9')
    if any(os.path.lexists(path) for path in (obs / ('.normal-os-' + pin + '.claimed'),
           obs / '.normal-os-batch09-closed.json', gate.batch_slot(obs, SLOT, batch=BATCH))):
        raise FileExistsError('the last slot, this image, or batch 9 has already been used')


def prepared(base, output):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    obs = previous.aux._private_observations(base)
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
        print('Verified the real auxiliary init photo, single stock submission and original Android A. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed APFS RAM image and its kernel. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior physical result and unused last slot. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
