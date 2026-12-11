"""One fixed PLQ110 RAM boot in batch 9 after the verified physical stage0 result."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import zlib

import os_round as gate
import os_stage0_result
from layout import require

BATCH, SLOT, PROFILE = 9, 1, 'osaux'
IMAGE = 'os-image-osaux/ace6-os-stage0.img'
IMAGE_PIN = '434016ffffe2f84394b1e89c3309d3f549c350f948fa73aaf092d723ec009583'
CLOSED_FILE = '.normal-os-batch08-closed.json'
CLOSED_SHA = '633c7e291dba646ef57c6dda4618a5a9a2183031980afb8f8d7fd81e9cf80840'
PREVIOUS = (
    ('osbank', 'eeb514944484fe528b03b427eea4fdd5c9c9be3cd80c693b590d083af9ce9a0e'),
    ('osview', '53f7ae2d754902da0af6672b1a5f5fb7d985e4a11782186c7ef2e31bd7453e0c'),
    ('osproof', '1adae60ee0e5d251ec14a77a4e7ffd5b2bc7ac2fe8ac079c44f3d431d98d8e32'),
)
COMMON_RECEIPTS = {
    'events.jsonl', 'stock-fastboot-response.bin', 'independent-stock.json',
    'boot-id-before.json', 'boot-id-after.json',
}


def _private_observations(base):
    obs = base / 'observations'
    require(base.is_absolute() and base.resolve(strict=True) == base and
            obs.resolve(strict=True) == obs and obs.is_dir() and
            stat.S_IMODE(obs.stat().st_mode) == 0o700 and obs.stat().st_uid == os.getuid(),
            'expected the original private observations directory')
    return obs


def _relative(name):
    require(isinstance(name, str), 'invalid archived receipt name')
    rel = Path(name)
    require(bool(rel.parts) and not rel.is_absolute() and '..' not in rel.parts and
            rel.as_posix() == name, 'untrusted archived receipt name')
    return rel


def _load_round_files(directory, pins):
    require(isinstance(pins, dict) and COMMON_RECEIPTS <= pins.keys() and len(pins) <= 20,
            'missing files in the sealed physical observation')
    files = {}
    for name, digest in pins.items():
        rel = _relative(name)
        require(len(rel.parts) <= 2 and gate.digest(digest), 'invalid scoped receipt')
        limit = 1 << 20 if name == 'owner-original.jpg' else 32768
        data = gate.private_bytes(directory / rel, limit)
        require(hashlib.sha256(data).hexdigest() == digest, 'archived receipt differs for ' + name)
        files[name] = data
    return files


def _round_recovery(obs, record, expected_slot, previous):
    profile, pin = PREVIOUS[expected_slot - 1]
    require((record['slot'], record['profile'], record['image_sha256']) == (expected_slot, profile, pin)
            and record['original_android_a'] is True, 'batch 8 was not closed in its original order')
    directory = gate.claimed_round(obs, pin)
    claim = gate.checked_json(gate.batch_slot(obs, expected_slot, batch=8), 2048)
    require(directory.name == record['round'] and claim ==
            dict(batch=8, slot=expected_slot, profile=profile, image_sha256=pin, round=directory.name),
            'per-slot and per-image claims do not name the same completed round')
    files = _load_round_files(directory, record['receipts'])
    stock = json.loads(files['independent-stock.json'])
    raw = files['stock-fastboot-response.bin']
    events = [json.loads(line) for line in files['events.jsonl'].splitlines()]
    names = [e['event'] for e in events]
    require(all(names.count(n) == 1 for n in ('qualified', 'one RAM boot submitted', 'boot response')) and
            'requested original Android from stock bootloader' not in names, 'a stock boot or recovery was repeated')
    by = {e['event']: e for e in events}
    sent = by['one RAM boot submitted']['elapsed_seconds']
    response = by['boot response']
    require(all(type(x) in (int, float) and math.isfinite(x) for x in
                (sent, response['elapsed_seconds'], record['recovery_seconds'])), 'invalid observation timing')
    require(by['qualified']['image_sha256'] == stock['image_sha256'] == pin and
            by['qualified']['slot'] == stock['original_qualified_slot'] == 'a' and
            names.index('qualified') < names.index('one RAM boot submitted') < names.index('boot response') and
            response['acknowledged'] is True and 0 <= sent < response['elapsed_seconds'] == record['stock_ack_seconds'] and
            stock['sent_at'] == sent and stock['stock_reply_at'] == response['elapsed_seconds'] and
            record['recovery_seconds'] > response['elapsed_seconds'] and
            stock['sending_okay'] is True and stock['booting_okay'] is True and len(raw) == stock['raw_bytes'] and
            hashlib.sha256(raw).hexdigest() == stock['raw_sha256'] and
            f'{zlib.crc32(raw) & 0xffffffff:08x}' == stock['raw_crc32'] == record['stock_raw_crc32'] and
            b'FAILED' not in raw.upper() and all(re.search(x + rb'[^\n]*OKAY', raw, re.I) for x in (b'Sending', b'Booting')),
            'stock response, timing, or original slot differs')
    before, after = gate.boot_change(directory)
    require(before == previous, 'Android boot IDs do not continue between physical rounds')
    if expected_slot == 2:
        # This run really timed out. Keep its later read separate from that event.
        late = json.loads(files['late-adb-read-20261204T040502732263Z.json'])
        window = json.loads(files['observation-windows.json'])
        recovery = json.loads(files['post-timeout-original-a.json'])
        require('operator stopped' in by and by['operator stopped']['submitted'] is True and
                'original Android A completed new boot' not in by and window['no_new_boot_id_before_timeout'] is True and
                window['original_android_a_recovery_at_deadline'] is False and late['new_boot_id_verified'] is True and
                late['last_read_unix_seconds'] == json.loads(files['boot-id-after.json'])['observed_unix_seconds'] and
                late['elapsed_seconds_since_original_operator_start'] == record['recovery_seconds'] and
                window['both_windows_ended_at'] < record['recovery_seconds'], 'lost the separately observed late return')
    else:
        recovery = json.loads(files['independent-recovery.json'])
        require(by.get('original Android A completed new boot', {}).get('adb_verified') is True and
                recovery['supervisor_exit'] == 0 and
                recovery['elapsed_original_android_a'] == record['recovery_seconds'], 'original observer did not return')
    require(recovery['image_sha256'] == pin and
            (recovery['model'], recovery['platform'], recovery['original_android_slot'], recovery['submissions'],
             recovery['extra_factory_reboot_commands']) == ('PLQ110', 'sun', 'a', 1, 0) and
            all(recovery[k] is True for k in ('authorized_adb', 'original_bound_device', 'android_boot_completed',
                                             'changed_boot_id_verified', 'no_partition_commands')),
            'independent return to the bound Android A is absent')
    return after


def previous_recovery(base):
    """Use the actual on-disk receipts. The private return value is never printed."""
    obs = _private_observations(base)
    closed = gate.checked_json(obs / CLOSED_FILE, 8192, CLOSED_SHA)
    require(closed['schema'] == 'ace6-normal-os-batch08-closed-v1' and
            (closed['batch'], closed['submissions'], closed['extra_reboots']) == (8, 3, 0) and
            all(closed[k] is True for k in ('closed', 'no_partition_commands', 'original_android_a_after_each',
                                            'continuous_changed_boot_ids')) and len(closed['rounds']) == 3,
            'no intact closed batch 8')
    prior_slot = gate.checked_json(gate.batch_slot(obs, 3, batch=7), 2048)
    require((prior_slot['batch'], prior_slot['slot'], prior_slot['profile']) == (7, 3, 'osown'),
            'previous batch has no final original Android return')
    prior_dir = gate.claimed_round(obs, prior_slot['image_sha256'])
    require(prior_dir.name == prior_slot['round'], 'previous image claim mismatch')
    _, previous = gate.boot_change(prior_dir)
    for i, record in enumerate(closed['rounds'], 1):
        previous = _round_recovery(obs, record, i, previous)

    physical = os_stage0_result.verify(base)
    saved = closed['result_verifier_receipt']
    path = _relative(saved['path'])
    require(len(path.parts) >= 2 and path.parts[0] == 'mac-build' and gate.digest(saved['sha256']),
            'wrong location for the saved physical result')
    require(gate.checked_json(base / path, 8192, saved['sha256']) == physical == closed['userland'] and
            physical['physical_project_pid1_el0_verified'] is True and physical['root'] == 'APFS md0 read-only' and
            physical['initial_console_open_entry_seen'] is True and physical['original_android_a_recovered'] is True and
            physical['secondary_md1_mount_succeeded'] is False and physical['console_open_return_value_observed'] is False,
            'physical stage0 witness or its evidence limits changed')
    return previous


def _check_pin(pin):
    require(gate.digest(pin) and len(set(pin)) > 1 and pin not in {h for _, h in PREVIOUS},
            'no distinct, reviewed osaux image SHA-256 is pinned')


def static(base):
    _check_pin(IMAGE_PIN)
    require(base.is_absolute() and base.resolve(strict=True) == base, 'unexpected package root')
    # A checkout can prepare the next operator before the package author pins its output.
    from os_aux_package import verified
    image, pin = verified(base)
    require(isinstance(image, Path) and image == base / IMAGE and image.resolve(strict=True) == image and
            image.is_file() and 0 < image.stat().st_size <= 16 << 20 and pin == IMAGE_PIN == gate.sha(image),
            'the actual normal RAM image disagrees with the package and operator pins')
    return image, pin


def batch_claims(obs):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (9, 1, 3), 'wrong initial slot or batch limit')
    return tuple(gate.batch_slot(obs, i, batch=BATCH) for i in range(SLOT, gate.MAX_BATCH_SLOTS + 1))


def available(obs, pin):
    _check_pin(pin)
    spent = (obs / ('.normal-os-' + pin + '.claimed'), obs / '.normal-os-batch09-closed.json', *batch_claims(obs))
    if any(os.path.lexists(p) for p in spent):
        raise FileExistsError('image, batch, or one of its three slots is already claimed')


def prepared(base, output):
    obs = _private_observations(base)
    require(output.parent == obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}', output.name) and
            not os.path.lexists(output), 'a previously unused private observation directory is required')
    image, pin = static(base)
    available(obs, pin)
    return image, obs, pin, previous_recovery(base)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prior', 'static', 'check', 'boot'))
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    if args.action == 'prior':
        previous_recovery(gate.BASE)
        print('Verified the closed physical batch, project PID1 evidence, and original Android A. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed normal RAM image. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the prior recovery, fixed package and unused batch slot. No USB access.')
        else:
            _check_pin(IMAGE_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
