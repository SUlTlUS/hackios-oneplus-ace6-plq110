"""Admit batch eight slot two after the unresolved first screen and verified original Android A recovery."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import zlib

import os_bank_round as bank
import os_round as gate
from layout import require

BATCH, SLOT, PROFILE = 8, 2, 'osview'
IMAGE = 'os-image-osview/ace6-os-stage0.img'
IMAGE_PIN = '53f7ae2d754902da0af6672b1a5f5fb7d985e4a11782186c7ef2e31bd7453e0c'
SCREEN = '6806d4a26e6a8340079687e9bcab29718a7ff0b066a87cf1a04eacff5f348468'
AUX = {'boot-id-before.json': '05d889ed17e1c24d55447ce4c21748a2efcadd8f0bdd3077148654f8d53073fd',
       'boot-id-after.json': '44c4ecc94d6a2f4c702464847574db9d79ce5b3e81a2573b78fb432f37a7746b',
       'events.jsonl': '6a33601de94824cbde23bc8fc0e86587208f4b7c4005beeb6c608728c3868ab5'}
RECEIPTS = ('owner-screen-text01.json', 'stock-fastboot-response.bin', 'independent-stock.json', 'recovery.json',
            'independent-recovery.json', 'post-return-boot-reasons.json')
WORDS = ('continuing vfs.....done', '跟之前卡住的画面不一样，这次自动重启了', '最后一行是 done')
PROPS = ('ro.boot.bootreason', 'sys.boot.reason', 'sys.boot.reason.last')
RETURN = 126.158


def readout(r):
    unproven = ('nonce_was_read', 'full_native_diagnostic_observed', 'first_native_spi_bank_read_verified',
                'interrupt_owner_identified', 'physical_stage0_proof', 'apfs_md0_observed', 'pid1_el0_observed')
    require((r.get('schema'), r.get('batch'), r.get('slot'), r.get('profile'), r.get('image_sha256')) ==
            ('ace6-normal-os-owner-unresolved-reboot-v1', 8, 1, bank.PROFILE, bank.IMAGE_PIN) and
            r.get('owner_transcriptions') == list(WORDS) and r.get('last_visible_line') == 'done' and
            r.get('diagnostic_source') == 'unresolved' and r.get('elapsed_original_android_a') == RETURN and
            bank.yes(r, 'automatic_restart_reported', 'owner_saw_different_screen', 'original_android_a_recovered') and
            bank.no(r, *unproven) and set(r['receipts']) == set(RECEIPTS), 'first display and automatic return must remain unattributed')


def reasons(r):
    require((r.get('schema'), r.get('batch'), r.get('batch_slot'), r.get('model'), r.get('expected_slot')) ==
            ('ace6-android-public-boot-reasons-v1', 8, 1, 'PLQ110', 'a') and
            r.get('three_allowed_properties') == list(PROPS) and r.get('properties') ==
            {k: dict(available=True, value='bootloader', withheld_nonstandard_value=False) for k in PROPS} and
            bank.yes(r, 'known_android_device_present', 'owner_observed_automatic_restart', 'read_only',
                     'same_as_recovered_boot_before', 'same_as_recovered_boot_after') and r.get('reboots') == 0 and
            bank.no(r, 'root_or_partition_or_diagnostic_access'), 'three read-only Android boot reason values do not match')


def recover(ind, op, s):
    require((ind.get('batch'), ind.get('batch_slot'), ind.get('model'), ind.get('platform'), ind.get('original_android_slot'),
             ind.get('image_sha256'), ind.get('submissions'), ind.get('extra_factory_reboot_commands'), ind.get('supervisor_exit'),
             ind.get('elapsed_original_android_a'), ind.get('stock_raw_bytes'), ind.get('stock_raw_crc32')) ==
            (8, 1, 'PLQ110', 'sun', 'a', bank.IMAGE_PIN, 1, 0, 0, RETURN, s['raw_bytes'], s['raw_crc32']) and
            bank.yes(ind, 'original_bound_device', 'authorized_adb', 'changed_boot_id_verified', 'prior_round_boot_chain',
                     'android_boot_completed', 'no_partition_commands', 'physical_root_or_el0_not_inferred_from_recovery') and
            (op.get('batch'), op.get('slot'), op.get('image_sha256'), op.get('submissions')) == (8, 1, bank.IMAGE_PIN, 1) and
            bank.yes(op, 'acknowledged', 'stock_raw_saved', 'returned_to_original_android_a', 'no_partition_command') and
            bank.no(op, 'physical_stage0_proof'), 'independent original A recovery and operator receipt disagree')


def submitted(events, raw, s):
    crc = f'{zlib.crc32(raw) & 0xffffffff:08x}'
    require((s['batch'], s['slot'], s['image_sha256'], s['original_qualified_slot']) == (8, 1, bank.IMAGE_PIN, 'a') and
            s['raw_sha256'] == sha256(raw).hexdigest() and len(raw) == s['raw_bytes'] and crc == s['raw_crc32'] and
            bank.yes(s, 'sending_okay', 'booting_okay', 'independently_read_original_raw_response') and
            bank.no(s, 'physical_userland_proof') and b'FAILED' not in raw.upper() and
            all(len(re.findall(k+rb'[^\n]*OKAY', raw, re.I)) == 1 for k in (b'Sending', b'Booting')),
            'raw single stock RAM reply disagrees with its independent record')
    require([v['event'] for v in events] == ['qualified', 'one RAM boot submitted', 'boot response', 'original Android A completed new boot']
            and (events[0]['image_sha256'], events[0]['slot']) == (bank.IMAGE_PIN, 'a') and
            [v['elapsed_seconds'] for v in events[1:]] == [s['sent_at'], s['stock_reply_at'], RETURN] and
            0 <= events[0]['elapsed_seconds'] < s['sent_at'] < s['stock_reply_at'] < RETURN and
            (events[2]['raw_bytes'], events[2]['raw_crc32'], events[2]['raw_save_errno']) == (len(raw), crc, None) and
            bank.yes(events[2], 'acknowledged') and bank.yes(events[3], 'adb_verified'), 'unexpected stock boot or recovery events')


def previous_recovery(base):
    obs = base/'observations'
    d = gate.claimed_round(obs, bank.IMAGE_PIN)
    require(gate.checked_json(gate.batch_slot(obs, 1, batch=8)) ==
            dict(batch=8, slot=1, profile=bank.PROFILE, image_sha256=bank.IMAGE_PIN, round=d.name), 'different previous claim')
    r = gate.checked_json(d/'owner-screen-unresolved.json', 4096, SCREEN)
    readout(r)
    records = {}
    for name, pin in {**r['receipts'], **AUX}.items():
        raw = gate.private_bytes(d/name, 8192)
        require(sha256(raw).hexdigest() == pin, 'archived first-round record changed')
        records[name] = json.loads(raw) if name.endswith('.json') else raw
    first = records['owner-screen-text01.json']
    require((first['schema'], first['source'], first['image_sha256'], first['literal']) ==
            ('ace6-normal-os-owner-unclassified-text-v1', 'owner transcribed physical screen', bank.IMAGE_PIN, WORDS[0]) and
            bank.no(first, 'id_in_transcription', 'matches_compiled_diagnostic_label', 'proof_of_vfs_mount', 'physical_stage0_proof'),
            'first owner transcription no longer matches')
    reasons(records['post-return-boot-reasons.json'])
    stock = records['independent-stock.json']
    submitted(list(map(json.loads, records['events.jsonl'].splitlines())), records['stock-fastboot-response.bin'], stock)
    recover(records['independent-recovery.json'], records['recovery.json'], stock)
    bank.static(base)
    before, after = gate.boot_change(d)
    require(before == bank.previous_recovery(base), 'original Android boot is not continuous with the three closed rounds')
    return after


def static(base):
    require(base.is_absolute() and base.resolve(strict=True) == base and gate.digest(IMAGE_PIN) and
            IMAGE_PIN not in {m.IMAGE_PIN for m in (*bank.PRIOR, bank)}, 'new independently reviewed image is not pinned')
    import os_bank_package as prior
    import os_view_package as current
    image, pin = current.verified(base)
    # Compare the sealed commitments only. Do not open either private challenge file or unpack its value.
    seals = [gate.checked_json(base/m.REPORT, 32768, m.REPORT_SHA) for m in (prior, current)]
    commits = [r.get('grant_commitment') for r in seals]
    require(all(gate.digest(c) for c in commits) and commits[0] != commits[1] and prior.KERNEL != current.KERNEL and
            [r.get('sha256') for r in seals] == [prior.KERNEL, current.KERNEL], 'reused blind grant or native kernel')
    require(image == base/IMAGE and image.resolve(strict=True) == image and image.is_file() and
            0 < image.stat().st_size <= 16 << 20 and pin == IMAGE_PIN == gate.sha(image), 'different second-round image')
    return image, pin


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (8, 2, 3) and gate.digest(pin), 'wrong second slot')
    for path in (obs/('.normal-os-'+pin+'.claimed'), obs/'.normal-os-batch08-closed.json',
                 *(gate.batch_slot(obs, i, batch=8) for i in (2, 3))):
        if os.path.lexists(path):
            raise FileExistsError('the second slot or image was already spent')


def prepared(base, output):
    obs = base/'observations'
    require(base.is_absolute() and base.resolve(strict=True) == base and obs.resolve(strict=True) == obs and obs.is_dir() and
            stat.S_IMODE(obs.stat().st_mode) == 0o700 and obs.stat().st_uid == os.getuid() and output.parent == obs and
            re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}', output.name) and not os.path.lexists(output), 'new private output required')
    image, pin = static(base)
    available(obs, pin)
    return image, obs, pin, previous_recovery(base)


if __name__ == '__main__':
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('static', 'check', 'boot'))
    p.add_argument('--out', type=Path)
    a = p.parse_args()
    if a.action == 'static':
        static(gate.BASE)
        previous_recovery(gate.BASE)
        print('Verified the fixed package, unresolved screen and original Android A recovery.')
    else:
        require(a.out is not None, 'new --out required')
        out = a.out.absolute()
        if a.action == 'check':
            prepared(gate.BASE, out)
            print('Verified the second slot offline.')
        else:
            gate._operate(out, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)
