"""Last RAM boot in batch eight. Reuse the existing chain and preserve the unread fourth character."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import zlib

import os_view_round as view
from os_bank_round import yes, no
import os_round as gate
from layout import require

BATCH, SLOT, PROFILE = 8, 3, 'osproof'
IMAGE = 'os-image-osproof/ace6-os-stage0.img'
IMAGE_PIN = '1adae60ee0e5d251ec14a77a4e7ffd5b2bc7ac2fe8ac079c44f3d431d98d8e32'
ADMISSION_PIN = '6330eddca606cd38d3a8c2cf068bd1ccf2ac183597ec2de4e556c31b971f515e'
PHOTO = '58deace80f53d068c6388cd01bbe3aaab068109fdfadcb96d75c3f033d347951'
RAW = '121280bbbbb33b34faef4e2bf43d94b94a3c7d71a493839bbbda45c96dfbacca'
PINS = {
    'photo-witness/receipt.json': '835a60ebbe05660a3f3d7ceebfc77f1dc1d3e2ba10db9b2a6a1603d3d0bb9c31',
    'independent-stock.json': '2fe6983f50d2477e062ec47ba260712f6473608b8daa713867cb24208ff53952',
    'boot-id-before.json': '3be407d3426f3a5a42a270e1ca4b082a421f67021e4f6e37be40f58306d2c501',
    'boot-id-after.json': '3967d1d7cd8b1a93c68173b5dde7af6bfb1bab709df37639f82e21986c04215f',
    'observation-windows.json': '349608fcc962d744bd17681e75a2dc5d13f99c88de3de3c91a0ab6404a844f29',
    'post-timeout-original-a.json': '296c01b10dcddc902d7b6971b039ebc787269bbabd3c7396e41f051e506a1f17',
    'late-adb-read-20261204T040502732263Z.json': 'cf722654b57a7215f3da1dfb0b594aa4225ae6f6c05310e97c1fea18b32c1a8e',
}
LATE = 'late-adb-read-20261204T040502732263Z.json'
BLIND = 'f08bda570d51f5046724ac026ac9fb3d1e0a14e5a41273e17a1673f56d3f9341'
EVENTS = '9ed088195090f2503fb0268778dbaf74958276ed7c815b110275757544eac484'
LINE = 'stage0: cannot mount /dev/md1 on /annibale: No such file or directory'


def photo(w):
    c = w['conclusions']
    require((w['schema'], w['batch'], w['slot'], w['profile'], w['original']['sha256']) ==
            ('ace6-private-osview-original-photo-witness-v1', 8, 2, view.PROFILE, PHOTO) and
            w['one_stock_submission']['image_sha256'] == view.IMAGE_PIN and
            LINE in w['photo_pixels']['ordinary_console_launch_and_user_output']['visible_in_order'] and
            yes(c, 'device_project_stage0_reached_and_produced_distinct_normal_stdout',
                'photo_shows_real_root_and_execution_evidence_independent_of_green_label') and
            no(c, 'separate_complete_nonce_matched_run_attestation', 'first_open_return_fd_known', 'auxiliary_mount_succeeded',
               'annibale_sbin_init_or_apple_launchd_started'), 'misstated native stage0 output or auxiliary volume')


def blind_metadata(raw):
    # The authenticated document contains private candidate values. Read only numeric position indices
    # and public flags from the bytes. Never decode the first row, the candidates or an expected code.
    require(sha256(raw).hexdigest() == BLIND, 'different archived blind read')
    keys = (rb'"photo_sha256"\s*:\s*"' + PHOTO.encode() + b'"', rb'"unresolved"\s*:\s*\[\s*4\s*\]',
            rb'"closed_without_expected_bytes"\s*:\s*true', rb'"comparison_with_expected_performed"\s*:\s*false')
    require(all(len(re.findall(key, raw)) == 1 for key in keys) and
            list(map(int, re.findall(rb'"position"\s*:\s*([0-9]+)\b', raw))) == list(range(1, 17)),
            'the fourth character must remain unresolved and the blind read must be independent')


def stock(s, events, raw):
    require((s['batch'], s['slot'], s['image_sha256'], s['original_qualified_slot']) == (8, 2, view.IMAGE_PIN, 'a') and
            yes(s, 'sending_okay', 'booting_okay', 'independently_read_original_raw_response') and no(s, 'physical_userland_proof') and
            (len(raw), s['raw_bytes'], s['raw_sha256']) == (163, 163, RAW) and
            f'{zlib.crc32(raw) & 0xffffffff:08x}' == s['raw_crc32'] == 'cd8529d9' and
            sha256(raw).hexdigest() == RAW and b'FAILED' not in raw.upper() and
            all(len(re.findall(k+rb'[^\n]*OKAY', raw, re.I)) == 1 for k in (b'Sending', b'Booting')),
            'missing single qualified stock acknowledgement')
    require([e['event'] for e in events] == ['qualified', 'one RAM boot submitted', 'boot response',
            'original Android not seen in first observation window', 'continuing read-only recovery', 'operator stopped'] and
            (events[0]['slot'], events[0]['image_sha256']) == ('a', view.IMAGE_PIN) and
            (events[1]['elapsed_seconds'], events[2]['elapsed_seconds']) == (s['sent_at'], s['stock_reply_at']) == (14.362, 14.999) and
            (events[2]['raw_bytes'], events[2]['raw_crc32'], events[2]['raw_save_errno']) == (163, 'cd8529d9', None) and
            yes(events[2], 'acknowledged') and events[4]['extra_reboots'] == 0 and yes(events[-1], 'submitted'),
            'the original operator must have submitted exactly once and stopped')


def recovered(w, late, a, events):
    require((w['batch'], w['batch_slot'], w['stock_raw_bytes'], w['stock_raw_crc32']) == (8, 2, 163, 'cd8529d9') and
            (w['first_read_only_window_seconds'], w['second_read_only_window_seconds']) == (240, 360) and
            (w['first_window_ended_at'], w['both_windows_ended_at']) == (events[3]['elapsed_seconds'], events[-1]['elapsed_seconds']) ==
            (255.019, 615.185) and (w['operator_exit'], w['extra_factory_reboot_commands']) == (1, 0) and
            yes(w, 'one_submission', 'stock_sending_and_booting_okay', 'no_new_boot_id_before_timeout',
                'no_partition_commands', 'repeat_submission_forbidden') and
            no(w, 'original_android_a_recovery_at_deadline', 'registered_factory_seen_at_first_deadline'),
            'original observation windows must retain their genuine timeout')
    require((late['batch'], late['batch_slot'], late['profile'], late['extra_boot_or_reboot_commands'],
             late['elapsed_seconds_since_original_operator_start']) == (8, 2, view.PROFILE, 0, 817.826) and
            late['elapsed_seconds_since_original_operator_start'] > w['both_windows_ended_at'] and
            yes(late, 'registered_authorized_seen', 'bound_completed_original_a_verified', 'new_boot_id_verified',
                'read_only', 'preserved_original_timeout') and
            (a['model'], a['platform'], a['original_android_slot'], a['profile'], a['image_sha256'],
             a['submissions'], a['extra_factory_reboot_commands']) == ('PLQ110', 'sun', 'a', view.PROFILE, view.IMAGE_PIN, 1, 0) and
            yes(a, 'authorized_adb', 'original_bound_device', 'android_boot_completed', 'changed_boot_id_verified',
                'read_only_queries', 'no_partition_commands'), 'missing later independent return to the original Android A')


def previous_recovery(base):
    obs = base/'observations'
    d = gate.claimed_round(obs, view.IMAGE_PIN)
    require(gate.checked_json(gate.batch_slot(obs, 2, batch=8)) ==
            dict(batch=8, slot=2, profile=view.PROFILE, image_sha256=view.IMAGE_PIN, round=d.name), 'different slot two')
    sealed = {name: gate.checked_json(d/name, 16384, pin) for name, pin in PINS.items()}
    # Hash the owner-supplied JPEG without interpreting its identifier or opening any challenge file.
    require(sha256(gate.private_bytes(d/'owner-original.jpg', 1 << 20)).hexdigest() == PHOTO, 'different original photo')
    photo(sealed['photo-witness/receipt.json'])
    blind_metadata(gate.private_bytes(d/'photo-irq/blind-v1.json', 16384))
    data = gate.private_bytes(d/'events.jsonl', 8192)
    require(sha256(data).hexdigest() == EVENTS, 'different observation events')
    events = list(map(json.loads, data.splitlines()))
    stock(sealed['independent-stock.json'], events, gate.private_bytes(d/'stock-fastboot-response.bin', 8192))
    recovered(sealed['observation-windows.json'], sealed[LATE], sealed['post-timeout-original-a.json'], events)
    require(sealed[LATE]['last_read_unix_seconds'] == sealed['boot-id-after.json']['observed_unix_seconds'],
            'late read and recovered boot identity describe different samples')
    view.static(base)
    before, after = gate.boot_change(d)
    require(before == view.previous_recovery(base), 'the same stock Android recovery chain is required')
    return after


def static(base):
    require(base.is_absolute() and base.resolve(strict=True) == base and gate.digest(IMAGE_PIN) and
            IMAGE_PIN not in {m.IMAGE_PIN for m in (*view.bank.PRIOR, view.bank, view)}, 'final image not independently pinned')
    import os_view_package as prior
    import os_proof_package as current
    image, pin = current.verified(base)
    gate.checked_json((base/IMAGE).parent/'static-admission.json', 8192, ADMISSION_PIN)
    require(image == base/IMAGE and image.resolve(strict=True) == image and image.is_file() and
            0 < image.stat().st_size <= 16 << 20 and pin == IMAGE_PIN == gate.sha(image), 'different final package')
    old, new = (gate.checked_json(base/m.REPORT, 32768, m.REPORT_SHA) for m in (prior, current))
    require(all(gate.digest(r.get('grant_commitment')) for r in (old, new)) and old['grant_commitment'] != new['grant_commitment'] and
            old['sha256'] == prior.KERNEL != current.KERNEL == new['sha256'], 'reused native image or blind grant')
    return image, pin


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (8, 3, 3) and gate.digest(pin), 'not the final single-use slot')
    for p in (gate.batch_slot(obs, SLOT, batch=BATCH), obs/('.normal-os-'+pin+'.claimed'), obs/'.normal-os-batch08-closed.json'):
        if os.path.lexists(p):
            raise FileExistsError('last batch slot, final image or batch close already exists')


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('static', 'check', 'boot'))
    parser.add_argument('--out', type=Path)
    a = parser.parse_args()
    if a.action == 'static':
        static(gate.BASE)
        previous_recovery(gate.BASE)
        print('Verified the final package, physical user output, blind read and later original A return.')
    else:
        require(a.out is not None, 'new --out required')
        out = a.out.absolute()
        if a.action == 'check':
            prepared(gate.BASE, out)
            print('Verified the final slot offline. No submission was made.')
        else:
            gate._operate(out, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)
