"""First RAM boot of batch eight. Read the closed physical batch before admitting the fixed package."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import zlib

import os_owner_round as owner
import os_owner_package as owner_package
import os_progress
import os_round as gate
from layout import require

BATCH, SLOT, PROFILE = 8, 1, 'osbank'
IMAGE = 'os-image-osbank/ace6-os-stage0.img'
IMAGE_PIN = 'eeb514944484fe528b03b427eea4fdd5c9c9be3cd80c693b590d083af9ce9a0e'
CLOSED = '9951feadb42b6154b55fac167f6ed7d818f169377382924751384e05cfc665ef'
PRIOR = (owner.previous.previous, owner.previous, owner)
COMMON = ('events.jsonl', 'independent-stock.json', 'stock-fastboot-response.bin',
          'boot-id-before.json', 'boot-id-after.json')
EXTRA = (('observation-windows.json', 'independent-late-recovery.json', 'post-timeout-original-a.json',
          'owner-screen-irq-first.json', 'owner-screen-irq-followup.json'),
         ('independent-recovery.json', 'recovery.json', 'owner-screen-gic-owners.json'),
         ('independent-recovery.json', 'recovery.json', 'owner-screen-spi-banks.json'))


def yes(r, *keys):
    return all(r.get(k) is True for k in keys)


def no(r, *keys):
    return all(r.get(k) is False for k in keys)


def closed_batch(r):
    require((r.get('schema'), r.get('batch'), r.get('submissions')) ==
            ('ace6-normal-os-closed-batch-v1', 7, 3) and
            all(type(r.get(k)) is int and r[k] == 0 for k in ('extra_reboots', 'flash_commands', 'slot_change_commands')) and
            yes(r, 'closed', 'no_partition_commands', 'original_android_a_after_each', 'continuous_changed_boot_ids',
                'closed_after_all_independent_receipts') and no(r, 'bsd_root_or_userland_proven'),
            'batch seven lacks a complete physical close and recovery')
    rows = r.get('slots')
    require(type(rows) is list and len(rows) == len(PRIOR) and
            all((row.get('slot'), row.get('profile'), row.get('image_sha256')) == (i, mod.PROFILE, mod.IMAGE_PIN) and
                yes(row, 'one_real_submission') and no(row, 'physical_root_or_el0')
                for i, (row, mod) in enumerate(zip(rows, PRIOR), 1)), 'three distinct physical attempts required')
    first, second, third = rows
    require(first.get('owner_label') == 'IRQ RETURN' and first.get('followup_chars') == 17 and
            yes(first, 'first_read_16_chars_final_position_differed', 'initial_first_15_and_last_separate_char_agree') and
            no(first, 'followup_full_literal_exact', 'complete_nonce_confirmation'), 'misstated first screen reading')
    require((second.get('owner_label_as_read'), second.get('unique_linked_label')) == ('GIC OWMERS', 'GIC OWNERS') and
            yes(second, 'complete_nonce_confirmation') and no(second, 'gic_ownership_checks_completed'),
            'misstated second screen reading')
    third_fields = ('slot', 'profile', 'image_sha256', 'one_real_submission', 'stock_raw_bytes', 'stock_crc32',
                    'sent_seconds', 'ack_seconds', 'recovery_method', 'original_android_a_s', 'receipt_sha256',
                    'owner_label_as_read', 'unique_linked_label', 'complete_nonce_confirmation', 'physical_root_or_el0',
                    'four_native_device_mappings', 'local_checks_passed', 'spi_scan_about_to_start', 'spi_scan_completed',
                    'espi_scan_seen')
    require(set(third) == set(third_fields) and
            (third.get('owner_label_as_read'), third.get('unique_linked_label')) == ('SPI BAMKS', 'SPI BANKS') and
            yes(third, 'complete_nonce_confirmation', 'four_native_device_mappings', 'local_checks_passed',
                'spi_scan_about_to_start') and no(third, 'spi_scan_completed', 'espi_scan_seen'),
            'last screen proves only arrival at the SPI scan')
    return rows


def screen(r, expected):
    controls = ('nonce_complete_match', 'native_mapping_of_four_device_subranges_confirmed',
                'rd_and_local_mask_checks_passed', 'spi_scan_about_to_start')
    unproven = ('spi_scan_completed', 'espi_scan_observed', 'root_or_el0_proven')
    fields = ('schema', 'provenance', 'profile', 'batch', 'slot', 'image_sha256', 'owner_verbatim', 'label_as_reported',
              'display_label', 'label_correction', *controls, *unproven)
    text = r.get('owner_verbatim')
    match = re.fullmatch(r'([0-9a-fA-F]{16}) (SPI BAMKS)', text) if isinstance(text, str) and len(text) < 64 else None
    require(set(r) == set(fields) and isinstance(expected, str) and re.fullmatch(r'[0-9a-f]{16}', expected)
            and match and match[1].lower() == expected and match[2] == r.get('label_as_reported') and
            (r.get('schema'), r.get('provenance'), r.get('profile'), r.get('batch'), r.get('slot'), r.get('image_sha256')) ==
            ('ace6-normal-os-owner-readout-v1', 'owner transcribed the current phone screen', owner.PROFILE, 7, 3, owner.IMAGE_PIN) and
            r.get('display_label') == 'SPI BANKS' and
            r.get('label_correction') == 'one transcribed letter M in place of N; unique actual compiled label' and
            yes(r, *controls) and no(r, *unproven), 'last physical screen or its evidentiary limits do not match')


def closed_receipts(obs, row):
    i, pin = row['slot'], row['image_sha256']
    d = gate.claimed_round(obs, pin)
    slot = gate.batch_slot(obs, i, batch=7)
    image_claim = obs/('.normal-os-'+pin+'.claimed')
    require(gate.checked_json(slot) == dict(batch=7, slot=i, profile=row['profile'], image_sha256=pin, round=d.name),
            'archived slot and image claim disagree')
    expected = {p.relative_to(obs).as_posix(): p for p in
                (slot, image_claim, *(d/n for n in COMMON + EXTRA[i-1]))}
    seals = row.get('receipt_sha256')
    require(isinstance(seals, dict) and set(seals) == set(expected), 'missing or unexpected closed-batch physical receipt')
    for name, path in expected.items():
        require(sha256(gate.private_bytes(path, 16384)).hexdigest() == seals[name], 'archived receipt changed')
    raw = gate.private_bytes(d/'stock-fastboot-response.bin', 8192)
    s = gate.checked_json(d/'independent-stock.json')
    crc = f'{zlib.crc32(raw) & 0xffffffff:08x}'
    require((s.get('batch'), s.get('slot'), s.get('image_sha256'), s.get('original_qualified_slot')) == (7, i, pin, 'a') and
            s.get('raw_sha256') == sha256(raw).hexdigest() and len(raw) == s.get('raw_bytes') == row.get('stock_raw_bytes') and
            crc == s.get('raw_crc32') == row.get('stock_crc32') and yes(s, 'sending_okay', 'booting_okay') and
            yes(s, 'bytes_match_two_recorders' if i == 1 else 'independently_read_original_raw_response') and
            no(s, 'physical_userland_proof') and b'FAILED' not in raw.upper() and
            all(len(re.findall(k+rb'[^\n]*OKAY', raw, re.I)) == 1 for k in (b'Sending', b'Booting')),
            'raw stock RAM response must match its independent recorder')
    return d


def recovery_chain(rounds):
    require(len(rounds) == 3, 'exactly three prior physical rounds required')
    last_time = None
    last_after = None
    distinct = set()
    for d in rounds:
        before, after = gate.boot_change(d)
        tb = gate.checked_json(d/'boot-id-before.json')['observed_unix_seconds']
        ta = gate.checked_json(d/'boot-id-after.json')['observed_unix_seconds']
        require((last_after is None or (last_after == before and last_time <= tb)) and
                after != before and after not in distinct, 'discontinuous or repeated Android boot history')
        distinct.update((before, after))
        last_after, last_time = after, ta
    return last_after


def original_a(r, op, row):
    require((r.get('batch'), r.get('batch_slot'), r.get('model'), r.get('platform'), r.get('original_android_slot'),
             r.get('image_sha256'), r.get('submissions'), r.get('extra_factory_reboot_commands'), r.get('supervisor_exit')) ==
            (7, 3, 'PLQ110', 'sun', 'a', owner.IMAGE_PIN, 1, 0, 0) and
            (r.get('stock_raw_bytes'), r.get('stock_raw_crc32'), r.get('elapsed_original_android_a')) ==
            (row['stock_raw_bytes'], row['stock_crc32'], row['original_android_a_s']) and
            yes(r, 'authorized_adb', 'original_bound_device', 'android_boot_completed', 'changed_boot_id_verified',
                'prior_round_boot_chain', 'no_partition_commands', 'physical_root_or_el0_not_inferred_from_recovery') and
            (op.get('batch'), op.get('slot'), op.get('image_sha256'), op.get('submissions')) == (7, 3, owner.IMAGE_PIN, 1) and
            yes(op, 'acknowledged', 'stock_raw_saved', 'returned_to_original_android_a', 'no_partition_command') and
            no(op, 'physical_stage0_proof'), 'independent and operator original A recoveries are required')


def previous_recovery(base):
    """The boot-ID digest is returned only for the existing same-device identity gate."""
    obs = base/'observations'
    rows = closed_batch(gate.checked_json(obs/'.normal-os-batch07-closed.json', 32768, CLOSED))
    rounds = [closed_receipts(obs, row) for row in rows]
    recovered = owner.previous_recovery(base)  # Verifies the first two screens and the earlier batches.
    owner.static(base)
    after = recovery_chain(rounds)
    d = rounds[2]
    require(gate.boot_change(d)[0] == recovered, 'last physical round did not start from recovered original A')
    original_a(gate.checked_json(d/'independent-recovery.json'), gate.checked_json(d/'recovery.json'), rows[2])
    profile = os_progress.checked_pair(os_progress.OWNER_PIN)[0]
    require(profile['kernel_sha256'] == owner_package.KERNEL, 'unexpected previously deployed kernel')
    screen(gate.checked_json(d/'owner-screen-spi-banks.json'), profile['public_run_id'])
    return after


def static(base):
    require(isinstance(base, Path) and base.is_absolute() and base.resolve(strict=True) == base, 'canonical workspace required')
    require(gate.digest(IMAGE_PIN) and IMAGE_PIN not in ({m.IMAGE_PIN for m in PRIOR} | {owner_package.KERNEL, gate.TRACE_PIN,
            owner.previous.previous.entry.IMAGE_PIN, owner.previous.previous.entry.large.IMAGE_PIN}), 'new container is not pinned')
    from os_bank_package import verified
    image, pin = verified(base)
    require(image == base/IMAGE and image.resolve(strict=True) == image and image.is_file() and
            0 < image.stat().st_size <= 16 << 20 and pin == IMAGE_PIN and gate.sha(image) == pin,
            'different independently reviewed bank package')
    return image, pin


def available(obs, pin):
    require(gate.digest(pin) and (BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (8, 1, 3), 'invalid first batch-eight slot')
    for p in (obs/('.normal-os-'+pin+'.claimed'), obs/'.normal-os-batch08-closed.json',
              *(gate.batch_slot(obs, i, batch=BATCH) for i in (1, 2, 3))):
        if os.path.lexists(p):
            raise FileExistsError('new image or batch already spent')


def prepared(base, output):
    obs = base/'observations'
    require(base.is_absolute() and base.resolve(strict=True) == base and obs.resolve(strict=True) == obs and
            obs.is_dir() and stat.S_IMODE(obs.stat().st_mode) == 0o700 and obs.stat().st_uid == os.getuid(),
            'nonprivate observation root')
    require(output.parent == obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}', output.name) and
            not os.path.lexists(output), 'a new private output directory is required')
    image, pin = static(base)
    available(obs, pin)
    return image, obs, pin, previous_recovery(base)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('static', 'check', 'boot'))
    p.add_argument('--out', type=Path)
    a = p.parse_args()
    if a.action == 'static':
        static(gate.BASE)
        previous_recovery(gate.BASE)
        print('Verified the fixed package, three physical screen records and original Android A recoveries.')
        return
    require(a.out is not None, 'a new --out is required')
    out = a.out.absolute()
    if a.action == 'check':
        prepared(gate.BASE, out)
        print('Verified the first batch-eight slot without a device command.')
        return
    gate._operate(out, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
