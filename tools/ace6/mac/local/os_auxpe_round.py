"""Admit the one batch 9 slot 2 PLQ110 RAM boot after its photographed predecessor."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import uuid
import zlib

import os_aux_round as aux
import os_round as gate
from layout import require


BATCH, SLOT, PROFILE = 9, 2, 'osauxpe'
IMAGE = 'os-image-osauxpe/ace6-os-stage0.img'
IMAGE_PIN = 'b2eeb22a8149a6bdec392d14c0b0dcdded7bb205981fab6f5d85ee94cfc61a4e'
KERNEL_PIN = '043c49d25780191e91f50c6cfaa9a87d4f8876b74c002926223c28c3704e31aa'
PRIOR_IMAGE = '434016ffffe2f84394b1e89c3309d3f549c350f948fa73aaf092d723ec009583'
PRIOR_KERNEL = 'edf7b649fcc2f039797a1f99d7b3983af43acd6f165d477dfe3b9416341cc5a8'
PRIOR_MANIFEST = '33f088eaed552ea9cde1d09f47b6784374b52c29e929679667843a72c441b443'
PRIOR_PHOTO = '14d8e8691d0f66ca5eb69df0d50e3dd1b8b3d6bae0f0b279b38b40c312910262'
PRIOR_PANIC = '9cbc4ea86af1ae37a9c2535da32b375f6d0c681b88925b9a50abc3fab7468ad7'
PRIOR_RAW = '531a87163673c8db7e3c106649a5f9a7b85f78d340b472c54c50817526a11b9e'
PRIOR_STOCK = 'd5e6ce60f5325919ff8f7f8548d7a06d6dd501cc8529ae0b4fc4b4aab26d4732'
PRIOR_EVENTS = '11c6542de98906f6d358d4b3119cab712248a8c155bf22c7a692496f654b409f'
PRIOR_RETURN = '28b46868e6ec25e9357276560e0ba7d6367cd6dd2aca3c004241ad132a09e642'
PRIOR_INDEPENDENT = '791c8c65a10bf4a43db720b267c9e1803df5fa198b4cb4360a5e95210ab07d33'
PRIOR_START = '2b4ad4cb07695aedb2c9e73c44891a16cd7a5aca6214333b4000ea942855733b'
PRIOR_EXIT = 'd5c25ad2955959246dd1b38c6a2b47abd6cccb05fa83b4260289826ed8e4435f'


def _sealed(path, limit, pin):
    data = gate.private_bytes(path, limit)
    require(hashlib.sha256(data).hexdigest() == pin, 'modified physical evidence: ' + path.name)
    return data


def _check_pins(image, kernel):
    excluded = {h for _, h in aux.PREVIOUS} | {PRIOR_IMAGE, PRIOR_KERNEL}
    require(all(gate.digest(h) and len(set(h)) > 1 and h not in excluded for h in (image, kernel))
            and image != kernel, 'the distinct osauxpe image and kernel pins are not both set')


def _photo(directory):
    # A photographed panic is evidence for this physical round only.
    data = _sealed(directory / 'owner-panic-original.jpg', 1 << 20, PRIOR_PHOTO)
    require(len(data) == 825521 and data.startswith(b'\xff\xd8\xff') and data.endswith(b'\xff\xd9'),
            'incorrect original owner photograph')


def _prior_panic(base, directory):
    from os_aux_package import KREPORT
    _photo(directory)
    r = gate.checked_json(directory / 'owner-platform-panic.json', 4096, PRIOR_PANIC)
    require((r['schema'], r['profile'], r['batch'], r['slot'], r['image_sha256'], r['kernel_sha256'],
             r['photo'], r['photo_sha256'], r['photo_bytes']) ==
            ('ace6-owner-photo-platform-panic-v1', 'osaux', 9, 1, PRIOR_IMAGE, PRIOR_KERNEL,
             'owner-panic-original.jpg', PRIOR_PHOTO, 825521) and
            (r['panic_message'], r['platform_name'], r['source'], r['panicked_task'], r['pid']) ==
            ('Unable to find driver for this platform', 'qcom,sun-mtp', 'IOPlatformExpert.cpp', 'kernel_task', 0)
            and r['physical_platform_panic_seen'] is True and all(r[k] is False for k in
                ('secondary_disk_mount_reached', 'secondary_init_exec_seen', 'md0_root_proof_from_this_round',
                 'apple_launchd_or_gui_observed')), 'wrong physical panic or unsupported on-device claim')
    # Only the fragment was visible in the photograph. The complete UUID in
    # the interpretation must be the LC_UUID of the actual submitted kernel.
    path = (base / KREPORT).parent / 'mach.plq110.bsd-panel.bin'
    require(path.resolve(strict=True) == path and 32 < path.stat().st_size <= 32 << 20 and
            gate.sha(path) == PRIOR_KERNEL, 'different Mach-O for the owner photograph')
    with path.open('rb') as f:
        magic, cpu, _, kind, count, size, _, _ = struct.unpack('<8I', f.read(32))
        require((magic, cpu, kind) == (0xfeedfacf, 0x0100000c, 2) and 1 <= count <= 256 and
                0 < size <= min(65536, path.stat().st_size - 32), 'unexpected ARM64 kernel header')
        commands = f.read(size)
    off, ids = 0, []
    for _ in range(count):
        require(off + 8 <= len(commands), 'incomplete Mach-O command')
        command, n = struct.unpack_from('<II', commands, off)
        require(8 <= n <= len(commands) - off and n % 8 == 0, 'invalid Mach-O command size')
        if command == 0x1b:
            require(n == 24, 'invalid LC_UUID size')
            ids.append(uuid.UUID(bytes=commands[off + 8:off + 24]))
        off += n
    require(off == size and ids == [uuid.UUID(r['kernel_uuid'])], 'owner panic refers to a different kernel UUID')


def _stock(directory):
    raw = _sealed(directory / 'stock-fastboot-response.bin', 4096, PRIOR_RAW)
    stock = gate.checked_json(directory / 'independent-stock.json', 4096, PRIOR_STOCK)
    events = [json.loads(line) for line in _sealed(directory / 'events.jsonl', 4096, PRIOR_EVENTS).splitlines()]
    require([e['event'] for e in events] == ['qualified', 'one RAM boot submitted', 'boot response',
                                             'original Android A completed new boot'], 'unexpected physical events')
    q, sent, response, back = events
    crc = f'{zlib.crc32(raw) & 0xffffffff:08x}'
    require((q['slot'], q['image_sha256']) == ('a', PRIOR_IMAGE) and
            (stock['batch'], stock['slot'], stock['original_qualified_slot'], stock['image_sha256']) ==
            (9, 1, 'a', PRIOR_IMAGE) and
            all(stock[k] is True for k in ('sending_okay', 'booting_okay', 'independently_read_original_raw_response'))
            and stock['physical_userland_proof'] is False and response['acknowledged'] is True and
            response['raw_save_errno'] is None and len(raw) == stock['raw_bytes'] == response['raw_bytes'] == 163 and
            crc == stock['raw_crc32'] == response['raw_crc32'] == '06e1f1c9' and stock['raw_sha256'] == PRIOR_RAW and
            b'FAILED' not in raw.upper() and all(re.search(w + rb'[^\n]*OKAY', raw, re.I) for w in (b'Sending', b'Booting'))
            and sent['elapsed_seconds'] == stock['sent_at'] and response['elapsed_seconds'] == stock['stock_reply_at'] and
            q['elapsed_seconds'] < sent['elapsed_seconds'] < response['elapsed_seconds'] < back['elapsed_seconds'] and
            back['adb_verified'] is True, 'the prior stock response or Android return differs')
    return back['elapsed_seconds']


def previous_recovery(base):
    """Bind the old package, its hardware submission, original panic photo, and changed Android A boot."""
    obs = aux._private_observations(base)
    previous = aux.previous_recovery(base)
    image, pin = aux.static(base)
    prior = gate.checked_json(image.parent / 'manifest.json', 8192, PRIOR_MANIFEST)
    require(pin == prior['sha256']['image'] == PRIOR_IMAGE and
            prior['sha256']['kernel'] == PRIOR_KERNEL, 'different kernel in the photographed image')
    directory = gate.claimed_round(obs, PRIOR_IMAGE)
    require(gate.checked_json(gate.batch_slot(obs, 1, batch=BATCH), 1024) ==
            dict(batch=9, slot=1, profile='osaux', image_sha256=pin, round=directory.name),
            'prior slot and image claims do not match')
    supervisor = obs / ('mac-os-supervisor-' + directory.name.removeprefix('mac-os-stage0-'))
    start = gate.checked_json(supervisor / 'invocation.json', 2048, PRIOR_START)
    exit_record = gate.checked_json(supervisor / 'operator-exit.json', 1024, PRIOR_EXIT)
    require((start['batch'], start['slot'], start['profile'], start['starts'], start['image_sha256']) ==
            (9, 1, 'osaux', 1, pin) and start['qualified_current_original_a'] is True and
            start['verified_prior_boot_id_match'] is True and exit_record['operator_exit'] == 0 and
            exit_record['one_operator_invocation'] is True, 'no completed single stock operator')
    elapsed = _stock(directory)
    rr = gate.checked_json(directory / 'recovery.json', 2048, PRIOR_RETURN)
    ir = gate.checked_json(directory / 'independent-recovery.json', 4096, PRIOR_INDEPENDENT)
    before, after = gate.boot_change(directory)
    require(before == previous and (rr['batch'], rr['slot'], rr['submissions'], rr['image_sha256']) ==
            (9, 1, 1, pin) and all(rr[k] is True for k in ('acknowledged', 'stock_raw_saved',
            'returned_to_original_android_a', 'no_partition_command')) and rr['physical_stage0_proof'] is False and
            (ir['batch'], ir['batch_slot'], ir['image_sha256'], ir['model'], ir['platform'], ir['original_android_slot'],
             ir['submissions'], ir['extra_factory_reboot_commands'], ir['supervisor_exit']) ==
            (9, 1, pin, 'PLQ110', 'sun', 'a', 1, 0, 0) and ir['elapsed_original_android_a'] == elapsed and
            ir['stock_raw_sha256'] == PRIOR_RAW and ir['initial_adb_reboot_bootloader_commands'] == 1 and
            all(ir[k] is True for k in ('authorized_adb', 'original_bound_device', 'android_boot_completed',
                'changed_boot_id_verified', 'prior_round_boot_chain', 'no_partition_commands', 'no_slot_commands',
                'sending_and_booting_okay', 'physical_root_or_el0_not_inferred_from_recovery')),
            'previous hardware run lacks its independent original Android A return')
    _prior_panic(base, directory)
    return after


def static(base):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    aux._private_observations(base)
    from os_auxpe_package import verified
    image, package_pin = verified(base)
    require(isinstance(image, Path) and image == base / IMAGE and image.resolve(strict=True) == image and
            image.is_file() and 0 < image.stat().st_size <= 16 << 20 and
            gate.sha(image) == package_pin == IMAGE_PIN, 'wrong osauxpe normal RAM image')
    current = gate.checked_json(image.parent / 'manifest.json', 16384)
    old = gate.checked_json((base / aux.IMAGE).parent / 'manifest.json', 8192, PRIOR_MANIFEST)
    require(current['bytes'] == image.stat().st_size and current['sha256']['image'] == IMAGE_PIN and
            current['sha256']['kernel'] == KERNEL_PIN and
            all(current['sha256'][k] == old['sha256'][k] for k in ('apfs', 'aux_apfs')),
            'wrong physical kernel or either RAM volume was replaced')
    return image, IMAGE_PIN


def available(obs, pin):
    require((BATCH, SLOT, gate.MAX_BATCH_SLOTS) == (9, 2, 3), 'slot 2 in batch 9 is required')
    spent = [obs / ('.normal-os-' + pin + '.claimed'), obs / '.normal-os-batch09-closed.json',
             *(gate.batch_slot(obs, i, batch=BATCH) for i in (2, 3))]
    if any(os.path.lexists(p) for p in spent):
        raise FileExistsError('image, remaining slot, or batch is already claimed')


def prepared(base, output):
    _check_pins(IMAGE_PIN, KERNEL_PIN)
    obs = aux._private_observations(base)
    require(output.parent == obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}', output.name) and
            not os.path.lexists(output), 'a new named private observation directory is required')
    available(obs, IMAGE_PIN)
    image, pin = static(base)
    return image, obs, pin, previous_recovery(base)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('prior', 'static', 'check', 'boot'))
    p.add_argument('--out', type=Path)
    args = p.parse_args()
    if args.action == 'prior':
        previous_recovery(gate.BASE)
        print('Verified the prior stock response, photographed kernel panic and original Android A. No USB access.')
    elif args.action == 'static':
        static(gate.BASE)
        print('Verified the fixed osauxpe image, kernel and two RAM volumes. No USB access.')
    else:
        require(args.out is not None, 'a new --out path is required')
        output = args.out.absolute()
        if args.action == 'check':
            prepared(gate.BASE, output)
            print('Verified the fixed package, prior physical round and unused second slot. No USB access.')
        else:
            _check_pins(IMAGE_PIN, KERNEL_PIN)
            gate._operate(output, profile=PROFILE, run=gate.device.cmd, wait=gate.device.until)


if __name__ == '__main__':
    main()
