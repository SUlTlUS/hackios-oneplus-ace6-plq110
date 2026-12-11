"""Staged preflight, RAM verification, boot_b flash/activation, and rollback for PLQ110."""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

import device
from layout import ACE, require

ROOT = Path(__file__).resolve().parents[4]

OUT = ROOT / ACE
AVB = ROOT / 'hackios-xnu-kernel/prebuilt/avb/avbtool.py'
PARTITION_BYTES = 96 << 20
LOADER_CMDLINE = b'plq110.xnuloader=1\0'
TOOL_DIR = OUT / 'mac-tools/platform-tools'
REQUIRED_BACKUPS = (
    'boot_a.img',
    'boot_b.img',
    'vbmeta_b.img',
    'lun0-gpt-head.bin',
    'lun4-gpt-head.bin',
)


def default_backup_dir() -> Path:
    env_dir = os.environ.get('ACE6_BACKUP_DIR') or os.environ.get('BACKUP_DIR')
    return Path(env_dir).expanduser() if env_dir else (ROOT / 'ace6-backup')


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def verify_backups(backup_dir: Path | None = None) -> tuple[Path, dict]:
    folder = (backup_dir or default_backup_dir()).resolve()
    require(folder.is_dir(),
            f'rollback backup directory not found: {folder} (pass --backup-dir or set ACE6_BACKUP_DIR)')
    mf = folder / 'manifest.json'
    if mf.is_file():
        records = json.loads(mf.read_bytes()).get('files', {})
        require(set(REQUIRED_BACKUPS) <= set(records.keys()),
                f'required rollback files missing from {mf}')
        for name in REQUIRED_BACKUPS:
            p = folder / name
            item = records[name]
            require(p.is_file() and not p.is_symlink() and
                    p.stat().st_size == item['bytes'] and sha256_file(p) == item['sha256'],
                    f'rollback backup integrity mismatch: {name}')
        return folder, records

    records = {}
    for name in REQUIRED_BACKUPS:
        p = folder / name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size > 0,
                f'missing or empty rollback backup file: {p}')
        records[name] = {'bytes': p.stat().st_size, 'sha256': sha256_file(p)}
    return folder, records


def is_loader_header(path: Path) -> dict:
    with path.open('rb') as f:
        head = f.read(4096 + 4)
    require(len(head) >= 4096 + 3 and head[:8] == b'ANDROID!', 'missing ANDROID! magic')
    ksize, rsize, _, hsize = struct.unpack_from('<4I', head, 8)
    version = struct.unpack_from('<I', head, 40)[0]
    require(version == 4 and rsize == 0 and hsize == 1584, 'expected Android boot header v4')
    require((4 << 20) <= ksize < (64 << 20), 'unexpected loader kernel size')
    require(head[44:44 + len(LOADER_CMDLINE)] == LOADER_CMDLINE, 'missing plq110.xnuloader=1 cmdline')
    require(head[4096:4099] == b'\x1f\x8b\x08', 'kernel payload at 4096 is not gzip')
    return {'kernel_size': ksize, 'header_version': version, 'cmdline': 'plq110.xnuloader=1'}


def preflight_boot_image(image: Path, backup_dir: Path | None = None) -> dict:
    image = image.resolve(strict=True)
    require(image.is_file() and not image.is_symlink(), 'boot image must be a regular file')
    require(image.stat().st_size == PARTITION_BYTES,
            f'boot image must be exactly {PARTITION_BYTES} bytes (got {image.stat().st_size})')
    hdr = is_loader_header(image)
    backup_root, records = verify_backups(backup_dir)
    # Negative control: stock boot_a.img and boot_b.img must NOT look like xnuloader
    for stock_name in ('boot_a.img', 'boot_b.img'):
        try:
            is_loader_header(backup_root / stock_name)
        except ValueError:
            pass
        else:
            raise ValueError(f'negative control failed: {stock_name} matched loader detector')
    with image.open('rb') as f:
        f.seek(-64, os.SEEK_END)
        require(f.read(4) == b'AVBf', 'missing AVBf footer in 96 MiB boot image')
    # avbtool verify_image expects <partition_name>.img == boot.img in its directory
    if image.name == 'boot.img':
        res = subprocess.run([sys.executable, '-I', str(AVB), 'verify_image', '--image', str(image)],
                             capture_output=True, text=True, check=False)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'boot.img'
            try:
                os.link(image, target)
            except OSError:
                shutil.copyfile(image, target)
            res = subprocess.run([sys.executable, '-I', str(AVB), 'verify_image', '--image', str(target)],
                                 capture_output=True, text=True, check=False)
    require(res.returncode == 0, f'avbtool verify_image failed: {res.stderr.strip() or res.stdout.strip()}')
    return {
        'ok': True,
        'image': str(image),
        'bytes': PARTITION_BYTES,
        'sha256': sha256_file(image),
        'backup_dir': str(backup_root),
        'rollback_boot_b_sha256': records['boot_b.img']['sha256'],
        'avb_hash_verified': True,
        **hdr,
    }


def setup_env(serial: str | None = None) -> dict:
    if os.name != 'nt':
        os.umask(0o077)
    if TOOL_DIR.is_dir():
        os.environ['PATH'] = str(TOOL_DIR) + os.pathsep + os.environ.get('PATH', '')
    target = (serial or os.environ.get('ANDROID_SERIAL') or '').strip() or None
    return {'serial': target}


def find_factory_serial(binding):
    rc, raw = device.cmd(['fastboot', 'devices'], 4)
    exp = binding.get('serial') or binding.get('serial_sha256') if isinstance(binding, dict) else None
    return device.identifier(raw, 'fastboot', exp) if rc == 0 else None


def find_adb_serial(binding):
    rc, raw = device.cmd(['adb', 'devices'], 4)
    exp = binding.get('serial') or binding.get('serial_sha256') if isinstance(binding, dict) else None
    return device.identifier(raw, 'adb', exp) if rc == 0 else None


def find_xnuloader() -> str | None:
    rc, raw = device.cmd(['fastboot', 'devices'], 4)
    if rc != 0:
        return None
    for row in raw.splitlines():
        cols = row.split()
        if len(cols) == 2 and cols[0] == b'xnuloader' and cols[1] == b'fastboot':
            return 'xnuloader'
    return None


def make_obs_dir(prefix: str) -> Path:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    obs = OUT / 'observations' / f'{prefix}-{stamp}'
    obs.mkdir(parents=True, mode=0o700, exist_ok=True)
    return obs


def log_event(obs: Path, started: float, name: str, **fields):
    entry = {'seconds': round(time.monotonic() - started, 3), 'event': name, **fields}
    with (obs / 'events.jsonl').open('a', encoding='utf-8') as f:
        f.write(json.dumps(entry) + '\n')
        f.flush()
    print(json.dumps(entry), flush=True)


def capture_loader_log(x: str, out_file: Path, obs: Path, started: float):
    rc_log, out_log = device.cmd(['fastboot', '-s', x, 'oem', 'log'], 8)
    log_event(obs, started, 'oem_log', rc=rc_log, output=out_log.decode(errors='replace').strip())
    if rc_log == 0:
        rc_stg, out_stg = device.cmd(['fastboot', '-s', x, 'get_staged', str(out_file)], 15)
        log_event(obs, started, 'get_staged_log', rc=rc_stg,
                  bytes=out_file.stat().st_size if out_file.is_file() else 0,
                  output=out_stg.decode(errors='replace').strip())


def wait_xnuloader_or_factory(binding, timeout_s: int = 60):
    end = time.monotonic() + timeout_s
    start = time.monotonic()
    while time.monotonic() < end:
        x = find_xnuloader()
        if x:
            return ('xnuloader', x)
        if time.monotonic() - start > 12:
            f = find_factory_serial(binding)
            if f:
                return ('factory', f)
            a = find_adb_serial(binding)
            if a:
                return ('android', a)
        time.sleep(0.3)
    return ('no_fallback', '')


def ram_verify(ram_image: Path, expected_sha: str, serial: str | None = None):
    binding = setup_env(serial)
    ram_image = ram_image.resolve(strict=True)
    actual_sha = sha256_file(ram_image)
    require(actual_sha == expected_sha, f'RAM image SHA-256 mismatch: {actual_sha}')
    is_loader_header(ram_image)
    serial, old_boot = device.identity(binding)
    obs = make_obs_dir('slot-b-ram-verify')
    started = time.monotonic()
    log_event(obs, started, 'verified_android_a', sha256=actual_sha)
    try:
        rc, _ = device.cmd(['adb', '-s', serial, 'reboot', 'bootloader'], 6)
        require(rc == 0, 'adb reboot bootloader failed')
        f = device.until(lambda: find_factory_serial(binding), 40)
        for k, want in (('product', 'sun'), ('unlocked', 'yes'), ('is-userspace', 'no'), ('current-slot', 'a')):
            require(device.value(device.cmd, f, k) == want, f'unexpected fastboot {k}')
        log_event(obs, started, 'submitting_ram_boot')
        rc, out = device.cmd(['fastboot', '-s', f, 'boot', str(ram_image)], 30)
        require(rc == 0 and b'FAILED' not in out.upper(), 'fastboot boot failed')
        log_event(obs, started, 'ram_boot_acknowledged')
        x = device.until(find_xnuloader, 35)
        rc_rec, out_rec = device.cmd(['fastboot', '-s', x, 'oem', 'recovery'], 6)
        log_event(obs, started, 'xnuloader_oem_recovery', rc=rc_rec, output=out_rec.decode(errors='replace').strip())
        rc, slotinfo = device.cmd(['fastboot', '-s', x, 'oem', 'slotinfo'], 6)
        text = slotinfo.decode(errors='replace')
        log_event(obs, started, 'xnuloader_slotinfo', rc=rc, output=text.strip())
        capture_loader_log(x, obs / 'loader.log', obs, started)
        require(rc == 0 and
                (('loader=-' in text and 'android=-' in text) or
                 ('loader=b' in text and 'android=a' in text)) and
                'parts=7' in text and 'lun=1' in text,
                f'unexpected oem slotinfo: {text}')
        rc_r, _ = device.cmd(['fastboot', '-s', x, 'reboot'], 6)
        log_event(obs, started, 'requested_android_a_reboot', rc=rc_r)
    finally:
        x_rem = find_xnuloader()
        if x_rem:
            device.cmd(['fastboot', '-s', x_rem, 'reboot'], 6)
        def restored():
            s, b = device.identity(binding)
            return s.upper() == serial.upper() and b != old_boot
        device.until(restored, 130)
        log_event(obs, started, 'android_a_restored')
    print(json.dumps({'ok': True, 'observations': str(obs)}, indent=2))


def flash_boot_b_ok(rc: int, out: bytes) -> bool:
    return (rc == 0 and
            re.search(rb"Sending 'boot_b'[^\r\n]*OKAY", out) is not None and
            re.search(rb"Writing 'boot_b'[^\r\n]*OKAY", out) is not None)


def flash_activate(boot_image: Path, expected_sha: str, confirmed: bool, verify_roundtrip: bool = False,
                   backup_dir: Path | None = None, serial: str | None = None):
    require(confirmed, 'refusing to flash boot_b without --confirm-flash-boot-b')
    info = preflight_boot_image(boot_image, backup_dir=backup_dir)
    require(info['sha256'] == expected_sha, f'boot image SHA-256 mismatch: {info["sha256"]}')
    binding = setup_env(serial)
    obs = make_obs_dir('slot-b-activate')
    started = time.monotonic()
    log_event(obs, started, 'preflight_passed', **info)

    f = find_factory_serial(binding)
    if f:
        serial = f
        old_boot = None
    else:
        serial, old_boot = device.identity(binding)
        rc, _ = device.cmd(['adb', '-s', serial, 'reboot', 'bootloader'], 6)
        require(rc == 0, 'adb reboot bootloader failed')
        f = device.until(lambda: find_factory_serial(binding), 40)
    for k, want in (('product', 'sun'), ('unlocked', 'yes'), ('is-userspace', 'no'),
                    ('current-slot', 'a'), ('slot-successful:a', 'yes'), ('slot-unbootable:a', 'no')):
        require(device.value(device.cmd, f, k) == want, f'fastboot precheck failed for {k}')
    rc_s, snap_raw = device.cmd(['fastboot', '-s', f, 'getvar', 'snapshot-update-status'], 4)
    if rc_s == 0 and b'snapshot-update-status:' in snap_raw:
        m = re.search(rb'snapshot-update-status:\s*([^\s]+)', snap_raw)
        require(not m or m.group(1) == b'none', 'active snapshot update; refusing flash')

    rc, out = device.cmd(['fastboot', '-s', f, 'flash', 'boot_b', str(boot_image)], 45)
    log_event(obs, started, 'flash_boot_b', rc=rc, output=out.decode(errors='replace').strip())
    require(flash_boot_b_ok(rc, out), 'flash boot_b failed')

    rc, out = device.cmd(['fastboot', '-s', f, 'set_active', 'b'], 10)
    log_event(obs, started, 'set_active_b', rc=rc, output=out.decode(errors='replace').strip())
    require(rc == 0 and b'OKAY' in out, 'set_active b failed')
    for k, want in (('current-slot', 'b'), ('slot-unbootable:b', 'no'), ('slot-retry-count:b', '7')):
        require(device.value(device.cmd, f, k) == want, f'post-set_active check failed for {k}')

    rc, out = device.cmd(['fastboot', '-s', f, 'reboot'], 10)
    log_event(obs, started, 'reboot_into_b', rc=rc)
    require(rc == 0, 'fastboot reboot failed')

    kind, dev_id = wait_xnuloader_or_factory(binding, 60)
    if kind == 'factory':
        vars_dump = {k: device.cmd(['fastboot', '-s', dev_id, 'getvar', k], 4)[1].decode(errors='replace').strip()
                     for k in ('current-slot', 'slot-unbootable:b', 'slot-retry-count:b', 'slot-unbootable:a')}
        log_event(obs, started, 'returned_to_factory_fastboot', **vars_dump)
        raise ValueError('device fell back to stock fastboot instead of booting xnuloader on slot B')
    if kind == 'android':
        rc_s, slot_raw = device.cmd(['adb', '-s', dev_id, 'shell', 'getprop', 'ro.boot.slot_suffix'], 5)
        log_event(obs, started, 'returned_to_android', rc=rc_s,
                  slot_suffix=slot_raw.decode(errors='replace').strip())
        raise ValueError('device booted back into Android instead of staying on slot B')
    if kind == 'no_fallback':
        note = ('no device enumerated within 60 seconds; B-slot boot and USB status are unknown; '
                'inspect the screen and verify recovery to Android A')
        log_event(obs, started, 'b_slot_cold_boot_unverified', waited_s=60, note=note)
        raise ValueError(f'{note}; observations: {obs}')

    x = dev_id
    rc_rec, out_rec = device.cmd(['fastboot', '-s', x, 'oem', 'recovery'], 6)
    log_event(obs, started, 'b_slot_oem_recovery', rc=rc_rec, output=out_rec.decode(errors='replace').strip())
    rc, slotinfo = device.cmd(['fastboot', '-s', x, 'oem', 'slotinfo'], 6)
    text = slotinfo.decode(errors='replace')
    log_event(obs, started, 'b_slot_xnuloader_verified', rc=rc, output=text.strip())
    capture_loader_log(x, obs / 'slot-b-boot-loader.log', obs, started)
    require(rc == 0 and 'loader=b' in text and 'android=a' in text and 'parts=7' in text and 'lun=2' in text,
            f'unexpected B-slot slotinfo: {text}')

    if verify_roundtrip:
        rc_a, out_a = device.cmd(['fastboot', '-s', x, 'oem', 'android'], 15)
        log_event(obs, started, 'oem_android_b_to_a', rc=rc_a, output=out_a.decode(errors='replace').strip())
        require(rc_a == 0 and b'OKAY' in out_a, 'oem android from slot B failed')
        def restored_a():
            s, b = device.identity(binding)
            return s.upper() == serial.upper() and (old_boot is None or b != old_boot)
        device.until(restored_a, 130)
        log_event(obs, started, 'roundtrip_android_a_verified')

        rc, _ = device.cmd(['adb', '-s', serial, 'reboot', 'bootloader'], 6)
        require(rc == 0, 'adb reboot bootloader for B reactivation failed')
        f = device.until(lambda: find_factory_serial(binding), 40)
        rc, out = device.cmd(['fastboot', '-s', f, 'set_active', 'b'], 10)
        log_event(obs, started, 'reactivate_set_active_b', rc=rc, output=out.decode(errors='replace').strip())
        require(rc == 0 and b'OKAY' in out, 'reactivate set_active b failed')
        for k, want in (('current-slot', 'b'), ('slot-unbootable:b', 'no'), ('slot-retry-count:b', '7')):
            require(device.value(device.cmd, f, k) == want, f'reactivate check failed for {k}')
        rc, _ = device.cmd(['fastboot', '-s', f, 'reboot'], 10)
        log_event(obs, started, 'reactivate_reboot_into_b', rc=rc)
        require(rc == 0, 'reactivate reboot failed')
        kind2, dev2 = wait_xnuloader_or_factory(binding, 50)
        log_event(obs, started, 'reactivated_b_enumerated', mode=kind2)
        require(kind2 == 'xnuloader', 'device fell back to stock fastboot on B reactivation')
        # Do NOT send oem recovery: let the persistent 5s countdown / menu proceed naturally into iOS 26
        time.sleep(10)
        x_now = find_xnuloader()
        if x_now:
            rc_res, out_res = device.cmd(['fastboot', '-s', x_now, 'getvar', 'result'], 4)
            log_event(obs, started, 'post_menu_status', rc=rc_res,
                      result=out_res.decode(errors='replace').strip())
        else:
            log_event(obs, started, 'post_menu_status', note='xnuloader handed off / menu active')

    print(json.dumps({'ok': True, 'observations': str(obs), 'slotinfo': text.strip()}, indent=2))


def rollback(restore_stock_boot_b: bool, backup_dir: Path | None = None, serial: str | None = None):
    binding = setup_env(serial)
    backup_root, records = verify_backups(backup_dir) if restore_stock_boot_b else (None, {})
    obs = make_obs_dir('slot-b-rollback')
    started = time.monotonic()

    f = find_factory_serial(binding)
    if not f:
        x = find_xnuloader()
        if x:
            rc, out = device.cmd(['fastboot', '-s', x, 'oem', 'android'], 15)
            log_event(obs, started, 'xnuloader_oem_android', rc=rc, output=out.decode(errors='replace').strip())
            require(rc == 0 and b'OKAY' in out, 'xnuloader oem android failed')
            device.until(lambda: device.identity(binding), 130)
            log_event(obs, started, 'android_a_restored', serial_verified=True)
            if not restore_stock_boot_b:
                print(json.dumps({'ok': True, 'observations': str(obs)}, indent=2))
                return
            dev_serial, _ = device.identity(binding)
            device.cmd(['adb', '-s', dev_serial, 'reboot', 'bootloader'], 6)
            f = device.until(lambda: find_factory_serial(binding), 40)
        else:
            dev_serial, _ = device.identity(binding)
            device.cmd(['adb', '-s', dev_serial, 'reboot', 'bootloader'], 6)
            f = device.until(lambda: find_factory_serial(binding), 40)

    require(device.value(device.cmd, f, 'product') == 'sun' and
            device.value(device.cmd, f, 'unlocked') == 'yes' and
            device.value(device.cmd, f, 'is-userspace') == 'no', 'not stock factory fastboot')
    if restore_stock_boot_b:
        stock_b = backup_root / 'boot_b.img'
        require(sha256_file(stock_b) == records['boot_b.img']['sha256'], 'stock boot_b backup mismatch')
        rc, out = device.cmd(['fastboot', '-s', f, 'flash', 'boot_b', str(stock_b)], 45)
        log_event(obs, started, 'restored_stock_boot_b', rc=rc, output=out.decode(errors='replace').strip())
        require(flash_boot_b_ok(rc, out), 'restore stock boot_b failed')

    rc, out = device.cmd(['fastboot', '-s', f, 'set_active', 'a'], 10)
    log_event(obs, started, 'set_active_a', rc=rc, output=out.decode(errors='replace').strip())
    require(rc == 0 and b'OKAY' in out and device.value(device.cmd, f, 'current-slot') == 'a',
            'set_active a failed')
    rc, _ = device.cmd(['fastboot', '-s', f, 'reboot'], 10)
    log_event(obs, started, 'reboot_to_android_a', rc=rc)
    device.until(lambda: device.identity(binding), 130)
    log_event(obs, started, 'android_a_restored', serial_verified=True)
    print(json.dumps({'ok': True, 'observations': str(obs)}, indent=2))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    pf = sub.add_parser('preflight')
    pf.add_argument('--image', type=Path, required=True)
    pf.add_argument('--backup-dir', type=Path, default=None,
                    help='Directory containing stock PLQ110 rollback backups (default: ACE6_BACKUP_DIR or ./ace6-backup)')
    rv = sub.add_parser('ram-verify')
    rv.add_argument('--ram-image', type=Path, required=True)
    rv.add_argument('--sha256', required=True)
    rv.add_argument('--serial', default=None, help='Target device serial (default: ANDROID_SERIAL or sole attached PLQ110)')
    fa = sub.add_parser('flash-activate')
    fa.add_argument('--boot-image', type=Path, required=True)
    fa.add_argument('--sha256', required=True)
    fa.add_argument('--confirm-flash-boot-b', action='store_true')
    fa.add_argument('--verify-roundtrip', action='store_true')
    fa.add_argument('--backup-dir', type=Path, default=None,
                    help='Directory containing stock PLQ110 rollback backups (default: ACE6_BACKUP_DIR or ./ace6-backup)')
    fa.add_argument('--serial', default=None, help='Target device serial (default: ANDROID_SERIAL or sole attached PLQ110)')
    rb = sub.add_parser('rollback')
    rb.add_argument('--restore-stock-boot-b', action='store_true')
    rb.add_argument('--backup-dir', type=Path, default=None,
                    help='Directory containing stock PLQ110 rollback backups (default: ACE6_BACKUP_DIR or ./ace6-backup)')
    rb.add_argument('--serial', default=None, help='Target device serial (default: ANDROID_SERIAL or sole attached PLQ110)')
    args = p.parse_args()
    if args.cmd == 'preflight':
        print(json.dumps(preflight_boot_image(args.image, backup_dir=args.backup_dir), indent=2))
    elif args.cmd == 'ram-verify':
        ram_verify(args.ram_image, args.sha256, serial=args.serial)
    elif args.cmd == 'flash-activate':
        flash_activate(args.boot_image, args.sha256, args.confirm_flash_boot_b,
                       args.verify_roundtrip, backup_dir=args.backup_dir, serial=args.serial)
    elif args.cmd == 'rollback':
        rollback(args.restore_stock_boot_b, backup_dir=args.backup_dir, serial=args.serial)


if __name__ == '__main__':
    main()
