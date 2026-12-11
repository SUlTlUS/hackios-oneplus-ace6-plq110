"""Admit one PLQ110 live-log RAM boot and save snapshots before returning to Android."""
import argparse
from dataclasses import dataclass, replace
from pathlib import Path
import os
import re

import os_ios16_round as prior
import os_live_usb as live
import os_round as gate
from layout import require

PROFILE = live.TAG
SERIAL, PRODUCT = 'PLQ110LIVE', 'plq110-live'
MAX_LOG_BYTES = 1280 << 10


@dataclass(frozen=True)
class Candidate:
    image: str
    kernel: str
    admission: str
    review: str


CANDIDATES = {
    'osios17': Candidate(
        live.FIRST_IMAGE_SHA,
        'b6e5f0673fd0abfbfcc98b4a996b36f66315277fc6dba48b48566c4551d3903a',
        '3aafbff4f63a71b6c6f3522497674598c18f3e9fb5757aefc9a30bb915dacfaa',
        'mac-build/rooted-cp20-lMF82VCj/os-live-usb-3ew1ibrs',
    ),
    'osios18': Candidate(
        '2b4b386584bbc2cd7333aff8fff22e9a889a7f893164293012452ba824ce17a1',
        '2716cf6080b254465ca7b5502269c750ace398b2b7dc267d765b9f939066c035',
        'af8dac0df7e66178fd7c0350c1d7574377a1c9ce4dbcc78fa19781ce1cdf6727',
        'mac-build/rooted-cp20-lMF82VCj/os-live-usb-hpc2g5_p',
    ),
    'osios19': Candidate(
        live.THIRD_IMAGE_SHA,
        '89eeb5aea6156bc2f4e3b3c1132fc9ee14c5acb19bd93a9e6a3cf6a5102f061b',
        'b012f08b047a8e0bfd1ae33359db385a7f964f5e6fdb1d2b03ed16967dc15584',
        'mac-build/rooted-cp20-lMF82VCj/os-live-usb-d_x6tml6',
    ),
    'osios20': Candidate(
        '62b2c3cee96659f54618797a96aedfcda1e51d4b2ac0f9bede844d31354537f9',
        'ca9e6935aa366fce59ea1a535a9645c7391d1497e4644adfa08064f7e3689f4e',
        'b66a91f771645b0682e112c7b22834e03959d55323b7e30aaa9e72f8fb178e24',
        'mac-build/rooted-cp20-lMF82VCj/os-live-usb-my4k4sln',
    ),
    'osios21': Candidate(
        '235a74f0c02e43c3a762ca9237acc70e90dd0c10071393a5e93855b3c45d4a07',
        'ce41ad7e983426c6cb174a46ff1178216f36e9850b8e7bac3332ea65ffb47804',
        '67c428e727d363d781d96fda00c57d5906e8dbf679c3dc2d37f1d69c2e09223e',
        'mac-build/rooted-cp20-lMF82VCj/os-live-usb-nxgq654q',
    ),
    'osios22': Candidate(
        'c8e8b635d82a854caed625070dd8976ad6552f446062d2afafcd7206ba0549b6',
        '4da0689406a81c9e02f1e5e044da7cc38e61f278ca9aa5774a57f232018be675',
        '45b9b6a1e70d2a77d6ab2f649842d2f1eb424ab049b709b80338970a91b3af57',
        'mac-build/rooted-cp20-lMF82VCj/os-live-usb-mty6699i',
    ),
}


def static(base, profile=PROFILE):
    candidate = CANDIDATES[profile]
    admission = gate.checked_json(base / f'os-image-{profile}/static-admission.json', 16384, candidate.admission)
    kernel = base / Path(admission['evidence']['kernel']['path']).parent
    volumes = base / Path(admission['evidence']['volume']['path']).parent
    require(base == live.BASE and admission['evidence']['child']['path'] == candidate.review + '/forward-asm.json',
            'wrong PLQ110 live-log review')
    spec = live.spec_for(base / candidate.review, kernel, volumes, tag=profile)
    spec = replace(spec, image_pin=candidate.image, admission=candidate.admission)
    require(spec.kernel == candidate.kernel, 'wrong PLQ110 live-log kernel')
    return live.package.verified_with_spec(base, spec)


def recovered(obs, pin, batch, slot, previous):
    last = gate.claimed_round(obs, pin)
    before, after = gate.boot_change(last)
    receipt = gate.checked_json(last / 'recovery.json')
    require(before == previous and receipt['image_sha256'] == pin and
            (receipt['batch'], receipt['slot'], receipt['submissions']) == (batch, slot, 1) and
            all(receipt[key] is True for key in ('acknowledged', 'returned_to_original_android_a', 'no_partition_command')),
            f'batch {batch} slot {slot} recovery must precede the next live-log round')
    return after


def prepared(base, output, profile=PROFILE):
    candidate = CANDIDATES[profile]
    batch, slot, _ = live.PROFILES[profile]
    obs = base / 'observations'
    require(obs.resolve(strict=True) == obs and obs.is_dir() and (obs.stat().st_mode & 0o777) == 0o700 and
            output.parent == obs and re.fullmatch(r'mac-os-stage0-[a-zA-Z0-9_-]{1,60}', output.name) and
            not os.path.lexists(output), 'a new private observation directory is required')
    claims = (obs / ('.normal-os-' + candidate.image + '.claimed'),
              obs / f'.normal-os-batch{batch:02d}-closed.json',
              *(gate.batch_slot(obs, i, batch=batch) for i in range(slot, gate.MAX_BATCH_SLOTS + 1)))
    require(not any(os.path.lexists(path) for path in claims),
            f'batch {batch} slot {slot} or the live-log image is spent')
    image, pin = static(base, profile)

    previous = recovered(obs, prior.IMAGE_PIN, 19, 1, prior.previous_recovery(base))
    for earlier, (previous_batch, previous_slot, _) in live.PROFILES.items():
        if (previous_batch, previous_slot) >= (batch, slot):
            break
        previous = recovered(obs, CANDIDATES[earlier].image, previous_batch, previous_slot, previous)
    return image, obs, pin, previous


def capture(run, target):
    rc, devices = run(['fastboot', 'devices'], 3)
    if rc or devices.split() != [SERIAL.encode(), b'fastboot']:
        return False
    if gate.device.value(run, SERIAL, 'product') != PRODUCT:
        return False
    fastboot = ['fastboot', '-s', SERIAL]
    if run(fastboot + ['oem', 'log'], 3)[0] != 0:
        return False
    require(not target.exists(), 'snapshot file already exists')
    partial = target.with_suffix('.partial')
    try:
        rc, _ = run(fastboot + ['get_staged', str(partial)], 5)
        if rc != 0 or not partial.is_file() or not 0 < partial.stat().st_size <= MAX_LOG_BYTES:
            return False
        partial.rename(target)
        return True
    finally:
        partial.unlink(missing_ok=True)


def main():
    os.umask(0o077)
    os.environ['PATH'] = os.pathsep.join((str(gate.BASE / 'mac-tools/platform-tools'),
                                         str(gate.BASE / 'mac-tools/bin'), os.environ['PATH']))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('static', 'check', 'boot'))
    parser.add_argument('--out', type=Path)
    parser.add_argument('--profile', choices=CANDIDATES, default=PROFILE)
    args = parser.parse_args()
    if args.action == 'static':
        image, pin = static(gate.BASE, args.profile)
        print(f'{pin}  {image}')
        return
    require(args.out is not None, '--out is required')
    if args.action == 'check':
        prepared(gate.BASE, args.out.absolute(), args.profile)
        print('Verified live-log image, unused batch slot, and prior Android recovery. No USB access.')
    else:
        result = gate.one(args.out.absolute(), profile=args.profile)
        print(f"Android A returned. Saved {result['usb_live_log_snapshots']} live kernel log snapshots.")


if __name__ == '__main__':
    main()
