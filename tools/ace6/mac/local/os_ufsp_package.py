"""Bind the read-only PLQ110 UFS MMIO probe kernel, auxiliary APFS, and stock RAM carrier."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import os_aux_package as a
import os_auxpe_package as passed
from hardware import read_bounded
from layout import require

TAG = 'osufsp'
DIR = Path('mac-build/rooted-cp20-lMF82VCj/os-ufsp-URRv5cSI')
PROFILE = 'afb0804f9c72f13f8b323964dbb87308957f23e309ce0e5f0486757de2a030f2'
HEAD = '51f03db60cc7b95f8b31a3502ee06b90802ab0762ed4793a95e37278c2b45b03'
ROOT_HEAD = '0c6c48b74d592b2b12fb73047caf2f8238a571a34c608b46ac93ffd6851acf0e'
KERNEL = '31429e6bd179f696191e5e4884337210ce7e5ead01f8c180e78cfa8c580f652d'
KREPORT = Path('mac-build/ufs-probe-board-ral7v58q/review.json')
KREVIEW = 'd62be965e267b434c0a31c12abda6128024d1a69352a36dab10f26832a500a8b'
AUX = a.AUX
VREPORT = a.VREPORT
IMAGE_PIN = 'e38ba8e80548bfa9b6f0da48a26c37c3ae96d012a183b86f002a6a0727bba18d'
ADMISSION = '13bcdea5a0b43afb9c86ba339ce08c14e73c8bb9d2dd0e3a6de285f72961c86a'


def pair_pin():
    return replace(passed.pair_pin(), pair=a.progress.old.D / DIR / 'pair',
                   profile_sha256=PROFILE, launch_header_sha256=HEAD, root_header_sha256=ROOT_HEAD)


def check_kernel(pin, profile, prior):
    base = a.progress.old.D
    old = a.reviews.sealed(base / passed.KREPORT, passed.KREVIEW)
    r = a.reviews.sealed(base / KREPORT, KREVIEW)
    v = a.reviews.sealed(base / VREPORT, a.VREVIEW)
    probe = r['ufs_probe']
    require(profile['kernel_sha256'] == r['sha256'] == probe['kernel_sha256'] == KERNEL ==
            a.gate.sha(base / KREPORT.parent / 'mach.plq110.bsd-panel.bin') and
            prior['kernel_sha256'] == probe['previous_kernel_sha256'] == passed.KERNEL != KERNEL and
            profile['geometry'] == prior['geometry'] and r['geometry'] == old['geometry'] and
            profile['root_sha256'] == prior['root_sha256'] == old['root_sha256'] == r['root_sha256'] and
            profile['aux_sha256'] == prior['aux_sha256'] == AUX == v['sha256'] and
            r['stage0_sha256'] == old['stage0_sha256'] and
            r['grant_commitment'] == sha256(bytes.fromhex(profile['public_run_id'])).hexdigest() != old['grant_commitment'] and
            probe['read_only_mmio_verified'] and probe['zero_mmio_stores'] and
            not r['physical_claims'] and not probe['physical_claims'] and
            not r['device_access'] and not probe['device_access'] and
            not r['guest_execution'] and not probe['guest_execution'] and
            r['retained_code_signing_and_mount_checks'] and
            r['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            r['proof_display']['terminal_only'] and r['aux_disk']['auto_minor_order'] == [0, 1] and
            r['aux_board']['compatible_unchanged'] and r['aux_board']['panic_fallback_present'],
            'wrong UFS probe kernel, read-only guarantee, or inherited contract')
    a.check_tree(read_bounded(pin.pair / 'os-stage0.tree', 65536),
                 read_bounded(a.progress.PROOF_PIN.pair / 'os-stage0.tree', 65536),
                 bytes.fromhex(profile['public_run_id']))
    return a.reviews.entry.check_transfer(pin, profile, prior, KERNEL)


def verified(base):
    image, digest = a.verify_image(base, TAG, 1, 'ace6-os-ufs-probe-v1', passed.IMAGE_PIN,
                                   KERNEL, IMAGE_PIN, ADMISSION, batch=10)
    record = a.gate.checked_json(image.parent / 'static-admission.json', 16384, ADMISSION)
    require(record['read_only_ufs_probe'] and not record['physical_ufs_probe_observed'] and
            (record['evidence']['kernel']['sha256'], record['evidence']['volume']['sha256']) == (KREVIEW, a.VREVIEW),
            'incorrect UFS probe admission or physical claim')
    return image, digest
