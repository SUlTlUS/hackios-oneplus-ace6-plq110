"""Bind the HWCG-aware read-only PLQ110 UFS MMIO probe kernel, auxiliary APFS, and stock RAM carrier."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import os_aux_package as a
import os_auxpe_package as passed
import os_ufsp_package as slot1
from hardware import read_bounded
from layout import require

TAG = 'osufsp2'
DIR = Path('mac-build/rooted-cp20-lMF82VCj/os-ufsp2-mugcC38d')
PROFILE = '50ea003cc9ed58fb4db42166f07d3383c3b625359bcb2f20a1ed0bdeba454c62'
HEAD = '51f03db60cc7b95f8b31a3502ee06b90802ab0762ed4793a95e37278c2b45b03'
ROOT_HEAD = 'b8c1a89c43d5d01726d95c48918e27d2f4b9a8ddf4aff3d38d2b4da6f04e722b'
KERNEL = '98a95a37133732102b1949fa35237f125ea3108921113a979e2a4069ead58341'
KREPORT = Path('mac-build/ufs-probe-board-88btbhgl/review.json')
KREVIEW = 'e33600919e17a504a1966c799c6ed2e8a3b8e63f42b39856296d2567ace54320'
AUX = a.AUX
VREPORT = a.VREPORT
IMAGE_PIN = 'e5c60c7ad0ff5925a054ff46736faaa78be45c994d404ab0c3a0654c1fdfb8f7'
ADMISSION = '9434da5cb3684da1f82245f443fadb5f7427be05ed77c77a47c5496ea9c285b1'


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
            KERNEL != slot1.KERNEL and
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
            'wrong UFS probe2 kernel, read-only guarantee, or inherited contract')
    a.check_tree(read_bounded(pin.pair / 'os-stage0.tree', 65536),
                 read_bounded(a.progress.PROOF_PIN.pair / 'os-stage0.tree', 65536),
                 bytes.fromhex(profile['public_run_id']))
    return a.reviews.entry.check_transfer(pin, profile, prior, KERNEL)


def verified(base):
    image, digest = a.verify_image(base, TAG, 2, 'ace6-os-ufs-probe-v2', slot1.IMAGE_PIN,
                                   KERNEL, IMAGE_PIN, ADMISSION, batch=10)
    record = a.gate.checked_json(image.parent / 'static-admission.json', 16384, ADMISSION)
    require(record['read_only_ufs_probe'] and not record['physical_ufs_probe_observed'] and
            (record['evidence']['kernel']['sha256'], record['evidence']['volume']['sha256']) == (KREVIEW, a.VREVIEW),
            'incorrect UFS probe2 admission or physical claim')
    return image, digest
