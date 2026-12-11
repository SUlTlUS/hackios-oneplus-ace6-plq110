"""Bind the batch 12 slot 2 read-only PLQ110 UFSHCI 4.0 SSU-wake & ramoops kernel, auxiliary APFS, and stock RAM carrier."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import os_aux_package as a
import os_auxpe_package as passed
import os_ufsp_package as slot1
import os_ufsp2_package as slot2
import os_ufsro_package as slot3
import os_ufsro2_package as b11_slot1
import os_ufsro3_package as b11_slot2
import os_ufsro4_package as b11_slot3
import os_ufsro5_package as b12_slot1
from hardware import read_bounded
from layout import require

TAG = 'osufsro6'
DIR = Path('mac-build/rooted-cp20-lMF82VCj/os-ufsro6-bu4w_bwm')
PROFILE = '5e315455b722e09ec66f5a31cf2720b5c51ac700aa83ef449e071048922b93b9'
HEAD = '51f03db60cc7b95f8b31a3502ee06b90802ab0762ed4793a95e37278c2b45b03'
ROOT_HEAD = 'dc51905b3fb018bf78ffa409431048ed1d596299704e88c06e94302423226553'
KERNEL = 'f629413c556efabba9a83dee212aa867929a2788dbd2d4a408b8313ad5cf3505'
KREPORT = Path('mac-build/ufs-ro-board-gqzfkh5y/review.json')
KREVIEW = '33d7475c6dcbd17b1c2eb331ff0e1433e3201ccb826d3a9775ba00dbbdb1305c'
AUX = a.AUX
VREPORT = a.VREPORT
IMAGE_PIN = '14eaa4d680eb8f4d37a3674e8057c9847319a59ba5ed7a577d92f17384843260'
ADMISSION = '6c9c9c76af0a93bbb4a87cacc9ee0ff50acc6eb5c9d4308814a167f236ecb30f'


def pair_pin():
    return replace(passed.pair_pin(), pair=a.progress.old.D / DIR / 'pair',
                   profile_sha256=PROFILE, launch_header_sha256=HEAD, root_header_sha256=ROOT_HEAD)


def check_kernel(pin, profile, prior):
    base = a.progress.old.D
    old = a.reviews.sealed(base / passed.KREPORT, passed.KREVIEW)
    r = a.reviews.sealed(base / KREPORT, KREVIEW)
    v = a.reviews.sealed(base / VREPORT, a.VREVIEW)
    ro = r['ufs_ro']
    require(profile['kernel_sha256'] == r['sha256'] == ro['kernel_sha256'] == KERNEL ==
            a.gate.sha(base / KREPORT.parent / 'mach.plq110.bsd-panel.bin') and
            prior['kernel_sha256'] == ro['previous_kernel_sha256'] == passed.KERNEL != KERNEL and
            KERNEL not in (slot1.KERNEL, slot2.KERNEL, slot3.KERNEL,
                           b11_slot1.KERNEL, b11_slot2.KERNEL, b11_slot3.KERNEL, b12_slot1.KERNEL) and
            profile['geometry'] == prior['geometry'] and r['geometry'] == old['geometry'] and
            profile['root_sha256'] == prior['root_sha256'] == old['root_sha256'] == r['root_sha256'] and
            profile['aux_sha256'] == prior['aux_sha256'] == AUX == v['sha256'] and
            r['stage0_sha256'] == old['stage0_sha256'] and
            r['grant_commitment'] == sha256(bytes.fromhex(profile['public_run_id'])).hexdigest() != old['grant_commitment'] and
            ro['read_only_ufs_by_construction'] and ro['zero_write_opcodes'] and
            not r['physical_claims'] and not ro['physical_claims'] and
            not r['device_access'] and not ro['device_access'] and
            not r['guest_execution'] and not ro['guest_execution'] and
            r['retained_code_signing_and_mount_checks'] and
            r['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            r['proof_display']['terminal_only'] and r['aux_disk']['auto_minor_order'] == [0, 1] and
            r['aux_board']['compatible_unchanged'] and r['aux_board']['panic_fallback_present'],
            'wrong UFS RO6 kernel, read-only guarantee, or inherited contract')
    a.check_tree(read_bounded(pin.pair / 'os-stage0.tree', 65536),
                 read_bounded(a.progress.PROOF_PIN.pair / 'os-stage0.tree', 65536),
                 bytes.fromhex(profile['public_run_id']))
    return a.reviews.entry.check_transfer(pin, profile, prior, KERNEL)


def verified(base):
    image, digest = a.verify_image(base, TAG, 2, 'ace6-os-ufs-ro-v6', b12_slot1.IMAGE_PIN,
                                   KERNEL, IMAGE_PIN, ADMISSION, batch=12)
    record = a.gate.checked_json(image.parent / 'static-admission.json', 16384, ADMISSION)
    require(record['read_only_ufs_ro'] and not record['physical_ufs_ro_observed'] and
            (record['evidence']['kernel']['sha256'], record['evidence']['volume']['sha256']) == (KREVIEW, a.VREVIEW),
            'incorrect UFS RO6 admission or physical claim')
    return image, digest
