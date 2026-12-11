"""Bind the batch 11 slot 3 read-only PLQ110 UFSHCI 4.0 ramoops-logged kernel, auxiliary APFS, and stock RAM carrier."""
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
from hardware import read_bounded
from layout import require

TAG = 'osufsro4'
DIR = Path('mac-build/rooted-cp20-lMF82VCj/os-ufsro4-tq4of8r1')
PROFILE = '18f6311b5a2f825605f5dd606609d6e0d3f57dad5659073b8e3c0a5ef4371b70'
HEAD = '51f03db60cc7b95f8b31a3502ee06b90802ab0762ed4793a95e37278c2b45b03'
ROOT_HEAD = 'faa34949c9b754c77db336cfec3c8d085b70f140a6b57a8d6c4eafefee96b47f'
KERNEL = 'c80620599f2d739242f32a61c63129afb6d79f28f77b210c3db7b822cdff848d'
KREPORT = Path('mac-build/ufs-ro-board-zx3j5g61/review.json')
KREVIEW = 'c4f554160b942be0405eb93f83f10ccd0cbf250da06611b15a55212d5c46e870'
AUX = a.AUX
VREPORT = a.VREPORT
IMAGE_PIN = 'ce243f7c25cb86055b24e0e91daca62a11379c85b194943117a64a0cd0bd41c0'
ADMISSION = 'ff5ca746d432b527db5bbfbd7a14f981e349a6bc73b16864caac6d3d542fe5fa'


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
            KERNEL not in (slot1.KERNEL, slot2.KERNEL, slot3.KERNEL, b11_slot1.KERNEL, b11_slot2.KERNEL) and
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
            'wrong UFS RO4 kernel, read-only guarantee, or inherited contract')
    a.check_tree(read_bounded(pin.pair / 'os-stage0.tree', 65536),
                 read_bounded(a.progress.PROOF_PIN.pair / 'os-stage0.tree', 65536),
                 bytes.fromhex(profile['public_run_id']))
    return a.reviews.entry.check_transfer(pin, profile, prior, KERNEL)


def verified(base):
    image, digest = a.verify_image(base, TAG, 3, 'ace6-os-ufs-ro-v4', b11_slot2.IMAGE_PIN,
                                   KERNEL, IMAGE_PIN, ADMISSION, batch=11)
    record = a.gate.checked_json(image.parent / 'static-admission.json', 16384, ADMISSION)
    require(record['read_only_ufs_ro'] and not record['physical_ufs_ro_observed'] and
            (record['evidence']['kernel']['sha256'], record['evidence']['volume']['sha256']) == (KREVIEW, a.VREVIEW),
            'incorrect UFS RO4 admission or physical claim')
    return image, digest
