"""Bind the batch 12 slot 3 live read-only UFS 4.0 BSD block driver kernel, 23G90 verify aux APFS, and stock RAM carrier."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import os_apfs_package as apfs
import os_aux_package as a
import os_auxpe_package as passed
import os_ufsp_package as slot1
import os_ufsp2_package as slot2
import os_ufsro_package as slot3
import os_ufsro2_package as b11_slot1
import os_ufsro3_package as b11_slot2
import os_ufsro4_package as b11_slot3
import os_ufsro5_package as b12_slot1
import os_ufsro6_package as b12_slot2
from hardware import read_bounded
from layout import require

TAG = 'osufsro7'
DIR = Path('mac-build/rooted-cp20-lMF82VCj/os-ufsro7-qbhh6iy4')
PROFILE = 'b74a6459525e2d91434fe93404e7728cd5dd7dfb9cbd1599398751dd630ee8bd'
HEAD = '51f03db60cc7b95f8b31a3502ee06b90802ab0762ed4793a95e37278c2b45b03'
ROOT_HEAD = '2a209ba4b2c706a608b302da5b894775fda82e1e0805a9c89e3d75578971d534'
KERNEL = '78b354bd61026fbd7b6580deb33e3682975d9f8452295dd4f579a1f5a1477fe2'
KREPORT = Path('mac-build/ufs-ro-board-zkfwpnjj/review.json')
KREVIEW = '9f2b5b878e883a0a49243242c78a24c27cb48dff840a19d26cefcee9723fae2f'
AUX = apfs.AUX
VREPORT = apfs.VREPORT
VREVIEW = apfs.VREVIEW
IMAGE_PIN = '876cbe26064c6d3f8e1833a54145bf6346c86f38d4af34255f4287ef4c9cc769'
ADMISSION = '5f0c4ccd2b7f0dabca2910246f8057672ca64bd4d909a9494043e5d70bc35914'


def pair_pin():
    return replace(passed.pair_pin(), pair=a.progress.old.D / DIR / 'pair',
                   profile_sha256=PROFILE, launch_header_sha256=HEAD, root_header_sha256=ROOT_HEAD)


def check_kernel(pin, profile, prior):
    base = a.progress.old.D
    old = a.reviews.sealed(base / passed.KREPORT, passed.KREVIEW)
    r = a.reviews.sealed(base / KREPORT, KREVIEW)
    v = a.reviews.sealed(base / VREPORT, VREVIEW)
    ro = r['ufs_ro']
    expected = {p: dict(bytes=t[0], sha256=t[1]) for p, t in apfs.apple.FILES.items()}
    require(profile['kernel_sha256'] == r['sha256'] == ro['kernel_sha256'] == KERNEL ==
            a.gate.sha(base / KREPORT.parent / 'mach.plq110.bsd-panel.bin') and
            prior['kernel_sha256'] == ro['previous_kernel_sha256'] == passed.KERNEL != KERNEL and
            KERNEL not in (slot1.KERNEL, slot2.KERNEL, slot3.KERNEL,
                           b11_slot1.KERNEL, b11_slot2.KERNEL, b11_slot3.KERNEL,
                           b12_slot1.KERNEL, b12_slot2.KERNEL) and
            profile['geometry'] == prior['geometry'] and r['geometry'] == old['geometry'] and
            profile['root_sha256'] == prior['root_sha256'] == old['root_sha256'] == r['root_sha256'] == v['md0_sha256'] and
            prior['aux_sha256'] == passed.AUX != AUX == profile['aux_sha256'] == v['sha256'] and
            v['mount_device'] == '/dev/osroot0' and v['mount_flags'] == 29 and
            v['mountpoint'] == '/annibale/ios' and v['expected_os_nx_uuid'] == 'e28e7fb5863c4a96a2dc079fa23c1c46' and
            v['expected_files'] == expected and v['aux_init']['strict_codesign'] and
            not v['apple_executables_run'] and
            r['stage0_sha256'] == old['stage0_sha256'] and
            r['grant_commitment'] == sha256(bytes.fromhex(profile['public_run_id'])).hexdigest() != old['grant_commitment'] and
            ro['read_only_ufs_by_construction'] and ro['zero_write_opcodes'] and
            'annibale_sparse.o' not in r['changed_objects'] and
            not r['physical_claims'] and not ro['physical_claims'] and
            not r['device_access'] and not ro['device_access'] and
            not r['guest_execution'] and not ro['guest_execution'] and
            r['retained_code_signing_and_mount_checks'] and
            r['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            r['proof_display']['terminal_only'] and r['aux_disk']['auto_minor_order'] == [0, 1] and
            r['aux_board']['compatible_unchanged'] and r['aux_board']['panic_fallback_present'],
            'wrong UFS RO7 kernel, read-only guarantee, or auxiliary contract')
    a.check_tree(read_bounded(pin.pair / 'os-stage0.tree', 65536),
                 read_bounded(a.progress.PROOF_PIN.pair / 'os-stage0.tree', 65536),
                 bytes.fromhex(profile['public_run_id']))
    return a.reviews.entry.check_transfer(pin, profile, prior, KERNEL)


def verified(base):
    image, digest = a.verify_image(base, TAG, 3, 'ace6-os-ufs-ro-v7', b12_slot2.IMAGE_PIN,
                                   KERNEL, IMAGE_PIN, ADMISSION, original_volume_aux=AUX, batch=12)
    record = a.gate.checked_json(image.parent / 'static-admission.json', 16384, ADMISSION)
    require(record['read_only_ufs_ro'] and not record['physical_ufs_ro_observed'] and
            (record['evidence']['kernel']['sha256'], record['evidence']['volume']['sha256']) == (KREVIEW, VREVIEW),
            'incorrect UFS RO7 admission or physical claim')
    return image, digest
