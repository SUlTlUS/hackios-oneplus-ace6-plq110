"""Verify the readable native panel, original bank reader, signed stage0 and final one-off RAM image."""
import hashlib
from pathlib import Path

import os_bank_package as previous
import os_bsd_review as bsd
from os_final_package import verify
from layout import require

TAG = 'osview'
KERNEL = '10cd7ad3b327dc2b4dccc859531ef3896b897d834e4fc43c19ac15fe8f44c272'
IMAGE_PIN = '53f7ae2d754902da0af6672b1a5f5fb7d985e4a11782186c7ef2e31bd7453e0c'
ADMISSION = '1a3ecfa592b11b792b70b5c8d697eff705acafc00b0b80ae4633d9d6fbd9f292'
REPORT = Path('mac-build/bank-display-bv5a3g62/review.json')
REPORT_SHA = 'd119672422666223a2baa037d331841fcf0877f13567f9d156e5933b074bbf88'


def check_kernel(pin, profile, prior):
    base = bsd.entry.big.trace.st.BASE
    report = bsd.sealed(base/REPORT, REPORT_SHA)
    control = bsd.sealed(base/previous.REPORT, previous.REPORT_SHA)
    grant = hashlib.sha256(bytes.fromhex(profile['public_run_id'])).hexdigest()
    require(prior['kernel_sha256'] == control['sha256'] == previous.KERNEL and
            profile['kernel_sha256'] == report['sha256'] == KERNEL and
            report['grant_commitment'] == grant != control['grant_commitment'] and
            prior['root_sha256'] == profile['root_sha256'] == report['root_sha256'] == control['root_sha256'] and
            report['stage0_sha256'] == control['stage0_sha256'] and
            report['visible_completion_text'] == control['visible_completion_text'] and
            report['run_dependent_terminal_requires'] == control['run_dependent_terminal_requires'] and
            report['retained_code_signing_and_mount_checks'] and not report['first_open_return_verified'] and
            not report['pe_irq_return_is_gic_ready'], 'different root, signed process, evidence or single-use identity')
    require(len(report['cpu_startup']['locations']) == 19 and
            report['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            {'project_exec','root_vnode','published_el0','apfs_identity','find_root','vfs_mountroot','scheduler_thread'} <= set(report['addresses']) and
            not report['device_access'] and not report['guest_execution'] and not report['physical_claims'],
            'compiled control flow or claimed evidence changed')
    display = report['bank_display']
    require(display['kernel_sha256'] == KERNEL and display['previous_kernel_sha256'] == previous.KERNEL,
            'expected readable bank display report from the actual link')
    require(display['success_reads_per_scan']==126 and len(display['ownership_scans'])==2 and
            display['standard_intid']==[32,1019] and display['extended_intid']==[4096,5119] and
            display['last_standard_mask']=='0x0fffffff' and display['nonzero_enable_skips_active'] and
            (display['normal_halt_hold_seconds'],display['gic_failure_hold_seconds'])==(75,120) and
            display['counter_starts_after_repaint'] and display['large_text']['stack_row_bytes']==24 and
            display['large_text']['terminal_precedes_formatting'] and
            display['native_footprint']['width']==240 and display['native_footprint']['height']==64 and
            display['published_el0']==report['addresses']['published_el0'] and
            not display['physical_claims'] and not display['device_access'] and not display['guest_execution'],
            'different shared interrupt scan, paint route, timed halt, or process publisher')
    return bsd.entry.check_transfer(pin, profile, prior, KERNEL)


def verified(base):
    return verify(base,tag=TAG,image_pin=IMAGE_PIN,admission=ADMISSION,kernel=KERNEL,previous_image=previous.IMAGE_PIN,
                  batch=8,slot=2,schema='ace6-normal-os-bank-display-review-v1',evidence_role='display')
