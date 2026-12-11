"""The repeat PID1 image. Its additional color output is derived only from the authenticated terminal."""
import hashlib
from pathlib import Path

import os_view_package as previous
import os_bsd_review as bsd
from os_final_package import verify
from layout import require

TAG = 'osproof'
KERNEL = 'c5a71a288091337ff54030ecae8dfdcf2980e3c5dd2a78e785510cbf43e963f7'
IMAGE_PIN = '1adae60ee0e5d251ec14a77a4e7ffd5b2bc7ac2fe8ac079c44f3d431d98d8e32'
ADMISSION = '6330eddca606cd38d3a8c2cf068bd1ccf2ac183597ec2de4e556c31b971f515e'
REPORT = Path('mac-build/proof-display-kgocroeh/review.json')
REPORT_SHA = '96827c30c29100a2e634a6d5b62a72d98d66ddf070c998fc131e5119100d545e'


def check_kernel(pin, profile, prior):
    base = bsd.entry.big.trace.st.BASE
    r = bsd.sealed(base/REPORT, REPORT_SHA)
    last = bsd.sealed(base/previous.REPORT, previous.REPORT_SHA)
    grant = hashlib.sha256(bytes.fromhex(profile['public_run_id'])).hexdigest()
    require(r['sha256']==KERNEL==profile['kernel_sha256'] and
            last['sha256']==previous.KERNEL==prior['kernel_sha256'] and
            r['grant_commitment']==grant!=last['grant_commitment'] and
            prior['root_sha256']==profile['root_sha256']==r['root_sha256']==last['root_sha256'] and
            r['stage0_sha256']==last['stage0_sha256'] and
            r['visible_completion_text']==last['visible_completion_text'] and
            r['run_dependent_terminal_requires']==last['run_dependent_terminal_requires'] and
            r['retained_code_signing_and_mount_checks'] and not r['first_open_return_verified'] and
            not r['pe_irq_return_is_gic_ready'] and len(r['cpu_startup']['locations'])==19 and
            r['cpu_startup']['all_original_gic_ownership_checks_retained'] and
            r['rectangle']['width']==240 and r['rectangle']['height']==64 and
            not r['guest_execution'] and not r['device_access'] and not r['physical_claims'],
            'different signed process, private identity, native panel or controller contract')
    detail=r['proof_display']
    require(detail['kernel_sha256']==KERNEL and detail['previous_kernel_sha256']==previous.KERNEL,
            'wrong compiled color proof display')
    require(detail['terminal_only'] and detail['all_original_gic_reads'] and
            detail['success_reads_per_scan']==126 and not detail['startup_wait_added'] and
            (detail['normal_halt_hold_seconds'],detail['gic_failure_hold_seconds'])==(75,120) and
            (detail['cells'],detail['pitch_px'],detail['coloured_px'])==(40,6,5) and
            detail['palette']==['b01820','109030','204ab8','a88410'] and
            detail['band_rows']==[[0,2],[28,34],[60,63]] and
            detail['crc8']==dict(poly=7,init=0,refin=False,refout=False,xorout=0,standard_check=244) and
            detail['published_el0']==r['addresses']['published_el0'] and
            not detail['device_access'] and not detail['guest_execution'] and not detail['physical_claims'],
            'optical code, terminal producer, or previous GIC/normal halt contract changed')
    return bsd.entry.check_transfer(pin,profile,prior,KERNEL)


def verified(base):
    return verify(base,tag=TAG,image_pin=IMAGE_PIN,admission=ADMISSION,kernel=KERNEL,previous_image=previous.IMAGE_PIN,
                  batch=8,slot=3,schema='ace6-normal-os-color-proof-review-v1',evidence_role='proof_display')
