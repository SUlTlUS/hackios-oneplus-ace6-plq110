"""Bind CPU0/IRQ diagnostics to the actual inspected kernel and immutable RAM disk."""
import hashlib
from pathlib import Path

import os_bsd_review as bsd
from layout import require

KERNEL='3508af9e52d14cc44bd372c80f56655483402c69709463ef01f1c88ecaa4ceb0'
CONTROL='17a26ef180837ec046de42c2296e7c729b60833dcc0f7c6e76bd0d46fe0e6741'
REPORT=Path('mac-build/cpu-steps-heo29nyn/review.json')
REPORT_SHA='c50c21844bfa58f69373411638983d0ca7c2571cf99d52864ba438609be0be26'


def check(pin,profile,previous):
    proof=bsd.sealed(bsd.entry.big.trace.st.BASE/REPORT,REPORT_SHA)
    detail=proof['cpu_startup']
    require(previous['kernel_sha256']==CONTROL and profile['kernel_sha256']==proof['sha256']==KERNEL and
            proof['grant_commitment']==hashlib.sha256(bytes.fromhex(profile['public_run_id'])).hexdigest() and
            previous['root_sha256']==profile['root_sha256']==proof['root_sha256'] and
            detail['all_original_gic_ownership_checks_retained'] and detail['same_root_and_pid1_witness'] and
            len(detail['locations'])==19 and {'CPU DEBUG','CPU KPERF','GIC TREE','GIC REDIST MAP','MACH INIT'}<=set(detail['locations']) and
            proof['retained_code_signing_and_mount_checks'] and not proof['pe_irq_return_is_gic_ready'] and
            not proof['device_access'] and not proof['guest_execution'] and not proof['physical_claims'],
            'mismatched CPU or physical authority for the new image')
    return bsd.entry.check_transfer(pin,profile,previous,KERNEL)
