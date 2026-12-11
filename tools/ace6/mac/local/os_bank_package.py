"""Bind each bank read to the normal, witnessed PLQ110 OS package and preserve the entire EL0 path."""
import hashlib
from pathlib import Path
from layout import require
import os_bsd_review as bsd
import os_owner_package as previous
from os_final_package import verify

TAG='osbank'
KERNEL='08ea279b72e52a5fad25eb07eff505c423302cb55cc2f9e8eaa57d4a7b05168a'
IMAGE_PIN='eeb514944484fe528b03b427eea4fdd5c9c9be3cd80c693b590d083af9ce9a0e'
ADMISSION='02f4da69cad31bff2b0dfcf4f345daf38c4e21f33ec423cc4d508e185851f9dc'
REPORT=Path('mac-build/spi-steps-902n_ja2/review.json')
REPORT_SHA='549eb7a4bf9e6f2b608fcfda0b8cf094bca6198734f5ce7a0582ca0a519cbe13'

def check_kernel(pin,profile,last):
    r=bsd.sealed(bsd.entry.big.trace.st.BASE/REPORT,REPORT_SHA)
    banks=r['spi_banks']
    require(banks['physical_predecessor_sha256']==previous.KERNEL and banks['kernel_sha256']==KERNEL and
            banks['ordinary_banks']==[1,31] and banks['extended_banks']==[0,31] and
            banks['checked_intid_ranges']==[[32,1019],[4096,5119]] and banks['standard_last_valid_mask']=='0x0fffffff' and
            len(banks['ownership_calls'])==2 and len(banks['bank_call_sites'])==6 and banks['success_reads_per_scan']==126 and
            all(banks[k] is True for k in ('nonzero_enable_skips_active','failure_keeps_first_type_and_intid','no_external_interrupt_writes')) and
            not banks['guest_executed'] and not banks['device_access'], 'changed bank read, rejection or interrupt ownership')
    require(r['first_open_return_verified'] is False and not r['pe_irq_return_is_gic_ready'] and
            r['run_dependent_terminal_requires']==['first PID1 EL0 SVC witness released','fresh SecureDT run ID','owned native XNU framebuffer'] and
            r['visible_completion_text']==['PLQ110 <16 hex>','APFS MD0 PID1 EL0 OPEN'] and
            r['stage0_sha256']=='bb3b04389e487dce789078fa4752a8321fdef99cfef9c3d75d0965e4e2b66c0d' and
            {'project_exec','root_vnode','published_el0','apfs_identity','find_root','vfs_mountroot','scheduler_thread'}<=set(r['addresses']),
            'changed userspace evidence path')
    require(last['kernel_sha256']==previous.KERNEL and profile['kernel_sha256']==r['sha256']==KERNEL and
            r['grant_commitment']==hashlib.sha256(bytes.fromhex(profile['public_run_id'])).hexdigest() and
            last['root_sha256']==profile['root_sha256']==r['root_sha256'] and
            r['retained_code_signing_and_mount_checks'] and len(r['cpu_startup']['locations'])==19 and
            r['cpu_startup']['all_original_gic_ownership_checks_retained'] and bool(r['spi_banks']) and
            not r['guest_execution'] and not r['device_access'] and not r['physical_claims'],'unexpected bank image or evidence contract')
    return bsd.entry.check_transfer(pin,profile,last,KERNEL)

def verified(base):
    return verify(base,tag=TAG,image_pin=IMAGE_PIN,admission=ADMISSION,kernel=KERNEL,previous_image=previous.IMAGE_PIN,
                  batch=8,slot=1,schema='ace6-normal-os-bank-review-v1',evidence_role='banks')
