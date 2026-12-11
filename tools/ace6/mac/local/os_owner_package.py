"""Read the finished final-slot package without querying the phone or disclosing its screen ID."""
import hashlib
from pathlib import Path

from layout import require
import os_bsd_review as bsd
import os_cpu_review as cpu
import os_cpu_round as last
import os_round as gate

TAG='osown'
KERNEL='b441a626306ad70811e6360d6ef1d1c923647f61faa69bb070eb01e026558d0f'
IMAGE_PIN='7a17d4cc38b759b925df956282697863c6e40ede6a9f9511cab96575b4138710'
ADMISSION='e74fd65c8a35a8131225e183e704bcb5013b251fea29a64297652cef2d7abc76'
REPORT=Path('mac-build/owner-steps-xy_y2wvk/review.json')
REPORT_SHA='061325662bba0abd50ea9a0fb8ffa23aa462a648235972a090515de413f0522b'


def check_kernel(pin,profile,previous):
    proof=bsd.sealed(bsd.entry.big.trace.st.BASE/REPORT,REPORT_SHA)
    detail=proof['ownership']
    require(detail['kernel_sha256']==KERNEL and detail['previous_device_sha256']==cpu.KERNEL and
            detail['declines']==[5,6,7,8] and detail['effective_device_attr']==0 and
            detail['map_failure_latches_before_stop3'] and detail['scalar_mmio_reads_on_success']=={'32bit':5,'64bit':1} and
            [(detail['banks'][k]['count'],detail['banks'][k]['reads_per_bank']) for k in ('SPI','ESPI')]==[(31,2),(32,2)] and
            len(detail['linked_scan_calls'])==2 and not detail['device_access'] and not detail['guest_executed'],
            'unreviewed mapping or ownership check semantics')
    require(previous['kernel_sha256']==cpu.KERNEL and profile['kernel_sha256']==proof['sha256']==KERNEL and
            proof['grant_commitment']==hashlib.sha256(bytes.fromhex(profile['public_run_id'])).hexdigest() and
            previous['root_sha256']==profile['root_sha256']==proof['root_sha256'] and
            proof['retained_code_signing_and_mount_checks'] and len(proof['cpu_startup']['locations'])==19 and
            proof['cpu_startup']['all_original_gic_ownership_checks_retained'] and isinstance(proof['ownership'],dict) and bool(proof['ownership']) and
            not proof['guest_execution'] and not proof['device_access'] and not proof['physical_claims'],
            'ownership build is not bound to the qualified package')
    return bsd.entry.check_transfer(pin,profile,previous,KERNEL)


def verified(base):
    from os_final_package import verify
    return verify(base,tag=TAG,image_pin=IMAGE_PIN,admission=ADMISSION,kernel=KERNEL,
                  previous_image=last.IMAGE_PIN,batch=7,slot=3,schema='ace6-normal-os-ownership-review-v1',evidence_role='ownership')
