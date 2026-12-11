"""Tie the normal late-startup image to the genuine XNU and recovery receipts from the previous batch."""
import hashlib
import json
from hardware import read_bounded
from layout import require
import os_native_entry as entry


def sealed(path,sha):
    data=read_bounded(path,64<<10)
    require(hashlib.sha256(data).hexdigest()==sha,'changed evidence '+path.name)
    return json.loads(data)


def review(pin,profile,prior,kernel_pin,static_path,static_sha):
    directory=entry.big.trace.st.BASE
    closed=sealed(directory/'observations/.normal-os-batch06-closed.json',
                  '5b45615298549319b0047ac43990fb225011bedda1782b77db3efc6f556732cf')
    require(closed['batch']==6 and closed['closed'] and closed['submissions']==3 and closed['extra_reboots']==0
            and closed['no_partition_commands'] and closed['original_android_a_after_each']
            and closed['continuous_changed_boot_ids'] and closed['owner_confirmed_xnu_native_vm_and_display']
            and not closed['bsd_root_or_userland_proven'],'previous native hardware results are incomplete')
    proof=sealed(static_path,static_sha)
    token=bytes.fromhex(profile['public_run_id'])
    require(proof['sha256']==kernel_pin and proof['old_physical_kernel_sha256']==prior['kernel_sha256']
            and proof['root_sha256']==profile['root_sha256'] and proof['grant_commitment']==hashlib.sha256(token).hexdigest()
            and not proof['device_access'] and not proof['guest_execution'],'wrong native late-startup kernel review')
    audit=sealed(directory/'mac-build/bsd-panel-yq94ga_g/review.json',
                 '4cb7006bb980a2abed1f1c8b36ec8b7b15758c3ae0f21f85ff93236895203b10')
    require(all(audit.get(k)==v for k,v in proof.items()) and not audit['pe_irq_return_is_gic_ready']
            and {'published_el0','apfs_identity','find_root','vfs_mountroot','scheduler_thread'}<=set(audit['addresses']),
            'missing linked native root and process evidence checks')
    return entry.check_transfer(pin,profile,prior,kernel_pin)
