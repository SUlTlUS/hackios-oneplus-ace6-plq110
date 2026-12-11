"""Verify one fully named normal OS RAM package from its final container and private admission."""
from pathlib import Path
import os_large_round as packed
import os_round as gate
from layout import require

def verify(base,*,tag,image_pin,admission,kernel,previous_image,batch,slot,schema,evidence_role):
    image=base/('os-image-'+tag)/'ace6-os-stage0.img'
    require(base.resolve()==base and gate.digest(image_pin) and gate.digest(admission) and image.resolve(strict=True)==image and
            0<image.stat().st_size<=16<<20 and gate.sha(image)==image_pin,'different named image or unset admission')
    r=gate.checked_json(image.parent/'static-admission.json',8192,admission);m=gate.checked_json(image.parent/'manifest.json',8192)
    require((r['batch'],r['slot'],r['profile'],r['schema'])==(batch,slot,tag,schema) and
            r['image_sha256']==m['sha256']['image']==image_pin and r['previous_image_sha256']==previous_image and
            r['kernel_sha256']==m['sha256']['kernel']==kernel and r['root_sha256']==m['sha256']['apfs']==packed.APFS and
            r['manifest_sha256']==gate.sha(image.parent/'manifest.json') and r['static_only'] and r['independent_el0_witness_unchanged'] and
            not r['physical_userland_proof'] and not m['physical_userland_attested'] and not m['usb_result_protocol'] and
            m['abi']==5 and m['selector']==0x31534f36,'unexpected CPU, root or userspace evidence contract')
    require(set(r['evidence'])=={'static','firmware','child','build',evidence_role},'incomplete admission')
    for item in r['evidence'].values():
        rel=Path(item['path']);require(not rel.is_absolute() and '..' not in rel.parts and rel.parts[0]=='mac-build','bad evidence path')
        gate.checked_json(base/rel,32768,item['sha256'])
    packed.packed_members(image,m['sha256'],kernel_sha=kernel)
    return image,image_pin
