"""Validate actual carrier and ADT bytes with the same pure parsers compiled natively on the Mac."""
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import json
import os_tree
from hardware import read_bounded
from layout import require
import os_progress as progress
from os_aux_loader import stamp

def audit(pair):
    m=json.loads(read_bounded(pair/'profile.json',8192))
    tree=read_bounded(pair/'os-stage0.tree',65536)
    c=read_bounded(pair/'os-stage0.xnup',(32<<20)-288-(4<<20))
    require(sha256(c).hexdigest()==m['carrier_sha256'] and len(c)==m['carrier_bytes'] and
            sha256(tree).hexdigest()==m['tree_sha256'],'private source inputs changed')
    with tempfile.TemporaryDirectory() as d:
        run=Path(d)/'parse'
        subprocess.run(['/usr/bin/clang','-std=c11','-O2','-Wall','-Wextra','-Werror',
                        '-I'+str(pair/'source/devices/ace6'),
                        str(Path(__file__).resolve().parents[2]/'tests/os_aux_contract.c'),'-o',str(run)],check=True)
        subprocess.run([str(run),str(pair/'os-stage0.xnup'),str(pair/'os-stage0.tree'),str(len(tree))],check=True)
    g={k:int(v,16) for k,v in m['geometry'].items()}
    record=stamp(g,m['offsets']['ramdisk1'],m['aux_sha256'])
    child=read_bounded(pair/'os-stage0.efi',256<<10)
    require(child.count(tree)==child.count(record)==1,'EFI image does not contain reviewed descriptor')
    return dict(carrier_sha256=m['carrier_sha256'],carrier_bytes=len(c),decoded_image_bytes=288+(4<<20)+len(c),
                kernel_sha256=m['kernel_sha256'],root=m['root_sha256'],aux=m['aux_sha256'],
                aux_bytes=4<<20,aux_pa=hex(g['md1']),top_of_kernel_data=hex(g['top']),
                complete_real_tree_and_carrier_accepted=True,
                rejected=['wrong selector','truncated XNUP','altered auxiliary block','unknown XNUP disk',
                          'wrong auxiliary PA','wrong auxiliary size','duplicate root property','truncated ADT'],
                host_data_parser_only=True,device_access=False,guest_execution=False)
