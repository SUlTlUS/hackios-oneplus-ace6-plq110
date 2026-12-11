"""Local, read-only range access to the two fixed original Apple volumes, without a USB or network endpoint."""
from contextlib import ExitStack
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import uuid

import apple_boot_inputs as inputs
import apple_source_blocks as src

SECTOR,MAX_READ=512,128*1024
VOLUMES={'os':('os.dmg',src.SIZE,src.DIGEST),
         'systemos':('systemos.dmg',5261754368,'48f22bc4e265db11d42f5604f36e77cbac94b5ab372ecf9dceb88079a1aa346d')}
DIRECTORY=inputs.ROOT/inputs.INPUT


def stamp(fd):
    s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode):raise OSError(errno.EINVAL,'regular image required')
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


class OriginalVolumes:
    """Two already authenticated, read-only descriptors. Callers choose a volume name and sectors only."""
    def __init__(self):
        self._owners=ExitStack()
        self._files={}
        try:
            for name,(leaf,size,digest) in VOLUMES.items():
                fd=os.open(DIRECTORY/leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
                self._owners.callback(os.close,fd)
                identity=stamp(fd)
                if identity[2]!=size:raise OSError(errno.EIO,'different volume size')
                h=hashlib.sha256()
                for offset in range(0,size,1<<20):
                    n=min(1<<20,size-offset);data=os.pread(fd,n,offset)
                    if len(data)!=n:raise OSError(errno.EIO,'short original volume')
                    h.update(data)
                if h.hexdigest()!=digest or stamp(fd)!=identity:raise OSError(errno.EIO,'different original volume')
                self._files[name]=(fd,identity,size)
        except BaseException:
            self.close()
            raise

    def close(self):
        self._files.clear();self._owners.close()

    def __enter__(self):return self
    def __exit__(self,*_):self.close()

    def read(self,name,offset,length):
        if not isinstance(name,str) or name not in self._files:raise OSError(errno.ENODEV,'unknown volume')
        fd,identity,size=self._files[name]
        if type(offset) is not int or type(length) is not int or not (0<=offset<=size and 0<length<=MAX_READ
                and offset%SECTOR==length%SECTOR==0 and length<=size-offset):
            raise OSError(errno.EINVAL,'sector range outside contract')
        if stamp(fd)!=identity:raise OSError(errno.EIO,'source changed')
        data=os.pread(fd,length,offset)
        if len(data)!=length or stamp(fd)!=identity:raise OSError(errno.EIO,'source changed or read incomplete')
        return data


def audit(store):
    pack=src.BUILD/'apple-blocks-gdi6mIcu/ios-root.blocks'
    subset,_=src.decode(inputs.take(pack,2<<20,'6f3ad30878ab7facff7d1a7dc1a6be98d82401620e021807ce24ea644ea3c28f'))
    result={}
    for name,(leaf,size,h) in VOLUMES.items():
        sb=store.read(name,0,4096)
        inputs.need(sb[32:36]==b'NXSB' and struct.unpack_from('<IQ',sb,36)==(4096,size//4096),'invalid APFS geometry')
        # Cover genuine ranges from both ends and across the interior of each complete image.
        offsets={0,size-MAX_READ}|{(size*i//17//4096)*4096 for i in range(1,17)}
        checks=[]
        with (DIRECTORY/leaf).open('rb') as independent:
            for off in sorted(offsets):
                data=store.read(name,off,MAX_READ)
                inputs.need(data==os.pread(independent.fileno(),MAX_READ,off),'read differs from original')
                checks.append(dict(offset=off,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),contains_nonzero=any(data)))
        inputs.need(any(row['contains_nonzero'] and row['offset']>0 and
                        (name!='os' or all(i not in subset for i in range(row['offset']//4096,(row['offset']+MAX_READ)//4096)))
                        for row in checks),'no nontrivial original range outside previous projection')
        result[name]=dict(bytes=size,sha256=h,container_uuid=str(uuid.UUID(bytes=sb[72:88])),ranges=checks)
    return dict(volumes=result,sector_bytes=SECTOR,maximum_read_bytes=MAX_READ,full_source_verified_before_serving=True,
                local_host_only=True,network_listener=False,device_connected_to_backend=False,guest_execution=False)


if __name__=='__main__':
    os.umask(0o077)
    with OriginalVolumes() as store:print(json.dumps(audit(store),indent=2))
