"""Verify the original 23G90 ZIP byte stream with cached, stored members in place."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import tempfile
import zlib

from layout import require, sha

# Independent whole-IPSW checksum published by IPSW Downloads. The archive and
# its ZIP directory come directly from Apple's HTTPS CDN.
IPSW_SHA256="df5557bbfb2461e77b85dc7bef660af40e431d27e9750087850852d6890e8a3a"
CRC={"os.dmg.aea":"0ef92c78","systemos.dmg.aea":"963017b6","appos.dmg":"29dadcaa"}
CHUNK=16<<20


def checksum(path):
    crc=0
    with path.open("rb") as inp:
        for part in iter(lambda:inp.read(1<<20),b""): crc=zlib.crc32(part,crc)
    return f"{crc:08x}"


def segments(index,chunk):
    require(chunk>0,"invalid chunk size")
    total=index["archive_bytes"]; at=0
    stored=sorted((e["offset"],n,e["bytes"]) for n,e in index["entries"].items() if e["method"]==0)
    def gap(a,b):
        for p in range(a,b,chunk):yield (p,min(chunk,b-p),None)
    for start,n,size in stored:
        require(at<=start<start+size<=total,"overlapping IPSW members")
        yield from gap(at,start)
        yield start,size,n
        at=start+size
    yield from gap(at,total)


def receipt(base,index,get,download=False,expected=IPSW_SHA256,chunk=CHUNK,cache=None,ipsw=None):
    plan=list(segments(index,chunk)); d=base/"ipsw-archive-ranges"; total=index["archive_bytes"]
    if ipsw is not None:
        require(ipsw.is_file() and ipsw.stat().st_size==total and sha(ipsw)==expected,"full IPSW SHA-256 mismatch")
    def local_part(item):
        start,n,_=item
        return d/f"{start:012x}-{n:x}.part"
    def get_part(item):
        start,n,_=item;p=local_part(item)
        if p.is_file() and not p.is_symlink() and p.stat().st_size==n:return
        old=cache/"ipsw-archive-ranges"/p.name if cache else None
        if not download:
            raise ValueError("missing IPSW range; run fetch once or supply a complete --ipsw")
        require(not p.exists() and not p.is_symlink(),"unexpected existing range; inspect before retry")
        with tempfile.NamedTemporaryFile(dir=d,delete=False) as tmp:
            temp=Path(tmp.name)
        try:
            if old and old.is_file() and not old.is_symlink() and old.stat().st_size==n:
                stream=old.open("rb")
            else:
                stream=get(index["url"],start,start+n-1,total)
            with stream as inp,temp.open("wb") as out:
                left=n
                while left:
                    part=inp.read(min(left,1<<20))
                    require(0<len(part)<=left,"short or oversized archive range")
                    out.write(part);left-=len(part)
                require(not inp.read(1),"overlong archive range")
            temp.replace(p)
        finally:
            if temp.exists():temp.unlink()
    if ipsw is None:
        if download:d.mkdir(exist_ok=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(get_part,(i for i in plan if i[2] is None)))
    h=hashlib.sha256(); actual={}
    for start,n,name in plan:
        if name is None and ipsw is not None:continue
        p=base/name if name else local_part((start,n,name))
        require(p.is_file() and not p.is_symlink() and p.stat().st_size==n,"incomplete or linked IPSW input")
        member=hashlib.sha384() if name else None
        with p.open("rb") as inp:
            for part in iter(lambda:inp.read(1<<20),b""):
                if ipsw is None:h.update(part)
                if member:member.update(part)
        if name:actual[name]=member.hexdigest()
        if name and ipsw is not None:
            ref=hashlib.sha384()
            with ipsw.open("rb") as src:
                src.seek(start);left=n
                while left:
                    part=src.read(min(left,1<<20));require(part,"short verified IPSW");ref.update(part);left-=len(part)
            require(ref.hexdigest()==actual[name],"cached member differs from the verified IPSW")
    require(ipsw is not None or h.hexdigest()==expected,"whole IPSW SHA-256 mismatch; retain inputs and inspect")
    record=dict(archive_sha256=expected,archive_bytes=total,stored_member_sha384=actual,
                verification="whole IPSW SHA-256 and exact stored member positions",aea_content_authenticated=False)
    return record


def save_receipt(base,data):
    (base/"verified-archive.json").write_text(json.dumps(data,indent=2)+"\n",encoding="utf-8")
