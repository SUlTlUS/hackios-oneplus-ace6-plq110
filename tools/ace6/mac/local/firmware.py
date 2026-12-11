#!/usr/bin/env python3
"""Resume public Apple restore components and verify the complete original IPSW."""

import argparse
import json
from pathlib import Path
import plistlib
import shutil
import time
from urllib.parse import urlsplit
from urllib.request import Request,urlopen

from layout import ACE, IOS, require, sha
from archive_verify import CRC, IPSW_SHA256, checksum, receipt, save_receipt

def default_inputs():
    for parent in Path(__file__).resolve().parents:
        if (parent/"tools/ace6/loader.py").is_file():
            return parent/ACE/IOS
    return Path.cwd()/ACE/IOS


ROLES={"os.dmg.aea":"OS","systemos.dmg.aea":"Cryptex1,SystemOS","appos.dmg":"Cryptex1,AppOS"}


def profile(base):
    manifest=base/"BuildManifest.plist"; offsets=base/"official-range-map.json"
    require(sha(manifest)=="293b8118d0601a168ed7ae5fc4d3d7d2e1176c648ac98453685be4fff2fc79d6"
            and sha(offsets)=="0165c5d9c57252ed420a83c6b5ab16b3248be92c67cd1352103de734a7d33e4d","wrong restore archive profile")
    index=json.loads(offsets.read_bytes()); plist=plistlib.loads(manifest.read_bytes())
    require(plist["ProductVersion"]=="26.6.2" and plist["ProductBuildVersion"]=="23G90" and
            plist["SupportedProductTypes"]==["iPhone18,3"] and set(index["entries"])==set(ROLES),"unexpected restore identity")
    source=next(b["Manifest"] for b in plist["BuildIdentities"] if b["Info"].get("DeviceClass")=="v57ap" and b["Info"].get("RestoreBehavior")=="Erase")
    for name,key in ROLES.items():
        r=index["entries"][name]
        require(r["member"]==source[key]["Info"]["Path"] and r["sha384"]==source[key]["Digest"].hex(),"archive member differs")
        r["zip_crc32"]=CRC[name]
    require(sha(base/"appos.dmg","sha384")==index["entries"]["appos.dmg"]["sha384"],"bundled AppOS digest differs")
    return index


def remote(url,a,b,total):
    req=Request(url,headers={"Range":f"bytes={a}-{b}","Accept-Encoding":"identity"})
    response=urlopen(req,timeout=50)
    u=urlsplit(response.geturl())
    if (u.scheme!="https" or u.netloc!="updates.cdn-apple.com" or response.status!=206 or
            response.headers.get("Content-Range")!=f"bytes {a}-{b}/{total}" or
            response.headers.get("Content-Length")!=str(b-a+1)):
        response.close()
        raise ValueError("Apple CDN did not return the requested member range")
    return response


def fetch_member(path,entry,url,total,cache=None,get=remote):
    size,start=entry["bytes"],entry["offset"]
    require(entry["method"]==0 and entry["packed"]==size and not path.is_symlink(),"cannot resume this member")
    if cache and not path.exists() and cache.is_file() and cache.resolve()!=path.resolve():
        require(not cache.is_symlink() and 0<cache.stat().st_size<=size,"unexpected cached member size")
        with cache.open("rb") as inp,path.open("xb") as out:
            shutil.copyfileobj(inp,out,1<<20)
    have=path.stat().st_size if path.exists() else 0
    require(have<=size,"local file exceeds expected size")
    if 0<have<size:
        n=min(have,65536)
        with path.open("rb") as f:
            for offset in sorted({0,have-n}):
                f.seek(offset)
                with get(url,start+offset,start+offset+n-1,total) as stream:
                    require(stream.read(n+1)==f.read(n),"cached bytes disagree with Apple; file retained")
    with path.open("ab") as out:
        errors=0
        while have<size:
            end=min(have+(32<<20),size)
            try:
                with get(url,start+have,start+end-1,total) as stream:
                    while have<end:
                        chunk=stream.read(min(1<<20,end-have))
                        if not chunk: raise OSError("short CDN response")
                        out.write(chunk); have+=len(chunk)
                    require(not stream.read(1),"overlong CDN response")
                out.flush();errors=0
            except OSError:
                errors+=1
                if errors>=4: raise
                out.flush();time.sleep(errors)
    require(path.stat().st_size==size and checksum(path)==entry["zip_crc32"],"ZIP member CRC mismatch; input retained")


def local_ranges(path):
    class Slice:
        def __init__(self,start,n):
            self.src=path.open("rb");self.src.seek(start);self.remaining=n
        def __enter__(self):return self
        def __exit__(self,*_):self.src.close()
        def read(self,n):
            b=self.src.read(min(self.remaining,n));self.remaining-=len(b);return b
    return lambda url,start,end,total: Slice(start,end-start+1)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("status","fetch","verify"))
    p.add_argument("--inputs",type=Path,default=default_inputs(),help="the existing 23G90 input directory")
    p.add_argument("--cache",type=Path,help="optional read-only folder containing full or partial Windows members")
    p.add_argument("--ipsw",type=Path,help="optional complete original 23G90 IPSW; no network needed")
    a=p.parse_args();base=a.inputs.resolve();index=profile(base);get=remote
    if a.ipsw:
        require(a.ipsw.is_file() and a.ipsw.stat().st_size==index["archive_bytes"],"wrong complete IPSW size")
        get=local_ranges(a.ipsw)
    for name in ROLES:
        path=base/name;r=index["entries"][name]
        if a.action=="fetch" and name!="appos.dmg":
            fetch_member(path,r,index["url"],index["archive_bytes"],a.cache/name if a.cache else None,get=get)
        if a.action=="verify" or a.action=="fetch":
            require(path.is_file() and path.stat().st_size==r["bytes"] and checksum(path)==r["zip_crc32"],"missing, incomplete or wrong CRC for "+name)
            print(name,"original ZIP length and CRC32 match",flush=True)
        else:
            print(name,path.stat().st_size if path.is_file() else 0,"/",r["bytes"],flush=True)
    if a.action!="status":
        result=receipt(base,index,get,download=a.action=="fetch",cache=a.cache,ipsw=a.ipsw)
        save_receipt(base,result)
        print("Whole IPSW SHA-256 verified:",IPSW_SHA256,". Encrypted member and decrypted volume are separate stages.",flush=True)
