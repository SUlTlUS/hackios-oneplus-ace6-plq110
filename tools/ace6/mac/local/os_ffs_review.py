"""Extract complete on-image FFS records from reviewed OS images, including their headers."""
import argparse
import json
import lzma
import os
import struct
from uuid import UUID

import os_progress as g
from hardware import read_bounded
from layout import require

def raw_ffs(v,fd):
    outer=v.files(fd[:g.old.cp.package.MAILBOX])
    typ,body=outer[g.old.cp.CONTAINER];require(typ==0x0b,"wrong compact volume file")
    section,=[raw for k,_,raw in v.sections(body) if k==2]
    pos,flags=struct.unpack_from("<HH",section,20)
    require(v.guid(section[4:20])==v.LZMA and flags==1 and 24<=pos<len(section),"wrong guided section")
    z=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=64<<20)
    plain=z.decompress(section[pos:],max_length=(4<<20)+1)
    require(z.eof and not z.unused_data and len(plain)<=4<<20,"wrong compressed FV")
    fv=v.only_section(plain,0x17);expected=v.files(fv);p=(struct.unpack_from("<H",fv,48)[0]+7)&~7;result={}
    while p+24<=len(fv) and fv[p:p+24]!=b"\xff"*24:
        n=int.from_bytes(fv[p+20:p+23],"little");hs=24
        if fv[p+19]&1:
            require(n==0 and p+32<=len(fv),"unexpected extended FFS header")
            n=struct.unpack_from("<Q",fv,p+24)[0];hs=32
        require(hs<=n<=len(fv)-p,"invalid FFS range")
        if fv[p+18]!=0xf0:
            guid=UUID(bytes_le=fv[p:p+16]);require(guid not in result and expected[guid]==(fv[p+18],fv[p+hs:p+n]),"mismatched FFS content")
            result[guid]=fv[p:p+n]
        p=(p+n+7)&~7
    require(set(result)==set(expected),"incomplete FFS extraction")
    return result

def run(tag):
    p=g.package(tag);m=p.inspect(tag);v,ref,_,_=p.dispatch()
    dest=p.ids(tag)[3]
    actual=raw_ffs(v,read_bounded(dest/p.FD,4<<20))
    phys=raw_ffs(v,ref)
    old=raw_ffs(v,p.take(g.old.ids("osxa")[3]/p.FD,4<<20,"7144334c3e7f5bbfc2027c21bbbf97c794f1eac189791d8fe795a60684149264"))
    require({k for k in actual if actual[k]!=phys[k]}=={v.CORE,v.DIAG,v.EARLY_LOADER},"unexpected complete FFS changes versus CP20")
    expect={v.DIAG,v.EARLY_LOADER}
    if p.CORE_SHA!=g.old.CORE_SHA:expect.add(v.CORE)
    require({k for k in actual if actual[k]!=old[k]}==expect,"unexpected complete FFS changes versus osxa")
    dig={}
    for k,name in ((v.CORE,"core"),(v.DIAG,"launcher"),(v.EARLY_LOADER,"child")):
        built=bytearray(read_bounded(dest/"assembly"/(name+".ffs"),512<<10));stored=actual[k]
        require(built[23]==7 and stored[23]==0xf8,"wrong FFS state polarity")
        built[23]^=255;require(stored==built,"packaged full FFS differs from assembly")
        dig[name]={"guid":str(k),"bytes":len(stored),"on_image_sha256":p.cp.digest(stored),"module_sha256":m["sha256"]["driver" if name=="launcher" else name]}
    return {"image_sha256":m["sha256"]["image"],"fd_sha256":m["sha256"]["fd"],"on_image_ffs":dig,
            "all_other_full_ffs_identical_to_rooted20b_and_osxa":True,
            "core_changed_since_osxa":v.CORE in expect,"sec_and_ac6tail1_identical":True,"phone_submissions":0}

if __name__=="__main__":
    os.umask(0o077);os.environ["PATH"]=str(g.old.D/"mac-tools/bin")+os.pathsep+os.environ["PATH"]
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("--tag",required=True)
    print(json.dumps(run(a.parse_args().tag),indent=2))
