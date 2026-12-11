"""Offline-only PLQ110 board menu for the B layout. No install or device commands."""
import argparse,json,os,struct
from pathlib import Path
import smoke as s

def sources():
    ui=s.ui_sources()
    return {**ui,"Diagnostic.c":(s.HERE/"board_b.c").read_bytes(),
            "BoardState.h":(s.HERE/"board_b_state.h").read_bytes()}
def verify(folder):
    info=s.envelope(folder);src=sources();uid=s.token(src)
    d=(folder/"driver.efi").read_bytes();b=(folder/"menu.img").read_bytes()
    s.require(len(b)<=0x6000000 and struct.unpack_from("<I",b,40)[0]==4 and
              info["ramdisk_bytes"]==0 and b"PLQ110 B MENU "+uid.encode() in d and
              b"Not started: no verified route to A." in d and b"Not started: no verified XNU image." in d,
              "not the fail-closed B layout build")
    return {**info,"menu_build_id":uid,"format":"Android boot v4",
            "intended_layout":"menu B, Android A (not detected at runtime)",
            "source_sha256":{k:s.digest(v) for k,v in sorted(src.items())},
            "xnu_payload":False,"os_handoff":False,"avb_signed":False,"cold_boot_verified":False}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True);sub.add_parser("build")
    v=sub.add_parser("verify");v.add_argument("folder",type=Path)
    a=parser.parse_args()
    if a.action=="build":
        folder=s.build(sources,verify,"bmenu")
        out=folder/"plq110-b-menu-only.img";os.link(folder/"menu.img",out)
        print(out)
    else:
        info=verify(a.folder);named=a.folder/"plq110-b-menu-only.img"
        s.require(info==json.loads((a.folder/"review.json").read_text()) and
                  s.digest(named.read_bytes())==info["image_sha256"],"image/report mismatch")
        print(json.dumps(info,indent=2))
if __name__=="__main__":
    os.umask(0o077);os.environ["PATH"]=str(s.BASE/"mac-tools/bin")+os.pathsep+os.environ["PATH"];main()
