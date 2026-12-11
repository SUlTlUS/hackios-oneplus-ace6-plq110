"""Build the PLQ110 resident EFI menu and exercise its entry point on macOS."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

src = Path(__file__).resolve().parent
root = src.parents[2]
tools = root / "out/ace6/mac-tools/llvm-mingw-20261202-ucrt-macos-universal/bin"
include = root / "hackios-xnu-kernel/xnuloader"
out = Path(tempfile.mkdtemp(prefix="resident-menu-", dir=root / "out/ace6/mac-build"))
common = ["-std=c11","-Wall","-Wextra","-Werror","-fshort-wchar","-I"+str(include)]
def run(args): subprocess.run(list(map(str,args)),check=True,cwd=out)

run(["/usr/bin/clang",*common,src/"test_menu.c","-o","test-menu"])
run([out/"test-menu"])
run([tools/"clang","--target=aarch64-unknown-windows","-ffreestanding","-fno-builtin",
     "-fno-stack-protector","-mgeneral-regs-only","-Os",*common,"-c",src/"menu.c","-o","menu.obj"])
run([tools/"lld-link","/subsystem:efi_application","/entry:efi_main","/nodefaultlib",
     "/timestamp:0","/out:plq110-menu.efi","menu.obj"])
b = (out/"plq110-menu.efi").read_bytes()
off = struct.unpack_from("<I",b,60)[0]
assert b[off:off+4] == b"PE\0\0" and struct.unpack_from("<H",b,off+4)[0] == 0xaa64
assert struct.unpack_from("<H",b,off+24+68)[0] == 10
manifest = {"sha256":hashlib.sha256(b).hexdigest(),"bytes":len(b),"format":"ARM64 EFI application",
            "signed":False,"device_tested":False,"firmware_registration_verified":False}
(out/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
print(out/"plq110-menu.efi");print(json.dumps(manifest))
