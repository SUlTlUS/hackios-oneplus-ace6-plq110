#!/usr/bin/env python3
"""Clone ios-volumes-sm4yz_r6 and add V54.Default.plist / V54.Touch.plist into md1."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "hackios-xnu-userland/tools/apfs"))

import apfs_reader
import ios_volumes as iv
import launchd_volumes as lv


def main():
    src_dir = ROOT / "out/ace6/mac-build/ios-volumes-sm4yz_r6"
    src_md0 = src_dir / "ace6-ios-md0.apfs"
    src_md1 = src_dir / "ace6-ios-md1.apfs"
    src_man = json.loads((src_dir / "manifest.json").read_text())

    v = apfs_reader.Container(str(src_md1)).volumes()[0]
    out = Path(tempfile.mkdtemp(prefix="ios-volumes-v54-", dir=ROOT / "out/ace6/mac-build"))
    work = Path(tempfile.mkdtemp(prefix="md1-extract-", dir=out))
    root_dst = work / "root"
    root_dst.mkdir(mode=0o755)
    os.chmod(root_dst, 0o755)

    dirs = {"/": v.inode(2).mode & 0o777}
    files = {}
    links = {}

    def walk(ino_id, rel, dst):
        for entry in v.dir_entries(ino_id):
            name, child_id = (entry[0], entry[1]) if isinstance(entry, tuple) else (entry.name, entry.file_id)
            if name in (".", ".."):
                continue
            crel = f"{rel}/{name}" if rel else f"/{name}"
            cdst = dst / name
            ino = v.inode(child_id)
            mode = ino.mode & 0o7777
            if ino.is_dir:
                cdst.mkdir(mode=mode or 0o755, exist_ok=True)
                walk(child_id, crel, cdst)
                os.chmod(cdst, mode or 0o755)
                dirs[crel] = (mode or 0o755) & 0o777
            elif ino.is_link:
                target = ino.symlink_target_bytes().decode("utf-8")
                os.symlink(target, cdst)
                links[crel] = target
            elif ino.is_reg:
                data = ino.contents()
                cdst.write_bytes(data)
                os.chmod(cdst, mode or 0o644)
                files[crel] = (hashlib.sha256(data).hexdigest(), mode)
            else:
                raise RuntimeError(f"Unsupported inode at {crel}: {oct(ino.mode)}")

    walk(2, "", root_dst)
    os.chmod(root_dst, dirs["/"])

    for kind in ("Default.plist", "Touch.plist"):
        src_p = root_dst / "EventTimingProfiles" / f"V57.{kind}"
        dst_p = root_dst / "EventTimingProfiles" / f"V54.{kind}"
        data = src_p.read_bytes()
        dst_p.write_bytes(data)
        os.chmod(dst_p, 0o644)
        files[f"/EventTimingProfiles/V54.{kind}"] = (hashlib.sha256(data).hexdigest(), 0o644)

    md0_img = out / "ace6-ios-md0.apfs"
    shutil.copy2(src_md0, md0_img)
    md1_img = out / "ace6-ios-md1.apfs"
    mk_out = lv._run([
        sys.executable, str(iv.APFS_TOOLS / "mkapfs.py"),
        "-z", "--plain", "fw", "--blocks", str(iv.MD1_BLOCKS), "--time", str(iv.APFS_TIME),
        "-o", str(md1_img), f"PLQ110iOS={root_dst}",
    ]).decode(errors="replace").strip()

    v2 = apfs_reader.Container(str(md1_img)).volumes()[0]
    for path, mode in dirs.items():
        hit = v2.lookup(path)
        assert hit is not None, f"Missing dir {path}"
        ino2 = v2.inode(hit[0])
        assert ino2.is_dir and (ino2.mode & 0o777) == mode, f"Dir mode mismatch {path}: {oct(ino2.mode)} vs {oct(mode)}"
    assert (v2.inode(2).mode & 0o777) == 0o755, f"Root dir not 0755: {oct(v2.inode(2).mode)}"
    for path, (sha, mode) in files.items():
        hit = v2.lookup(path)
        assert hit is not None, f"Missing {path}"
        ino2 = v2.inode(hit[0])
        assert hashlib.sha256(ino2.contents()).hexdigest() == sha, f"SHA mismatch {path}"
        assert (ino2.mode & 0o777) == (mode & 0o777), f"Mode mismatch {path}"
    for path, target in links.items():
        hit = v2.lookup(path)
        assert hit is not None, f"Missing link {path}"
        ino2 = v2.inode(hit[0])
        assert ino2.is_link and ino2.symlink_target_bytes().decode("utf-8") == target

    iv._verify_metal_job_configs(md1_img)
    shutil.rmtree(work)

    md0_data = md0_img.read_bytes()
    md1_data = md1_img.read_bytes()
    manifest = dict(src_man)
    manifest.update({
        "directory": str(out),
        "md0_path": str(md0_img),
        "md0_sha256": lv._sha(md0_data),
        "md0_bytes": len(md0_data),
        "md1_path": str(md1_img),
        "md1_sha256": lv._sha(md1_data),
        "md1_bytes": len(md1_data),
        "mkapfs_output": mk_out.splitlines()[-1] if mk_out else "",
        "note": "Cloned from ios-volumes-sm4yz_r6 with V54.Default.plist and V54.Touch.plist added",
    })
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({
        "directory": str(out),
        "files": len(files),
        "links": len(links),
        "md0_sha256": manifest["md0_sha256"],
        "md1_sha256": manifest["md1_sha256"],
        "mkapfs": manifest["mkapfs_output"],
    }, indent=2))


if __name__ == "__main__":
    main()
