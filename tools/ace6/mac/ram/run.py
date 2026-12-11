#!/usr/bin/env python3
"""Build the RAM-only PLQ110 derivative in an existing Mac XNU development tree."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tempfile
import zipfile

from verify import verify

HERE = Path(__file__).resolve().parent
PROFILE = HERE if (HERE/"ram-only.json").is_file() else HERE.parents[3]/"devices/ace6/xnu26"
OLD = "33693502a66c508f648886f718b65436a015926d24cde42913982a823dfa38c5"
FILES = ("bsd/kern/bsd_init.c","bsd/dev/annibale/annibale_ufs.c","osfmk/arm64/loader_return.c",
         "osfmk/arm64/machine_routines.c")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def small(path, limit=2 << 20):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit,
            "missing, linked or oversized file " + path.name)
    return path.read_bytes()


def revision(path):
    return subprocess.check_output(["git","-C",str(path),"rev-parse","HEAD"],text=True).strip()


def profile():
    cfg = json.loads(small(PROFILE/"ram-only.json"))
    require(set(cfg["files"]) == set(FILES) and sha(small(PROFILE/"ram-only.patch")) == cfg["patch_sha256"],
            "source profile or patch checksum differs")
    return cfg


def prepared(src, cfg):
    originals, changed = {}, {}
    with tempfile.TemporaryDirectory(prefix="plq110-patch-") as scratch:
        stage = Path(scratch)
        subprocess.run(["git","init","--quiet",str(stage)],check=True)
        for rel in FILES:
            target = src/rel
            require(target.resolve() == src.resolve()/rel,"unexpected linked source path")
            old = small(target)
            require(sha(old) == cfg["files"][rel]["old"],"preserving different source file " + rel)
            originals[rel] = old
            temp = stage/rel
            temp.parent.mkdir(parents=True,exist_ok=True)
            temp.write_bytes(old)
        subprocess.run(["git","-C",str(stage),"-c","core.autocrlf=false","apply","--whitespace=nowarn",
                        str(PROFILE/"ram-only.patch")],check=True)
        for rel in FILES:
            changed[rel] = small(stage/rel)
            require(sha(changed[rel]) == cfg["files"][rel]["new"],"patched output differs: " + rel)
    return originals,changed


def replace(path, data):
    mode = stat.S_IMODE(path.stat().st_mode)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            f.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        temp.chmod(mode)
        os.replace(temp,path)
    finally:
        temp.unlink(missing_ok=True)


def restore_kernel(kernel, previous):
    require(not kernel.is_symlink(),"preserving unexpected linked output")
    if not kernel.exists():
        with kernel.open("xb") as f:
            f.write(previous)
        return
    require(kernel.is_file() and kernel.stat().st_size <= 48_000_000,"unexpected linked output size")
    if kernel.read_bytes() != previous:
        replace(kernel,previous)


def restore(src, run, cfg, names=FILES):
    conflicts = []
    for rel in names:
        target = src/rel
        require(target.resolve() == src.resolve()/rel,"unexpected linked restore path")
        original = small(run/"originals"/rel)
        require(sha(original) == cfg["files"][rel]["old"],"backup checksum differs: " + rel)
        current = sha(small(target))
        if current == cfg["files"][rel]["new"]:
            replace(target,original)
        elif current != cfg["files"][rel]["old"]:
            conflicts.append(rel)
    require(not conflicts,"local edits left untouched during restore: " + ", ".join(conflicts))


@contextmanager
def overlay(src, run, cfg):
    originals,changed = prepared(src,cfg)
    applied = []
    for rel in FILES:
        copy = run/"originals"/rel
        copy.parent.mkdir(parents=True,exist_ok=True)
        copy.write_bytes(originals[rel])
    try:
        for rel in FILES:
            require(small(src/rel) == originals[rel],"source changed before build: " + rel)
            replace(src/rel,changed[rel])
            applied.append(rel)
        yield
    finally:
        restore(src,run,cfg,reversed(applied))


def stage_port(work, destination, src, cfg):
    """Give the upstream pre-make source sync the same inputs as the compiler."""
    copy_file = os.link if work.stat().st_dev == destination.stat().st_dev else shutil.copy2
    for layer in (Path("xnu/files"), Path("xnu26/files")):
        local = destination.resolve()/layer
        shutil.copytree(work/layer, local, symlinks=True, copy_function=copy_file)
        for rel in FILES:
            path = local/rel
            if not path.exists() and not path.is_symlink():
                continue
            require(path.resolve() == local/rel and sha(small(path)) == cfg["files"][rel]["old"],
                    "unexpected port overlay source " + str(layer/rel))
            data = small(src/rel)
            require(sha(data) == cfg["files"][rel]["new"], "RAM source differs: " + rel)
            # Atomic replacement also detaches this file from its original hard link.
            replace(path, data)
    for script in ("build-macos.sh", "env-macos.sh", "xcrun"):
        shutil.copy2(work/"xnu26"/script, destination/"xnu26"/script)


@contextmanager
def source_lock(src):
    # Only macOS builds mutate this tree. Hold the same lock during manual
    # recovery, without creating a lock file in the previous checkout.
    if platform.system() != "Darwin":
        yield
        return
    import fcntl
    fd = os.open(src, os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("another RAM build or restore is using this XNU tree") from exc
        yield
    finally:
        os.close(fd)


def build(workspace, work, src, cfg):
    require(platform.system() == "Darwin","this build requires the Mac with the previous Xcode build")
    require(revision(work) == cfg["port_commit"] and revision(src) == cfg["xnu_commit"],"unexpected source revision")
    board = "bsd/dev/annibale/annibale_input.c"
    for path in (work/"xnu/files"/board,src/board):
        require(sha(small(path)) == cfg["existing_board_source_sha256"],"existing PLQ110 board patch differs")
    kernel = src/"BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
    previous = small(kernel,48_000_000)
    require(sha(previous) == OLD,"expected the previous Mac build output; preserving this tree")
    require(not (work/"xnu-deps/build/ath12k/out/ath12k.o").exists(),"cached K90 Wi-Fi object present")
    subprocess.run(["xcrun","--sdk","iphoneos","--show-sdk-path"],check=True,stdout=subprocess.DEVNULL)
    make = shutil.which("gmake")
    require(make is not None,"GNU make (gmake) not found")
    outbase = workspace/"out/ace6/mac-build"
    outbase.mkdir(parents=True,exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="ram-",dir=outbase))
    print("Build logs and saved inputs:",run,flush=True)
    private_bin = run/"host-bin"
    private_bin.mkdir()
    nproc = private_bin/"nproc"
    nproc.write_text("#!/bin/sh\nexec /usr/sbin/sysctl -n hw.logicalcpu\n",encoding="ascii")
    nproc.chmod(0o755)
    env = dict(os.environ,NO_WIFI="1",MACHINE="BCM2837",KERNEL_CONFIG="DEVELOPMENT",MAKE=make,
               XNU26_SRC=str(src),XNU26_DEPS=str(work/"xnu-deps/26"),PATH=str(private_bin)+":"+os.environ["PATH"])
    output = run/"ace6-xnu26-candidate.bin"
    (run/"previous-kernel.bin").write_bytes(previous)
    try:
        with overlay(src,run,cfg), tempfile.TemporaryDirectory(dir=run,prefix="port-") as temporary:
            staged = Path(temporary)
            stage_port(work,staged,src,cfg)
            with (run/"build.log").open("wb") as log:
                code = subprocess.run(["bash","xnu26/build-macos.sh"],cwd=staged,env=env,
                                      stdout=log,stderr=subprocess.STDOUT).returncode
            require(code == 0,"kernel build failed; see build.log in the printed directory")
            for rel in FILES:
                require(sha(small(src/rel)) == cfg["files"][rel]["new"],
                        "build replaced a RAM source: " + rel)
            data = small(kernel,48_000_000)
            require(sha(data) != OLD,"linker returned the old kernel")
            output.write_bytes(data)
    finally:
        # Keep the pristine linked reference and make restored sources newer than
        # the intermediate objects. A subsequent baseline make recompiles them.
        restore_kernel(kernel,previous)
        for rel in FILES:
            if sha(small(src/rel)) == cfg["files"][rel]["old"]:
                os.utime(src/rel,None)
    new = sha(small(output,48_000_000))
    try:
        binary = verify(output)
        error = None
    except (ValueError,KeyError) as e:
        binary, error = None, str(e)
    receipt = dict(build="PLQ110 single-CPU RAM diagnostic",kernel_sha256=new,previous_sha256=OLD,
                   apple_base=cfg["xnu_commit"],port_base=cfg["port_commit"],patch_sha256=cfg["patch_sha256"],
                   NO_WIFI=1, binary_review=binary, review_error=error, device_boot=False, cleared_for_boot=False)
    (run/"review.json").write_text(json.dumps(receipt,indent=2)+"\n",encoding="utf-8")
    (run/"SHA256SUMS").write_text(new+"  "+output.name+"\n",encoding="ascii")
    archive = run/("ace6-PLQ110-ram-kernel-"+new[:12]+".zip")
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED) as z:
        for path in (output,run/"SHA256SUMS",run/"review.json",PROFILE/"ram-only.json",PROFILE/"ram-only.patch"):
            z.write(path,path.name)
    with zipfile.ZipFile(archive) as z:
        require(z.testzip() is None and sha(z.read(output.name)) == new,"return archive verification failed")
    print("Return this private archive:",archive,flush=True)
    require(error is None,"binary review needs inspection: " + str(error))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace",required=True,type=Path,help="the restored ace6-work directory")
    p.add_argument("--kernel-worktree",type=Path,help="override the existing isolated port worktree")
    p.add_argument("--xnu-src",type=Path,help="override the prepared Apple XNU source directory")
    p.add_argument("--check",action="store_true",help="verify both source states without changing the workspace")
    p.add_argument("--restore",type=Path,help="recover the four source files after an interrupted build")
    a=p.parse_args()
    workspace = a.workspace.resolve()
    work = (a.kernel_worktree or workspace/"out/ace6/kernel-src").resolve()
    src = (a.xnu_src or work/"xnu-src/xnu-12377.121.6").resolve()
    cfg=profile()
    if a.restore:
        with source_lock(src):
            restore(src,a.restore.resolve(),cfg)
        print("Restored sources whose contents still matched the patch.")
    elif a.check:
        prepared(src,cfg)
        print("Verified all four original and patched source files without changing them.")
    else:
        with source_lock(src):
            build(workspace,work,src,cfg)


if __name__ == "__main__":
    try:
        main()
    except (OSError,ValueError,subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
