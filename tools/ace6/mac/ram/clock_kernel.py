"""Build a private, boot-CPU-only clock/cache diagnostic using a verified XNU object tree.

The old RAM-only image must relink identically outside its LC_UUID. The reference
source and object tree are locked and never written. Publication is out of scope.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import struct
import subprocess
import tempfile

import run as ram
from irq_replay import PIN, require
from verify import MachO

BOARD = ram.PROFILE
FILES = ("osfmk/arm/cpuid.c", "osfmk/arm64/machine_routines.c", "osfmk/arm64/loader_return.c")
ARCHIVES = "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
# These locally generated files encode absolute paths. Never execute an unknown local build recipe.
RECIPES = {
    "compile_commands.json": "e9e1458e8c835ea85b77ea677e48f6aa525ffcf211bfe8c4c538ea84e5730015",
    ".LDFLAGS": "4b0f6b8d24d942d7dbf2dc4f687df5a3f033e19ac2afb3a5332ba696b2199ea5",
    "link.filelist": "7e35ae194c41d9729b7843bb613f5d854b0267135eaf5ea29ac0bcd99b93d2c9",
    ARCHIVES: "11b0c9a4a6422ebde165d1abe1ec972a7e945e48a3fd8a9b0d1841d3f8c74c9e",
}
DEFINE = "PLQ110_SINGLE_CPU_CLOCK_RETURN_DIAGNOSTIC"
MACH = "mach.plq110.clock"
LIMIT = 48_000_000


def load_profile():
    cfg = json.loads(ram.small(BOARD/"clock-return.json"))
    require(cfg["format"] == 1 and not cfg["device_boot_authorized"] and cfg["define"] == DEFINE and
            cfg["reference_sha256"] == PIN and set(cfg["files"]) == set(FILES) and
            cfg["patch_sha256"] == ram.sha(ram.small(BOARD/"clock-return.patch")), "unexpected clock profile")
    return cfg


def privately_patch(src, out, cfg, ram_cfg):
    old, previous = ram.prepared(src, ram_cfg)
    del old
    stage = out/"patched"
    stage.mkdir(mode=0o700)
    # --no-index applies only inside stage. Give git an explicit private working tree.
    subprocess.run(["git", "init", "--quiet", str(stage)], check=True)
    for rel in FILES:
        require((src/rel).resolve() == src/rel, "unexpected linked source")
        data = previous[rel] if rel in previous else ram.small(src/rel)
        require(ram.sha(data) == cfg["files"][rel][0], "changed input preserved: " + rel)
        dest = stage/rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    subprocess.run(["git", "-C", str(stage), "-c", "core.autocrlf=false", "apply",
                    "--whitespace=nowarn", str(BOARD/"clock-return.patch")], check=True)
    for rel in FILES:
        require(ram.sha(ram.small(stage/rel)) == cfg["files"][rel][1], "unexpected patched file: " + rel)
    return stage


def uuid_span(raw):
    require(len(raw) >= 32 and struct.unpack_from("<II", raw) == (0xfeedfacf, 0x100000c) and
            struct.unpack_from("<I",raw,12)[0] == 2, "expected ARM64 Mach-O executable")
    n, length = struct.unpack_from("<II",raw,16)
    require(0 < n <= 512 and length <= len(raw)-32, "load commands exceed file")
    p, span = 32, None
    for _ in range(n):
        require(p+8 <= 32+length, "truncated command")
        op,size = struct.unpack_from("<II",raw,p)
        require(size >= 8 and p+size <= 32+length, "invalid load command")
        if op == 0x1b:
            require(size == 24 and span is None, "ambiguous LC_UUID")
            span = (p+8,p+24)
        p += size
    require(p == 32+length and span is not None, "no unique LC_UUID")
    return span


def compare_relink(ref, linked):
    a,b = uuid_span(ref)
    require(uuid_span(linked) == (a,b) and len(ref) == len(linked) and
            memoryview(ref)[:a] == memoryview(linked)[:a] and memoryview(ref)[b:] == memoryview(linked)[b:],
            "reference relink differs outside the Mach-O UUID")
    return {"other_bytes_equal": True, "bytes": len(ref), "uuid_offset": hex(a),
            "reference_uuid":ref[a:b].hex(), "linked_uuid":linked[a:b].hex()}


def named_recipes(obj):
    r = {key: ram.small(obj/key, 16<<20) for key in RECIPES}
    require(all(ram.sha(r[k]) == v for k,v in RECIPES.items()), "unreviewed cached Xcode command files")
    return r


def run_logged(argv, cwd, env, out):
    with out.open("ab", buffering=0) as log:
        subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log,
                       stderr=subprocess.STDOUT, check=True)


def sources():
    here = Path(__file__).resolve().parent
    named = [here/n for n in ("clock_kernel.py","clock_kernel_replay.py","run.py","verify.py","irq_replay.py")]
    named += [BOARD/n for n in ("clock-return.json","clock-return.patch","ram-only.json","ram-only.patch")]
    return {p.name:ram.sha(ram.small(p)) for p in named}


def build(source, reference, output_parent):
    source, reference, parent = map(lambda p: Path(p).resolve(strict=True), (source,reference,output_parent))
    allowed_parent = Path(__file__).resolve().parents[4]/"out/ace6/mac-build"
    require(parent == allowed_parent.resolve() and platform.system() == "Darwin", "requires the private Mac build directory")
    require(not parent.is_relative_to(source) and not source.is_relative_to(parent), "build directory overlaps source tree")
    cfg, old_cfg = load_profile(), ram.profile()
    ref = ram.small(reference,LIMIT)
    require(ram.sha(ref) == PIN and ram.revision(source) == old_cfg["xnu_commit"], "incorrect reference image or XNU revision")
    obj = source/"BUILD/obj/DEVELOPMENT_ARM64_BCM2837"
    with ram.source_lock(source):
        recipes = named_recipes(obj)
        out = Path(tempfile.mkdtemp(prefix="clock-kernel-",dir=parent))
        stage = privately_patch(source,out,cfg,old_cfg)
        # Isolate compiler and linker temporaries. No output flag targets the source or its object tree.
        tmp = out/"tmp"
        tmp.mkdir()
        env = dict(os.environ, ZERO_AR_DATE="1", TMPDIR=str(tmp))
        cc = subprocess.check_output(["xcrun","--find","clang"], text=True).strip()
        db = json.loads(recipes["compile_commands.json"])
        old_list = recipes["link.filelist"].decode().splitlines()
        require(len(old_list) == len(set(old_list)) == 1167, "cached link order changed")
        new_list = list(old_list)
        for rel in FILES:
            matches = [r for r in db if r["file"] == str(source/rel)]
            require(len(matches) == 1, "missing or duplicate compilation entry " + rel)
            r, name = matches[0], Path(rel).with_suffix(".o").name
            a = list(r["arguments"])
            require(a[0] == cc and a.count("-c") == a.count("-o") == a.count(str(source/rel)) == 1 and
                    a[a.index("-o")+1] == name and Path(r["directory"]) == obj/"osfmk/DEVELOPMENT" and
                    not any(x.startswith(("-MF","-MJ","-MD","-MMD","-save-temps","-fprofile","-serialize-diagnostics","@"))
                            for x in a), "unexpected compiler inputs or side effects")
            a[a.index(str(source/rel))] = str(stage/rel)
            a[a.index("-o")+1] = str(out/name)
            a.extend(["-D"+DEFINE+"=1", "-fdebug-prefix-map="+str(stage)+"=/PLQ110-DIAGNOSTIC"])
            run_logged(a,r["directory"],env,out/("cc-"+name+".log"))
            previous = str(obj/"osfmk/DEVELOPMENT"/name)
            require(new_list.count(previous) == 1, "expected original object once")
            new_list[new_list.index(previous)] = str(out/name)
        listing = out/"diag.filelist"
        listing.write_text("\n".join(new_list)+"\n")
        flags = shlex.split(recipes[".LDFLAGS"].decode().strip("\0\n"))
        libs = shlex.split(recipes[ARCHIVES].decode())
        require(flags[-1] == "-lcc_kext" and "-o" not in flags and flags[0].endswith("/clang++"), "unexpected linker flags")

        def link(lst, base):
            args = flags[:-1] + ["-Wl,-reproducible", "-Wl,-oso_prefix,.", "-filelist", str(lst)] + [
                str(obj/i) for i in ("lastkerneldataconst.o","lastkernelconstructor.o","nonlto.o","version.o")
            ] + ["-o",base+".unstripped"] + flags[-1:] + libs
            run_logged(args, out, env, out/(base+".link.log"))
            run_logged(["xcrun","strip","-S",base+".unstripped","-o",base+".bin"], out, env, out/(base+".strip.log"))
            return ram.small(out/(base+".bin"),LIMIT)

        old = link(obj/"link.filelist","baseline")
        compare = compare_relink(ref,old)
        a = ram.sha(link(listing,MACH))
        b = ram.sha(link(listing,MACH))
        require(a == b and a != PIN, "diagnostic relink was unstable or did not change")
        from clock_kernel_replay import review
        proof = review(MachO(out/(MACH+".bin")),MachO(reference))
        verify = dict(profile="PLQ110 boot CPU host-only clock diagnostic", kernel_sha256=a,
                      reference_sha256=PIN, reference_cache_relink_sha256=ram.sha(old),reference_compare=compare,
                      two_same_path_links_identical=True, device_boot_authorized=False, xnu_revision=old_cfg["xnu_commit"],
                      patch_sha256=cfg["patch_sha256"], recipes=RECIPES, clock_files=cfg["files"],
                      tool_source_sha256=sources(), normalized_linker_debug_paths=True,
                      clang_version=subprocess.check_output([cc,"--version"],text=True).splitlines()[0], replay=proof)
        (out/"report.json").write_text(json.dumps(verify,indent=2,sort_keys=True)+"\n")
        return out,verify


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",required=True);p.add_argument("--reference",required=True)
    p.add_argument("--output-parent",required=True)
    p.add_argument("--independent-build",action="store_true",help="compile and link again in a second new directory")
    a=p.parse_args()
    out,proof = build(a.source,a.reference,a.output_parent)
    result={"directory":str(out), "sha256":proof["kernel_sha256"],"device_boot_authorized":False}
    if a.independent_build:
        other,replica=build(a.source,a.reference,a.output_parent)
        require(out!=other and proof==replica and
                ram.small(out/(MACH+".bin"),LIMIT)==ram.small(other/(MACH+".bin"),LIMIT),
                "second independent compilation or link did not reproduce the image and evidence")
        result.update(independent_directory=str(other),independent_full_file_equal=True)
        (out/"independent-build.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
