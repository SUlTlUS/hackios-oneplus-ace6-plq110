"""Standalone PLQ110 base-object builder for fresh clones without historical mac-build caches.

Reconstructs the 23 non-upstream base objects (12 patched XNU core files, 9 k90-gpu
objects, S3910 touch/button input, and k90_input) directly from:
  - upstream xnu-12377.121.6 + BUILD/obj/DEVELOPMENT_ARM64_BCM2837/{link.filelist,compile_commands.json}
  - devices/ace6/xnu26/plq110-base.patch
  - devices/ace6/xnu26/{k90-gpu/, plq110-input.c, plq110-s3910-*, irq-handoff-reset-launchd.c, plq110-bsd-screen.*, plq110-progress-screen.inc}
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

import entry_kernel as entry
import launchd_kernel as launchd
import userspace_evidence as e
import userspace_evidence_witness as witness

BASE_PATCH = entry.BOARD / "plq110-base.patch"

PATCHED_FILES = (
    "osfmk/arm/cpuid.c",
    "osfmk/arm64/arm_vm_init.c",
    "osfmk/kern/startup.c",
    "osfmk/arm/arm_init.c",
    "bsd/kern/bsd_init.c",
    "bsd/kern/kern_exec.c",
    "bsd/dev/arm/systemcalls.c",
    "pexpert/arm/pe_init.c",
    "osfmk/console/video_console.c",
    "osfmk/arm64/start.s",
    "osfmk/arm64/gic_v3_irq.c",
    "osfmk/arm64/loader_return.c",
    "iokit/Kernel/GenericARMPE.cpp",
)

# (rel_source, out_obj_name, subdir_hint, extra_flags)
PATCHED_OBJECTS = (
    ("osfmk/arm/cpuid.c", "cpuid.o", "osfmk/DEVELOPMENT", ("-DPLQ110_SINGLE_CPU_CLOCK_RETURN_DIAGNOSTIC=1",)),
    ("osfmk/arm64/arm_vm_init.c", "arm_vm_init.o", "osfmk/DEVELOPMENT", ()),
    ("osfmk/kern/startup.c", "startup.o", "osfmk/DEVELOPMENT", ()),
    ("osfmk/arm/arm_init.c", "arm_init.o", "osfmk/DEVELOPMENT", ()),
    ("bsd/kern/bsd_init.c", "bsd_init.o", "bsd/DEVELOPMENT", ()),
    ("bsd/kern/kern_exec.c", "kern_exec.o", "bsd/DEVELOPMENT", ()),
    ("bsd/dev/arm/systemcalls.c", "systemcalls.o", "bsd/DEVELOPMENT", ("-DPLQ110_STAGE0_READONLY_WITNESS=1",)),
    ("pexpert/arm/pe_init.c", "pe_init.o", "pexpert/DEVELOPMENT", ()),
    ("osfmk/console/video_console.c", "video_console.o", "osfmk/DEVELOPMENT", ()),
    ("osfmk/arm64/start.s", "start.o", "osfmk/DEVELOPMENT", ()),
    ("osfmk/arm64/gic_v3_irq.c", "gic_v3_irq.o", "osfmk/DEVELOPMENT", ()),
    ("osfmk/arm64/loader_return.c", "loader_return.o", "osfmk/DEVELOPMENT", ("-DPLQ110_SINGLE_CPU_CLOCK_RETURN_DIAGNOSTIC=1",)),
)

K90_GPU_OBJECTS = (
    ("bsd/dev/adreno8/adreno8_bo.c", "adreno8_bo.o", "bsd/DEVELOPMENT"),
    ("bsd/dev/adreno8/adreno8_hfi.c", "adreno8_hfi.o", "bsd/DEVELOPMENT"),
    ("bsd/dev/adreno8/adreno8_rpmh.c", "adreno8_rpmh.o", "bsd/DEVELOPMENT"),
    ("bsd/dev/annibale/annibale_rpmh.c", "annibale_rpmh.o", "bsd/DEVELOPMENT"),
    ("bsd/dev/annibale/annibale_cpufreq.c", "annibale_cpufreq.o", "bsd/DEVELOPMENT"),
    ("bsd/dev/annibale/annibale_gpu_dispatch.c", "annibale_gpu_dispatch.o", "bsd/DEVELOPMENT"),
    ("iokit/Kernel/AnnibaleGPU.cpp", "AnnibaleGPU.cpo", "iokit/DEVELOPMENT"),
    ("iokit/Kernel/MiniIOSurface.cpp", "MiniIOSurface.cpo", "iokit/DEVELOPMENT"),
    ("iokit/Kernel/MiniM2Scaler.cpp", "MiniM2Scaler.cpo", "iokit/DEVELOPMENT"),
)


def _prepend_include(args: list[str], inc_dir: Path) -> list[str]:
    out = list(args)
    try:
        idx = out.index("-I")
    except ValueError:
        idx = len(out)
    out[idx:idx] = ["-I", str(inc_dir)]
    return out


def find_ath12k(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        p = explicit.expanduser().resolve()
        e.require(p.is_file(), f"missing --ath12k object: {p}")
        return p
    env_p = os.environ.get("ACE6_ATH12K_OBJ")
    if env_p:
        p = Path(env_p).expanduser().resolve()
        e.require(p.is_file(), f"missing ACE6_ATH12K_OBJ: {p}")
        return p
    for cand in (
        e.ROOT / "hackios-xnu-kernel/xnu-deps/build/ath12k/out/ath12k.o",
        witness.SOURCE.parents[1] / "xnu-deps/build/ath12k/out/ath12k.o",
        e.BUILD / "launchd-kernel-tf71qzdc/ath12k.o",
    ):
        if cand.is_file():
            return cand
    return None


def build_base(out: Path, db: list[dict], cc: str, env: dict[str, str],
               ath12k_obj: Path | None = None) -> tuple[list[str], Path, dict[str, str]]:
    """Build standalone base objects into out/base and return (os_filelist, generic_arm_pe_src, anchors)."""
    base_dir = out / "base"
    base_src = base_dir / "src"
    headers_dir = base_dir / "headers"
    base_src.mkdir(parents=True, exist_ok=True)
    headers_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(entry.BOARD / "plq110-bsd-screen-ext.h", headers_dir / "plq110-bsd-screen.h")
    shutil.copy2(entry.BOARD / "plq110-bsd-screen-ext.inc", headers_dir / "plq110-bsd-screen.inc")

    # 1. Stage the 13 upstream XNU files and apply plq110-base.patch
    e.require(BASE_PATCH.is_file(), f"missing {BASE_PATCH}")
    for rel in PATCHED_FILES:
        dst = base_src / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(witness.SOURCE / rel, dst)
    subprocess.run(
        ["patch", "-p1", "-i", str(BASE_PATCH.resolve())],
        cwd=base_src, check=True, stdout=subprocess.DEVNULL,
    )
    shutil.copy2(
        entry.BOARD / "irq-handoff-reset-launchd.c",
        base_src / "osfmk/arm64/irq-handoff-reset.c",
    )

    # 2. Stage k90-gpu files and apply PLQ110 Adreno 830 platform checks
    for rel in launchd.K90_GPU_FILES:
        dst = base_src / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((launchd.K90_GPU / rel).read_bytes())

    gdisp_p = base_src / "bsd/dev/annibale/annibale_gpu_dispatch.c"
    gdisp_txt = gdisp_p.read_text()
    gdisp_anchor = "extern bool AnnibaleGPUStart(void);"
    e.require(gdisp_txt.count(gdisp_anchor) == 1, "unexpected annibale_gpu_dispatch.c")
    gdisp_txt = gdisp_txt.replace("annibale_platform_is_annibale()", "plq110_adreno830_platform()")
    gdisp_txt = gdisp_txt.replace(
        gdisp_anchor,
        gdisp_anchor + "\nextern bool plq110_board_profile(void);\n"
        "static inline bool plq110_adreno830_platform(void) {\n"
        "\treturn annibale_platform_is_annibale() || plq110_board_profile();\n"
        "}",
        1,
    )
    gdisp_p.write_text(gdisp_txt)

    agpu_p = base_src / "iokit/Kernel/AnnibaleGPU.cpp"
    agpu_txt = agpu_p.read_text()
    agpu_sub_txt = (witness.SOURCE / "iokit/Kernel/AnnibaleGPUSubmit.inc").read_text()
    agpu_anchor = "bool annibale_platform_is_annibale(void);"
    e.require(agpu_txt.count(agpu_anchor) == 1, "unexpected AnnibaleGPU.cpp")
    agpu_txt = agpu_txt.replace("annibale_platform_is_annibale()", "plq110_adreno830_platform()")
    agpu_sub_txt = agpu_sub_txt.replace("annibale_platform_is_annibale()", "plq110_adreno830_platform()")
    agpu_txt = agpu_txt.replace(
        agpu_anchor,
        agpu_anchor + "\nbool plq110_board_profile(void);\n"
        "static inline bool plq110_adreno830_platform(void) {\n"
        "\treturn annibale_platform_is_annibale() || plq110_board_profile();\n"
        "}",
        1,
    )
    agpu_p.write_text(agpu_txt)
    (base_src / "iokit/Kernel/AnnibaleGPUSubmit.inc").write_text(agpu_sub_txt)

    # 3. Stage S3910 touch/button input (annibale_goodix.c) and k90_input.c
    ann_dir = base_src / "bsd/dev/annibale"
    ann_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(entry.BOARD / "plq110-input.c", ann_dir / "annibale_goodix.c")
    shutil.copy2(entry.BOARD / "plq110-s3910-geni.h", ann_dir / "plq110-s3910-geni.h")
    shutil.copy2(entry.BOARD / "plq110-s3910-runtime.inc", ann_dir / "plq110-s3910-runtime.inc")

    in_rel = Path("bsd/dev/annibale/annibale_input.c")
    in_txt = (witness.SOURCE / in_rel).read_text()
    e.require(in_txt.count("\tannibale_ufs_init();") == 1, "unexpected annibale_input.c")
    (ann_dir / "k90_input.c").write_text(
        in_txt.replace("\tannibale_ufs_init();", "\t/* UFS already initialized before PLQ110 services. */", 1)
    )

    # 4. Compile all base objects
    built_by_name: dict[str, str] = {}

    def _compile(rel_str: str, src_path: Path, obj_name: str, hint: str, extra: tuple[str, ...] = (),
                 prepend_bsd: bool = False) -> None:
        rel = Path(rel_str)
        orig, cwd, args = launchd._recipe(db, cc, rel, witness.DB.parent / hint)
        cmd = _prepend_include(args, base_src / "bsd") if prepend_bsd else list(args)
        cmd[cmd.index(orig)] = str(src_path)
        cmd[cmd.index("-o") + 1] = str(base_dir / obj_name)
        cmd += [
            "-iquote", str(headers_dir),
            "-iquote", str(src_path.parent),
            "-iquote", str(entry.BOARD),
            "-iquote", str((witness.SOURCE / rel).parent),
            "-iquote", str(witness.SOURCE / "bsd/dev/adreno8"),
            "-fdebug-prefix-map=" + str(base_src) + "=/PLQ110-BASE",
            *extra,
        ]
        entry.ck.run_logged(cmd, cwd, env, base_dir / f"{obj_name}.log")
        built_by_name[obj_name] = str(base_dir / obj_name)

    for rel_s, obj_n, hint, extra in PATCHED_OBJECTS:
        _compile(rel_s, base_src / rel_s, obj_n, hint, extra=extra)

    for rel_s, obj_n, hint in K90_GPU_OBJECTS:
        _compile(rel_s, base_src / rel_s, obj_n, hint, prepend_bsd=True)

    _compile(
        "bsd/dev/annibale/annibale_goodix.c",
        ann_dir / "annibale_goodix.c",
        "annibale_goodix.o",
        "bsd/DEVELOPMENT",
        prepend_bsd=True,
    )
    _compile(
        "bsd/dev/annibale/annibale_input.c",
        ann_dir / "k90_input.c",
        "k90_input.o",
        "bsd/DEVELOPMENT",
        extra=("-Oz",),
    )

    # 5. Construct os.filelist from upstream link.filelist
    link_fl = witness.DB.parent / "link.filelist"
    e.require(link_fl.is_file(), f"missing upstream {link_fl}")
    lines = []
    anchors: dict[str, str] = {}
    for line in link_fl.read_text().splitlines():
        name = Path(line).name
        if name == "annibale_input.o":
            lines.append(built_by_name["k90_input.o"])
        elif name in built_by_name:
            lines.append(built_by_name[name])
        else:
            lines.append(line)
            if name in (
                "GenericARMPE.cpo",
                "machine_routines.o",
                "MiniIOMobileFramebuffer.cpo",
                "annibale_ufs.o",
                "annibale_battery.o",
            ):
                anchors[name] = line

    ath = find_ath12k(ath12k_obj)
    if ath is not None:
        staged_ath = base_dir / "ath12k.o"
        shutil.copy2(ath, staged_ath)
        lines.append(str(staged_ath))

    plq_placeholder = str(base_dir / "plq_board.o")
    lines.append(plq_placeholder)
    anchors["plq_board.o"] = plq_placeholder

    return lines, base_src / "iokit/Kernel/GenericARMPE.cpp", anchors
