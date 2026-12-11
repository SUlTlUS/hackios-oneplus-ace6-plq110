"""Check the Mac overlay transaction and inspect an actual linked ARM64 test image."""

import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from board import ROOT
from stage0_volume import build as stage0_volume, STAGE0_SHA

RAM = ROOT/"tools/ace6/mac/ram"
sys.path.insert(0,str(RAM))
try:
    from audit import audit
    spec = importlib.util.spec_from_file_location("plq110_ram_build",RAM/"run.py")
    handoff = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(handoff)
finally:
    sys.path.remove(str(RAM))


class RamHandoffTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS build-host lock")
    def test_build_and_restore_cannot_share_the_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            with handoff.source_lock(tmp):
                with self.assertRaisesRegex(ValueError, "another RAM build"):
                    with handoff.source_lock(tmp):
                        self.fail("overlapping checkout mutation")
            with handoff.source_lock(tmp):
                self.assertEqual(list(Path(tmp).iterdir()), [])

    @unittest.skipUnless(os.environ.get("ACE6_TEST_RAM_KERNEL"), "uses a locally built RAM kernel")
    def test_stage0_replay_keeps_production_checkpoint_profiles_closed(self):
        from board import report
        from checkpoint import bundle_target
        from loader import inspect_kernel
        base = ROOT/"out/ace6"
        kernel = Path(os.environ["ACE6_TEST_RAM_KERNEL"])
        disk = base/"ram-stage0/ace6-stage0.apfs"
        result = audit(kernel, base/"private", disk)
        self.assertFalse(result["cleared_for_boot"])
        small = result["bootstrap_mmu"]
        stage = result["stage0_replay"]
        large = stage["bootstrap_mmu"]
        self.assertEqual((small["table_pages"], large["table_pages"]), (5, 15))
        self.assertEqual((small["blocks_per_alias"], large["blocks_per_alias"]), (487, 3047))
        self.assertEqual(int(large["boot_args"], 16) - int(small["boot_args"], 16), disk.stat().st_size)
        self.assertFalse(stage["efi_allocation_verified_on_device"])
        self.assertFalse(stage["first_process_observed"])
        layout = report(base/"private")[1]["layout"]
        for target in (2, 5):
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, "unknown kernel"):
                    inspect_kernel(kernel, layout, target)
                with self.assertRaisesRegex(ValueError, "unknown kernel"):
                    bundle_target(dict(kernel=result, launch_checkpoint=target, checkpoints=[999, target]))

    def test_port_sync_reads_the_ram_variant_from_both_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            port, src, staged = root/"port", root/"apple", root/"staged"
            staged.mkdir()
            files = {}
            inputs = (("xnu/files", handoff.FILES[1]), ("xnu26/files", handoff.FILES[2]))
            for layer, rel in inputs:
                original, compiled = port/layer/rel, src/rel
                original.parent.mkdir(parents=True)
                compiled.parent.mkdir(parents=True)
                original.write_bytes(b"baseline")
                compiled.write_bytes(b"RAM")
                files[rel] = {"old": handoff.sha(b"baseline"), "new": handoff.sha(b"RAM")}
            for script in ("build-macos.sh", "env-macos.sh", "xcrun"):
                (port/"xnu26"/script).write_text("test")
            handoff.stage_port(port, staged, src, {"files": files})
            for layer, rel in inputs:
                self.assertEqual((staged/layer/rel).read_bytes(), b"RAM")
                self.assertEqual((port/layer/rel).read_bytes(), b"baseline")

    def test_stage0_rejects_other_archives_and_existing_output(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);item=p/"archive";item.write_bytes(b"different contents")
            with self.assertRaisesRegex(ValueError,"reference archive"):
                stage0_volume(item,p/"new")
            with self.assertRaisesRegex(ValueError,"new private output"):
                stage0_volume(item,p)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_RAM_KERNEL"),"needs the final RAM-only C checkpoint build")
    def test_first_c_receipt_and_container_are_separate_from_early_profiles(self):
        from board import report
        from c_checkpoint import KERNEL,inspect_image,validate
        from checkpoint import bundle_target
        from loader import inspect_kernel
        base=ROOT/"out/ace6";path=Path(os.environ["ACE6_TEST_RAM_KERNEL"]);_,facts=report(base/"private")
        measured=inspect_kernel(path,facts["layout"],10)
        self.assertEqual(measured["kernel_sha256"],KERNEL)
        self.assertEqual(bundle_target(dict(checkpoints=[999,10],launch_checkpoint=10,kernel=measured)),10)
        with self.assertRaises(ValueError):validate(dict(measured,c_return_review={}))
        with self.assertRaises(ValueError):inspect_kernel(base/"returns/33693502a66c/ace6-xnu26-candidate.bin",facts["layout"],10)
        if (base/"usb-log-cproof").is_dir():self.assertEqual(len(inspect_image(base)[2]),64)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE") and (shutil.which("7z") or shutil.which("7zz")),
                         "needs the pinned release and APFS-capable 7-Zip")
    def test_stage0_volume_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            result=stage0_volume(ROOT/"out/ace6/inputs/k90-v0.2.6.tar.gz",Path(td)/"volume")
        self.assertEqual(result["first_program_sha256"],STAGE0_SHA)
        self.assertEqual(result["root_bytes"],4<<20)
        self.assertEqual(result["root_sha256"],"83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb")
        self.assertFalse(result["includes_apple_launchd"])

    def test_profile_and_restore_reject_nonmatching_files(self):
        cfg=handoff.profile()
        self.assertEqual(set(cfg["files"]),set(handoff.FILES))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"kernel";p.write_bytes(b"")
            handoff.restore_kernel(p,b"reference")
            self.assertEqual(p.read_bytes(),b"reference")
            p.unlink()
            handoff.restore_kernel(p,b"reference")
            self.assertEqual(p.read_bytes(),b"reference")
            with self.assertRaises((ValueError,OSError)):
                handoff.prepared(Path(tmp),cfg)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE"),"needs the exact reconstructed Apple source files")
    def test_staged_patch_restores_and_preserves_user_changes(self):
        ref=ROOT/"out/ace6/ram-build-base";cfg=handoff.profile()
        if not ref.is_dir():
            self.skipTest("pinned source fixture not present")
        with tempfile.TemporaryDirectory() as td:
            t=Path(td);src=t/"src";run=t/"run"
            for name in handoff.FILES:
                dst=src/name;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ref/name,dst)
            with self.assertRaisesRegex(RuntimeError,"simulated failure"):
                with handoff.overlay(src,run,cfg):
                    for name in handoff.FILES:
                        self.assertEqual(handoff.sha((src/name).read_bytes()),cfg["files"][name]["new"])
                    raise RuntimeError("simulated failure")
            for name in handoff.FILES:
                self.assertEqual((src/name).read_bytes(),(ref/name).read_bytes())
            changed=src/handoff.FILES[0]
            changed.write_bytes(b"local edit")
            with self.assertRaisesRegex(ValueError,"left untouched"):
                handoff.restore(src,run,cfg)
            self.assertEqual(changed.read_bytes(),b"local edit")

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld64.lld"),"needs a Mach-O cross linker")
    def test_real_macho_accepts_memory_only_and_rejects_hardware_call(self):
        code=r'''
const char board_note[]="PLQ110 RAM boot mounted devfs without K90 peripherals.";
const char version[]="xnu-12377.121.6";
#define FN __attribute__((noinline,used))
volatile int count;
FN void annibale_ufs_init(void) {}
FN void loader_panic_sync_ufs(void) {}
FN void hv_wdt_pet_NOW(void) {}
FN void annibale_audio_init(void) {count++;}
FN void devfs_kernel_mount(void) {count++;}
FN void bsd_init(void) {devfs_kernel_mount();
#ifdef WRONG
annibale_audio_init();
#endif
}
FN void gic_v3_irq_cpu_shutdown(void) {count++;}
FN void loader_jump(void) {count++;
#ifdef WRONG_CPU
gic_v3_irq_cpu_shutdown();
#endif
#ifdef WRONG_RETURN
annibale_audio_init();
#endif
}
FN void loader_return(void) {loader_jump();}
FN void halt_all_cpus(void) {loader_return();}
FN void loader_return_timer(void) {count++;}
FN void loader_stop_poll(void) {count++;}
int main(void) {bsd_init(); return count;}
'''
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);c=p/"stub.c";c.write_text(code,encoding="ascii")
            for define in (None, "WRONG", "WRONG_RETURN","WRONG_CPU"):
                with self.subTest(define=define):
                    subprocess.run([shutil.which("clang"),"-target","arm64-apple-ios16.0","-ffreestanding","-O1",
                                    "-fno-stack-protector",*(["-D"+define] if define else []),
                                    "-c",str(c),"-o",str(p/"stub.o")],check=True)
                    subprocess.run([shutil.which("ld64.lld"),"-arch","arm64","-platform_version","ios","16.0","16.0",
                                    "-e","_main","-o",str(p/"stub"),str(p/"stub.o")],check=True)
                    if define:
                        with self.assertRaisesRegex(ValueError,"gic_v3_irq_cpu_shutdown" if define=="WRONG_CPU" else "annibale_audio_init"):
                            handoff.verify(p/"stub")
                    else:
                        result=handoff.verify(p/"stub")
                        self.assertFalse(result["device_boot"])
                        self.assertIn("_annibale_ufs_init",result["checked_disabled_entries"])
