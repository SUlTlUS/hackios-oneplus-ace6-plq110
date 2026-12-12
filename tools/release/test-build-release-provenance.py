#!/usr/bin/env python3
"""Verify license, provenance, shim patching and bundled tool checks in Ace 6 build-release.py."""
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ace6_shim  # noqa: E402

SPEC = importlib.util.spec_from_file_location("build_release", HERE / "build-release.py")
BR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BR)


class BuildReleaseProvenanceTest(unittest.TestCase):
    def test_licenses_and_bundled_tools_exist(self):
        self.assertIn("hackios-oneplus-ace6-plq110.LICENSE", BR.LICENSES)
        self.assertIn("qualcomm-gpu-firmware.NOTICE.txt", BR.LICENSES)
        for name, path in BR.LICENSES.items():
            self.assertTrue(path.is_file(), f"missing license file for {name}: {path}")
        for rel in BR.BUNDLED_TOOLS:
            self.assertTrue((BR.REPO / rel).is_file(), f"missing bundled tool: {rel}")

    def test_sources_records_workspace_and_submodules(self):
        commits = BR.sources(allow_dirty=True)
        for repo in ("workspace", "hackios-xnu-kernel", "hackios-xnu-userland"):
            self.assertIn(repo, commits)
            self.assertTrue(commits[repo] == "untracked" or len(commits[repo]) >= 40,
                            f"bad commit state for {repo}: {commits[repo]}")

    def test_third_party_provenance_and_firmware_disjoint(self):
        self.assertTrue(set(BR.VENDOR_FIRMWARE).isdisjoint(BR.RELEASE_FIRMWARE))
        prov = BR.THIRD_PARTY_PROVENANCE
        for key in (
            "hackios-xnu-kernel/prebuilt/avb/avbtool.py",
            "qualcomm-gpu-firmware",
            "vendor-firmware-local-extract",
        ):
            self.assertIn(key, prov)
        self.assertEqual(set(prov["vendor-firmware-local-extract"]["files"]), set(BR.VENDOR_FIRMWARE))
        for item in prov.values():
            for field in ("license_file", "notice_file"):
                if field in item:
                    fname = Path(item[field]).name
                    self.assertIn(fname, BR.LICENSES)

    def test_camera_profiles_match_ace6_modules(self):
        self.assertEqual(BR.CAMERA_PROFILES["camera-ov20b-front-mode4.tab"],
                         ("com.qti.sensormodule.ktmFront.bin", "front"))
        self.assertEqual(BR.CAMERA_PROFILES["camera-ovx8000-wide-mode24.tab"],
                         ("com.qti.sensormodule.ktmMain.bin", "back"))

    def test_camera_firmware_recipes_capture_local_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fw = root / "fw"
            fw.mkdir()
            for name in (*BR.CAMERA_TUNINGS, *BR.CAMERA_PROFILES):
                (fw / name).write_bytes(b"firmware fixture")
            with mock.patch.object(BR, "ios_index", return_value={}):
                recipes, _ = BR.split(root)
            for name, tuned in BR.CAMERA_TUNINGS.items():
                self.assertEqual(recipes[f"fw/{name}"]["tuned"], tuned)
            for name, (module, role) in BR.CAMERA_PROFILES.items():
                self.assertEqual((recipes[f"fw/{name}"]["module"], recipes[f"fw/{name}"]["role"]),
                                 (module, role))

    def test_device_gpu_firmware_is_not_redistributed_as_licensed_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, upstream = base / 'root', base / 'userland'
            (root / 'fw').mkdir(parents=True)
            (upstream / 'firmware-gen8').mkdir(parents=True)
            name = 'gen80000_aqe.fw'
            (root / 'fw' / name).write_bytes(b'device firmware')
            (upstream / 'firmware-gen8' / name).write_bytes(b'licensed firmware')
            with mock.patch.object(BR, 'U', upstream), mock.patch.object(BR, 'ios_index', return_value={}):
                recipes, _ = BR.split(root)
            self.assertEqual(recipes[f'fw/{name}']['source'], 'gpu')

    def test_firmware_preflight_accepts_camera_and_rejects_unknown_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            fw = Path(tmp) / "fw"
            fw.mkdir()
            (fw / "hmtnv20.b0202").write_bytes(b"bluetooth")
            self.assertEqual(BR.firmware_source("hmtnv20.b0202"), "bluetooth")
            BR.check_firmware_recipes(Path(tmp))
            (fw / "camera-ov20b40.isp").write_bytes(b"camera")
            BR.check_firmware_recipes(Path(tmp))
            (fw / "unknown.bin").write_bytes(b"unknown")
            with self.assertRaisesRegex(SystemExit, "unknown firmware"):
                BR.check_firmware_recipes(Path(tmp))

    def test_ace6_shim_patch_roundtrip(self):
        old_n, new_n = 41290504, 42100000
        tmpl = bytearray(288)
        tmpl[56:60] = b"ARM\x64"
        struct.pack_into("<Q", tmpl, 16, len(tmpl) + 0x300000 + old_n)
        struct.pack_into("<Q", tmpl, 240, old_n)
        patched = ace6_shim.patch_shim(bytes(tmpl), old_n, new_n, fd_size=0x300000)
        self.assertEqual(struct.unpack_from("<Q", patched, 16)[0], len(tmpl) + 0x300000 + new_n)
        self.assertEqual(struct.unpack_from("<Q", patched, 240)[0], new_n)
        restored = ace6_shim.patch_shim(patched, new_n, old_n, fd_size=0x300000)
        self.assertEqual(restored, bytes(tmpl))

    def test_check_privacy_rejects_ssh_keys_and_home_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle / "clean.txt").write_text("ok\n")
            BR.check_privacy(bundle)

            ssh_dir = bundle / ".ssh"
            ssh_dir.mkdir()
            (ssh_dir / "authorized_keys").write_text("ssh-ed25519 AAAA\n")
            with self.assertRaises(SystemExit):
                BR.check_privacy(bundle)
            (ssh_dir / "authorized_keys").unlink()
            ssh_dir.rmdir()

            (bundle / "leak.txt").write_text(str(Path.home()) + "/secret\n")
            with self.assertRaises(SystemExit):
                BR.check_privacy(bundle)

    def test_root_image_verification_detects_modified_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            root.mkdir()
            (root / "example").write_bytes(b"original")
            image = base / "ace6-ios-md1.apfs"
            manifest = {"md1_blocks": 512, "apfs_time": 1683900000}
            subprocess.run([sys.executable, str(BR.U / "tools/apfs/mkapfs.py"), "-z", "--plain", "fw",
                            "--blocks", "512", "--time", str(manifest["apfs_time"]), "-o", str(image),
                            f"PLQ110iOS={root}"], check=True, stdout=subprocess.DEVNULL)
            self.assertEqual(BR.verify_root_image(root, image, manifest), (512, 1683900000))
            (root / "example").write_bytes(b"modified")
            with self.assertRaisesRegex(SystemExit, "does not reproduce"):
                BR.verify_root_image(root, image, manifest)


if __name__ == "__main__":
    unittest.main()
