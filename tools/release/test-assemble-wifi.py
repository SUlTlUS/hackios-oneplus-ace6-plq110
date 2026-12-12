#!/usr/bin/env python3
"""Check factory address export and release image verification without a connected phone."""
import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import assemble


class AssembleWifiTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.address = self.work / "factory.txt"
        # 00-00-5E-00-53 is reserved for documentation.
        self.example = bytes.fromhex("00005e0053ad").hex(":")
        self.serial = "fixture-device"

    def export(self, result):
        with patch.object(assemble.subprocess, "run", return_value=result) as adb:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                assemble.export_wifi_mac(self.serial, self.address)
            self.assertNotIn(self.example, output.getvalue())
            self.assertNotIn(self.serial, output.getvalue())
            self.assertEqual(adb.call_args.args[0], ["adb", "-s", self.serial, "shell", "ethtool", "-P", "wlan0"])

    def test_export_is_canonical_and_private(self):
        self.address.write_text("old")
        self.address.chmod(0o644)
        reply = f"Permanent address: {self.example.upper()}\r\n".encode()
        self.export(subprocess.CompletedProcess([], 0, stdout=reply))
        self.assertEqual(self.address.read_text(), self.example + "\n")
        self.assertEqual(self.address.stat().st_mode & 0o777, 0o600)

    def test_bad_export_preserves_existing_file(self):
        self.address.write_text("original")
        one = f"Permanent address: {self.example}"
        for reply, code in [(one, 1), ("", 0), (one + "\n" + one, 0),
                            ("Permanent address: 02:00:00:00:00:00", 0),
                            ("Permanent address: ff:ff:ff:ff:ff:ff", 0)]:
            with self.subTest(reply=reply, code=code), self.assertRaises(SystemExit) as error:
                self.export(subprocess.CompletedProcess([], code, stdout=reply.encode(), stderr=self.serial.encode()))
            self.assertNotIn(self.serial, str(error.exception))
            self.assertNotIn(self.example, str(error.exception))
            self.assertEqual(self.address.read_text(), "original")

    def test_manifest_and_device_specific_boot(self):
        self.address.write_text(self.example + "\n")
        self.assertIsNone(assemble.check_wifi_mac_input({}, None))
        self.assertEqual(assemble.check_wifi_mac_input({}, self.address), self.example)
        with self.assertRaises(SystemExit):
            assemble.check_wifi_mac_input({"requires_factory_wifi_mac": True}, None)
        self.assertEqual(
            assemble.check_wifi_mac_input({"requires_factory_wifi_mac": True}, self.address),
            self.example,
        )
        cmd = assemble.cmdline_for_device("1320x2868", self.example)
        self.assertIn(f"wifi_mac={self.example}", cmd)
        self.assertIn("fb_rows=0", cmd)
        self.assertNotIn("fb_dpu_scale=1", cmd)
        self.assertNotIn("fb_queue=2", cmd)
        cmd_native = assemble.cmdline_for_device("1272x2800", None)
        self.assertNotIn("wifi_mac=", cmd_native)
        self.assertIn("fbwidth=1272 fbheight=2800", cmd_native)
        self.assertIn("fb_rows=0", cmd_native)
        self.assertNotIn("fb_dpu_scale=1", cmd_native)

    def test_build_seals_ace6_boot_image_cross_platform(self):
        for name in assemble.DMGS:
            (self.work / f"{name}.dmg").write_bytes(b"x")
        self.address.write_text(self.example + "\n")
        dtb = self.work / "runtime.dtb"
        dtb.write_bytes(b"dtb")
        output = self.work / "out"
        args = SimpleNamespace(
            ipsw=self.work, dtb=dtb, modem=self.address, bluetooth=self.address, zap=self.address,
            iris=None, camera=None, display="1320x2868", output=output, wifi_mac_file=self.address,
        )
        empty = self.work / "empty"
        empty.mkdir()
        expected = dict(
            tree_sha256=assemble.localfiles.tree_digest_from_entries(empty, []),
            root_sha256=assemble.localfiles.sha256(b"root"),
            firmware_sha256={},
        )
        manifest = {
            "requires_factory_wifi_mac": True,
            "root": {"entries": []},
            "volume": "PLQ110iOS",
            "ios": {"dmg_bytes": dict.fromkeys(assemble.DMGS, 1)},
            "expected": expected,
        }

        def make_root(command, **kw):
            Path(command[command.index("-o") + 1]).write_bytes(b"root")

        def seal(man, root_img, dtb_bytes, ram_out, boot_out, work, display, wifi_mac):
            self.assertEqual(dtb_bytes, b"dtb")
            self.assertEqual(display, "1320x2868")
            self.assertEqual(wifi_mac, self.example)
            ram_out.write_bytes(b"ram-verify")
            boot_out.write_bytes(b"personal-boot")

        with (
            patch.object(assemble, "load_release", return_value=(manifest, [])),
            patch.object(assemble, "seven_zip", return_value="7zz"),
            patch.object(assemble, "extract_ios"),
            patch.object(assemble, "var_skeleton"),
            patch.object(assemble, "firmware", return_value={}),
            patch.object(assemble.hardware, "check_dtb"),
            patch.object(assemble, "run", side_effect=make_root),
            patch.object(assemble, "seal_ace6_boot", side_effect=seal) as sealer,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            assemble.build(args)
            self.assertEqual(sealer.call_count, 1)
            self.assertEqual((output / "ram-verify.img").read_bytes(), b"ram-verify")
            self.assertEqual((output / "boot-ios.img").read_bytes(), b"personal-boot")


if __name__ == "__main__":
    unittest.main()
