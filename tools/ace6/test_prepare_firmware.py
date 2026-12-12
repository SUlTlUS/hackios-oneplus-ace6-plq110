#!/usr/bin/env python3
"""Verify preparation of device-provided firmware without an attached phone."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).parent / 'mac/local/prepare_firmware.py'
SPEC = importlib.util.spec_from_file_location('prepare_firmware', SCRIPT)
PREP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREP)


class PrepareFirmwareTest(unittest.TestCase):
    def test_prepares_sensor_profiles_and_uses_partition_extractors(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fw, inputs, private = base / 'firmware', base / 'inputs', base / 'private'
            for rel in ('private/runtime.dtb', 'private/uefi.img', 'gen80000_zap.mbn',
                        'modem_a.img.gz', 'bluetooth_a.img.gz', 'vpu35_4v.mbn',
                        *(f'gpu/{n}' for n in PREP.GPU),
                        *(f'camera/{n}' for _, n, _ in PREP.PROFILES),
                        *(f'camera/{n}' for n, _ in PREP.TUNINGS)):
                path = fw / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'fixture')
            calls = []
            def run(cmd, **kwargs):
                calls.append(cmd)
                if cmd[1].endswith('camtuning.py'):
                    Path(cmd[-1]).write_bytes(b'tuning')
                else:
                    Path(cmd[-1]).mkdir()
            with patch.object(PREP.subprocess, 'run', side_effect=run), \
                 patch.object(PREP.ace6_camera, 'build_profile', return_value=(b'profile', 'hash')):
                PREP.prepare(fw, inputs, private)
            self.assertEqual(len(calls), 5)
            self.assertEqual((inputs / 'plq110-cam-fw/camera-imx471-front-mode1.tab').read_bytes(), b'profile')
            self.assertEqual((inputs / 'plq110-cam-fw/camera-imx906.isp').read_bytes(), b'tuning')
            self.assertEqual((private / 'uefi.img').stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(SystemExit, 'already exist'):
                PREP.prepare(fw, inputs, private)

    def test_missing_input_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with self.assertRaisesRegex(SystemExit, 'missing device input'):
                PREP.prepare(base / 'empty', base / 'inputs', base / 'private')
            self.assertFalse((base / 'inputs').exists())


if __name__ == '__main__':
    unittest.main()
