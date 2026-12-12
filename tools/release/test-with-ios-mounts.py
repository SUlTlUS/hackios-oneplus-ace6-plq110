#!/usr/bin/env python3
"""Test read-only iOS mount wrapper lifecycle without accessing real disk images."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class MountWrapperTest(unittest.TestCase):
    def test_exposes_read_only_mounts_and_cleans_temporary_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fakebin, images, temp = root / 'bin', root / 'images', root / 'temp'
            for path in (fakebin, images, temp):
                path.mkdir()
            for name in ('os', 'systemos', 'appos'):
                (images / f'{name}.dmg').write_bytes(b'fixture')
            log = root / 'mount.log'
            (fakebin / 'hdiutil').write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$MOUNT_LOG"\n')
            (fakebin / '7zz').write_text('#!/bin/sh\nprintf "fixture listing\\n"\n')
            for path in fakebin.iterdir():
                path.chmod(0o755)
            env = dict(os.environ, PATH=f'{fakebin}{os.pathsep}{os.environ["PATH"]}',
                       ACE6_IPSW_DIR=str(images), TMPDIR=str(temp), MOUNT_LOG=str(log))
            script = Path(__file__).with_name('with-ios-mounts.sh')
            command = ['bash', str(script), 'python3', '-c',
                       'import os,pathlib; assert pathlib.Path(os.environ["ACE6_IOS_ROOTFS_SLT"]).is_file(); '
                       'assert all(pathlib.Path(os.environ[x]).is_dir() for x in '
                       '("ACE6_IOS_OS_ROOT","ACE6_IOS_SYSTEMOS_ROOT","ACE6_IOS_APPOS_ROOT"))']
            subprocess.run(command, env=env, check=True)
            calls = log.read_text().splitlines()
            self.assertEqual(len(calls), 6)
            self.assertTrue(all('-readonly' in call for call in calls[:3]))
            self.assertEqual(list(temp.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
