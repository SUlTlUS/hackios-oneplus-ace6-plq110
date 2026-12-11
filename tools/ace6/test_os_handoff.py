"""Confirm the final memory map and limited ExitBootServices retry behavior."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]


@unittest.skipUnless(shutil.which('cc'),'requires C compiler')
class Handoff(unittest.TestCase):
    def test_firmware_ownership(self):
        with tempfile.TemporaryDirectory() as t:
            exe=Path(t)/'firmware'
            subprocess.run(['cc','-std=c11','-Wall','-Werror','-Wno-unused-function',
                    '-I',str(ROOT/'hackios-xnu-kernel/xnuloader'),'-I',str(ROOT/'devices/ace6'),
                    str(HERE/'tests/os_handoff_test.c'),'-o',str(exe)],check=True,capture_output=True)
            subprocess.run([exe],check=True,capture_output=True)


if __name__=='__main__':unittest.main()
