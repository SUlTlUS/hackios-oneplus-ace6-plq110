"""Ensure the isolated OS DXE never reports a successful partially executed EBS."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/"mac/local"))
import os_stage1 as st

@unittest.skipUnless((st.MU_CORE/st.CORE/st.MAIN).is_file(),"pinned Mu source not staged")
class OsCoreTests(unittest.TestCase):
    def setUp(self):
        self.src=st.read_bounded(st.MU_CORE/st.CORE/st.MAIN,64<<10)

    def test_source_pin_and_firmware_isolation(self):
        altered=bytearray(self.src); altered[-1]^=1
        with self.assertRaisesRegex(ValueError,"unreviewed"):
            st.patch_main(altered)
        with self.assertRaisesRegex(ValueError,"OS-only"):
            st.install_core(st.PARENT)
        self.assertNotIn(b"OsTimerQuiesce",self.src)
        patched=st.patch_main(self.src).decode().replace("\r\n","\n")
        section=patched[patched.index("\nCoreExitBootServices ("):]
        section=section[:section.index("\n}\n")]
        terms=["OsTimerQuiesce (&VTimer)", "CoreTerminateMemoryMap (MapKey)", "gMemoryMapTerminated = TRUE",
               "CoreNotifySignalList (&gEfiEventExitBootServicesGuid)","MemoryProtectionExitBootServicesCallback ();",
               "gCpu->DisableInterrupt (gCpu)", "gDxeCoreST->BootServices        = NULL;",
               "CalculateEfiHdrCrc (&gDxeCoreST->Hdr)", "ZeroMem (gBS", "gRuntime->AtRuntime = TRUE"]
        self.assertEqual(sorted(section.index(x) for x in terms),[section.index(x) for x in terms])
        self.assertNotIn("SetTimerPeriod",section)
        self.assertNotIn("return EFI_SUCCESS;",section)
        self.assertEqual(section.count("return Status;"),3)

    @unittest.skipUnless(shutil.which("clang"),"host clang required")
    def test_emitted_exit_with_faults(self):
        s=st.patch_main(self.src).decode().replace("\r\n","\n")
        i=s.index("\nCoreExitBootServices (");s="EFI_STATUS EFIAPI"+s[i:s.index("\n}\n",i)+3]
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);(d/"core-exit.inc").write_text(s)
            subprocess.run(["clang","-std=c11","-Werror","-Wall","-Wextra","-Wno-unused-parameter","-O2",
                            "-I",str(st.TIMER.parent),"-I",str(d),str(HERE/"test_os_stage1.c"),"-o",str(d/"test")],check=True)
            out=subprocess.check_output([str(d/"test")],text=True)
            self.assertIn("exit ordering and CRC cases passed",out)

    def test_permitted_architecture_writes(self):
        s=st.read_bounded(st.TIMER,16384).decode()
        self.assertEqual(re.findall(r"msr (\w+)",s),["cntv_ctl_el0","daifset","par_el1"])
        self.assertNotIn("ICC_IAR",s)
        self.assertNotIn("CNTP_CTL",s)
        self.assertNotIn("CNTP_CVAL",s)
        self.assertIn("CoreGetMemorySpaceDescriptor",s)

if __name__=="__main__":
    unittest.main()
