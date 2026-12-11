"""Offline-only tests for the immutable stage0 Arm64 program and Darwin ABI model."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent/"mac/ram"))
import stage0_replay as r


class FixedInputTests(unittest.TestCase):
    def test_refuses_unreviewed_program_without_execution(self):
        for raw in (b"",b"\xcf\xfa\xed\xfe"+bytes(34908),bytes(34913)):
            with self.assertRaisesRegex(ValueError,"only the reviewed"):
                r.parse(raw)

    def test_refuses_unknown_root_before_archive_reader(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"invalid.apfs"
            p.write_bytes(bytes(4096))
            with self.assertRaisesRegex(ValueError,"size"):
                r.executable(p)
            with p.open("wb") as f:
                f.truncate(4194304)
            with self.assertRaisesRegex(ValueError,"identity"):
                r.executable(p)


@unittest.skipUnless(r.APFS.is_file() and r.SEVEN.is_file() and importlib.util.find_spec("unicorn"),
                     "requires the private pinned APFS, private 7-Zip and Unicorn")
class ActualInstructions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=r.executable()

    def test_pinned_entry_and_segments(self):
        seg,entry,symbols=r.parse(self.raw)
        self.assertEqual((hashlib.sha256(self.raw).hexdigest(),entry),(r.EXEC_SHA,symbols["_start"]))
        self.assertEqual([s[-1] for s in seg],[5,3,1])
        self.assertEqual(struct.unpack_from("<I",self.raw,entry-r.BASE)[0],0x910003e0)
        damaged=bytearray(self.raw);damaged[entry-r.BASE]^=1
        with self.assertRaisesRegex(ValueError,"only the reviewed"):
            r.parse(bytes(damaged))

    def test_real_output_after_modeled_errno(self):
        for fd,expected_steps in ((0,1348),(3,1372)):
            with self.subTest(fd=fd):
                report=r.replay(self.raw,fd);trace=report["syscalls"]
                self.assertEqual(report["instructions"],expected_steps)
                self.assertEqual(report["guest_stdout"],r.EXPECTED)
                self.assertTrue(report["el0t"])
                self.assertEqual([e["syscall"] for e in trace],["open","dup2","dup2","dup2"]+
                                 (["close"] if fd==3 else [])+["mount","write","reboot"])
                mount,write,halt=trace[-3:]
                self.assertEqual((mount["number"],mount["args"],mount["modeled_x0"],mount["modeled_carry"]),
                                 (167,["apfs","/annibale",1,"/dev/md1"],2,1))
                self.assertEqual((write["number"],write["args"],write["guest_errno_at_syscall"],write["modeled_carry"]),
                                 (4,[1,70],2,0))
                self.assertEqual((halt["number"],halt["args"]),(55,[8]))
                self.assertEqual({record["svc_word"] for record in trace},{"0xd4001001"})
                self.assertFalse(any(record["host_forwarded"] for record in trace))
                for field in ("system_emulation","xnu_booted","apfs_mounted_by_xnu","pid1_created_by_xnu",
                              "device_used","original_apple_launchd"):
                    self.assertFalse(report[field])
                self.assertTrue({"_start","_main","_mount","_printf","_reboot"}<=
                                {record["name"] for record in report["symbols_reached"]})

    def test_rejects_different_fd_model(self):
        with self.assertRaisesRegex(ValueError,"console fd"):
            r.replay(self.raw,7)


if __name__=="__main__":
    unittest.main()
