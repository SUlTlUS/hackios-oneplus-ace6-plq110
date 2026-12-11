"""Check offline-only PAR save/return, compiled C validation and rejection."""
import os
from pathlib import Path
import struct
import sys
import unittest

RAM=Path(__file__).resolve().parent/"mac/ram"
sys.path.insert(0,str(RAM))
import par_firmware as fw
import par_replay


class Source(unittest.TestCase):
    def test_no_implicit_source_changes(self):
        old=fw.read_bounded(fw.ROOT/"devices/ace6/reference/patches/kernel-files/xnuloader/return-path.h",65536)
        out=fw.overlay(old)
        self.assertEqual(fw.sha(old),fw.OLD_HEADER)
        self.assertIn(b"sizeof(loader_ctx) == 392",out)
        self.assertIn(b"CTX_TTBR1 * 8 == 368",out)
        self.assertTrue(out.index(b"msr par_el1, x9")<out.index(b"msr daif, x9"))
        with self.assertRaises(ValueError):fw.overlay(old+b" ")
        with self.assertRaises(ValueError):fw.overlay(out)


@unittest.skipUnless(os.environ.get("ACE6_PAR_EFI_DIR"),"requires generated private ARM64 EFI")
class Compiled(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d=Path(os.environ["ACE6_PAR_EFI_DIR"])
        cls.raw=fw.read_bounded(d/"private.efi",2<<20)
        cls.old=fw.read_bounded(d/"base.efi",2<<20)
        cls.l,cls.new_ops=fw.locations(cls.raw,True)

    def test_old_context_untouched_and_checked_new_c_path(self):
        self.assertEqual(fw.sha(self.old),fw.OLD_FIRMWARE)
        where,old_ops=fw.locations(self.old,False)
        self.assertEqual(self.new_ops,old_ops)
        self.assertEqual((where["ctx_bytes"],self.l["ctx_bytes"]),(376,392))
        self.assertGreater(self.l["c_readback"],self.l["restore_par"])

    def test_normal_exception_and_mismatch(self):
        rows=par_replay.test_paths(self.raw,self.l)
        self.assertEqual([(r["reason"],r["valid"]) for r in rows],[(2,1),(1,1),(2,1),(1,0)])
        self.assertTrue(all(r["actual"]==r["initial"] for r in rows))
        self.assertFalse(any(r["firmware_calls_or_mmio"] for r in rows))

    def test_missing_restore_and_missing_c_readback_rejected(self):
        for w in (0xd5187409,0xeb08013f):
            raw=bytearray(self.raw)
            key=struct.pack("<I",w)
            start=raw.index(key) if w==0xd5187409 else raw.index(struct.pack("<III",0xd5387409,0xf940fd08,w))+8
            raw[start:start+4]=struct.pack("<I",0xd503201f)
            with self.assertRaises(ValueError):fw.locations(bytes(raw),True)


if __name__=="__main__":
    unittest.main()
