"""Fresh pre-EBS GOP firmware verification. No tests in this suite access a device."""
import os
import json
import struct
from dataclasses import replace
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/"mac/local"))
import os_progress as p
from layout import require

class DisplaySourceTest(unittest.TestCase):
    def test_only_verified_gop_blt_and_counter_reads(self):
        h=p.read_bounded(p.GOP,32768).decode()
        self.assertNotIn("SerialPort",h)
        self.assertNotIn("msr ",h)
        self.assertIn("OsGopSealed",h)
        self.assertIn("EfiBltVideoFill",h)
        self.assertIn("EfiBltVideoToBltBuffer",h)
        s=p.driver_source().decode()
        self.assertIn("OsMark(7);\n  St=gBS->StartImage",s)
        self.assertEqual(s.count("OsChildCharacter (Ch)"),1)

    @unittest.skipUnless(p.PAIR.is_dir(),"private bound pair not present")
    def test_profile_and_both_contract_headers_must_match(self):
        for key in ("profile_sha256","launch_header_sha256","root_header_sha256"):
            with self.assertRaisesRegex(ValueError,"unexpected fixed input"):
                p.checked_pair(replace(p.HOST_PIN,**{key:"0"*64}))
        with self.assertRaisesRegex(ValueError,"no reviewed pair"):p.named_pin("osgunknown")

    @unittest.skipUnless((p.old.D/"mac-build/os-progress-source-osgopa").is_dir(),"host proof not staged")
    def test_corrected_carrier_length_only_changes_two_shim_literals(self):
        pkg=p.package("osgopa");original=pkg.shim();pkg.N+=32
        new=pkg.shim();expected=bytearray(original)
        struct.pack_into("<Q",expected,16,288+pkg.cp.package.FD_SIZE+pkg.N)
        struct.pack_into("<Q",expected,256,pkg.N)
        self.assertEqual(new,expected)
        self.assertNotEqual(new,original)
        self.assertEqual(pkg.N,p.old.N+32)

    def test_original_builder_separate(self):
        old=p.old
        self.assertEqual(old.CHILD,"b7a60f009a8870aa5783ec61412ccf95d47aada8c6592a4fc4ad96e430730d85")
        with self.assertRaisesRegex(ValueError,"osg-"):p.package("osxa")

    @unittest.skipUnless((p.old.D/"mac-build"/("os-core-"+p.BOUNDARY_TAG)/"display-replay.json").is_file(),"DXE host receipt absent")
    def test_board_requires_relocated_display_evidence_and_preserves_original(self):
        raw=p.read_bounded(p.old.D/"mac-build"/("os-core-"+p.BOUNDARY_TAG)/"display-replay.json",8192)
        d=p.display_review(raw,True)
        before=d.copy()
        for k in ("representative_dxe_load_base","rebased_pe_two_markers_and_fail_closed"):
            del before[k]
        original=(json.dumps(before,indent=2)+"\n").encode()
        self.assertEqual(p.display_review(original,False),before)
        with self.assertRaisesRegex(ValueError,"unexpected DXE"):p.display_review(original,True)
        with self.assertRaisesRegex(ValueError,"unexpected DXE"):p.display_review(raw+b" ",True)
        with self.assertRaisesRegex(ValueError,"no reviewed pair"):p.named_pin("osgopc")

@unittest.skipUnless(os.environ.get("ACE6_GOP_TAG"),"private fresh GOP candidate not configured")
class CompiledDisplayTest(unittest.TestCase):
    def test_actual_parent_to_startimage(self):
        from os_parent_entry_replay import run
        d=run(os.environ["ACE6_GOP_TAG"])
        self.assertEqual(d["real_stage_order"],list(range(1,8)))
        self.assertTrue(d["real_software_hashes_and_memory_copies"])

    def test_actual_parent_rejects_corrupt_child_and_services_errors(self):
        from os_parent_entry_replay import run
        for case,code in (("bad-child",2),("load-error",6),("occupied-high-window",10)):
            r=run(os.environ["ACE6_GOP_TAG"],case)
            self.assertEqual(r["pre_ebs_stage"],code)
            self.assertFalse(r["startimage_called"])

    def test_actual_gop_hex_and_seal(self):
        from os_progress_replay import audit
        d=audit(os.environ["ACE6_GOP_TAG"])
        self.assertEqual(d["pre_exit_error_stages"],list(range(12)))
        self.assertEqual(d["after_seal_gop_calls"],0)
        self.assertTrue(d["forged_and_truncated_child_lines_rejected"])

if __name__=="__main__":unittest.main()
