"""Keep the allocation-only profile separate from CP5 and reject partial positive logs."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from board import ROOT
from hardware import allocation_windows
from test_usb_log import TOKEN,packets
from watch_log import clean_lines,decode as checkpoint_decode

sys.path.insert(0,str(Path(__file__).resolve().parent/"mac/local"))
import allocation
import device


class AllocationTests(unittest.TestCase):
    def decode(self,rows,result="PASS"):
        return allocation.decode(clean_lines(packets(("\r\n".join(rows)+"\r\n").encode(),result)),TOKEN)

    def test_allocation_log_needs_both_releases_and_order(self):
        rows=list(allocation.MARKERS)
        self.assertEqual(self.decode(rows)[1]["result"],"PASS")
        for old,new in (("RELEASE HIGH=Success","RELEASE HIGH=Not Found"),
                        ("RELEASE LOW payload=Success",""),("OWNERSHIP descriptor=PASS",""),
                        ("CLAIM HIGH base=900000000 bytes=180000000 status=Success",
                         "CLAIM HIGH base=900000000 bytes=40000000 status=Success")):
            with self.subTest(old=old), self.assertRaisesRegex(ValueError,"allocation proof"):
                self.decode([new if v==old else v for v in rows])
        rows[-3],rows[-4]=rows[-4],rows[-3]
        with self.assertRaisesRegex(ValueError,"allocation proof"): self.decode(rows)

    def test_stop_retains_log_and_does_not_pass_checkpoint(self):
        rows=[allocation.TITLE,"HIGH GCD before=Not Found type=0",allocation.FOOTER+"STOP"]
        self.assertEqual(self.decode(rows,"STOP")[1]["result"],"STOP")
        with self.assertRaises(ValueError):
            checkpoint_decode(clean_lines(packets(("\n".join(rows)+"\n").encode(),"STOP")),TOKEN,5)
        with self.assertRaises(ValueError): self.decode(rows,"PASS")

    def test_child_reservation_clips_all_dxe_allocations(self):
        low=0xbe360000; end=0xd4e23000
        rows=b"be360000-d4e22fff : System RAM\n  c8400000-d4bfffff : reserved\n900000000-a7fffffff : System RAM\n"
        banks=[(low,end-low),(0x900000000,6<<30)]
        with patch("hardware.check_dtb",return_value=(banks,[])):
            self.assertEqual(allocation_windows(b"",rows,low,end-low)["heap_end"],0xc8400000)
            for extra in (b"  900400000-900400fff : reserved\n",b"  c2000000-c2000fff : reserved\n",b"invalid resource\n"):
                with self.assertRaises(ValueError): allocation_windows(b"",rows+extra,low,end-low)

    def test_firmware_qualification_runs_before_device_requests(self):
        with patch.object(allocation,"inspect",side_effect=ValueError("wrong firmware")),self.assertRaisesRegex(ValueError,"wrong firmware"):
            device.allocation6(Path("unused"),{},run=lambda *_:self.fail("unaudited firmware touched USB"))

    @unittest.skipUnless((ROOT/"out/ace6/allocation6-allocsafe/manifest.json").is_file(),"local reviewed image not present")
    def test_private_compiled_allocation_profile(self):
        verified=allocation.inspect(device.ALLOC_TAG)
        self.assertEqual((verified["sha256"]["fd"],verified["sha256"]["shim"]),(device.ALLOC_FD_SHA,device.ALLOC_SHIM_SHA))
        self.assertFalse(verified["includes_xnu"])
        self.assertEqual(verified["geometry"]["heap_end"],0xc8400000)
