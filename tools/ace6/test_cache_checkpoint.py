"""Reject mixed clock kernel images, target numbers and incomplete cache receipts."""
from copy import deepcopy
import json
import os
from pathlib import Path
import unittest

from cache_checkpoint import KERNEL,validate
from checkpoint import bundle_target,root_contract


class HostTests(unittest.TestCase):
    def test_nonroot_return_only(self):
        for cp,diagnostic,choices in ((16,"clock-config-cp31",[16]),(16,"cache-return-cp16",[999,16]),
                                      (31,"cache-return-cp16",[31]),(16,"ram-root-cp31",[16])):
            with self.assertRaises(ValueError):
                bundle_target(dict(launch_checkpoint=cp,checkpoints=choices,diagnostic=diagnostic,kernel={}))
        with self.assertRaises(ValueError):root_contract(16)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_CACHE_MANIFEST"),"requires the private CP16 bundle")
    def test_immutable_receipt(self):
        m=json.loads(Path(os.environ["ACE6_TEST_CACHE_MANIFEST"]).read_bytes())
        self.assertEqual(bundle_target(m),16)
        k=m["kernel"];self.assertEqual(k["kernel_sha256"],KERNEL)
        for field,val in (("page_shift",14),("colors",64),("restored_selector",1),("event_control",76),
                          ("cache_words",[0]*12),("checkpoint",31),("steps",0)):
            altered=deepcopy(k);altered["cache_return_review"]["runs"][1][field]=val
            with self.assertRaises(ValueError):validate(altered)
        for extra in ({"ramdisk":{}},{"kernel_sha256":"0"*64}):
            with self.assertRaises(ValueError):validate({**k,**extra})

    @unittest.skipUnless(os.environ.get("ACE6_TEST_CACHE_LOG"),"requires actual device capture")
    def test_actual_cache_pass(self):
        from cache_checkpoint import decode
        from test_usb_log import packets,TOKEN
        from watch_log import clean_lines
        data=Path(os.environ["ACE6_TEST_CACHE_LOG"]).read_bytes()
        def get(d):return decode(clean_lines(packets(d,result="PASS")),TOKEN)[1]
        proof=get(data)
        self.assertEqual(proof["kernel_l2_bytes"],12<<20)
        self.assertFalse(proof["user_process"] or proof["root_present"])
        for a,b in ((b"L1D=10000",b"L1D=20000"),(b"PLQ110 GIC AFTER",b"PLQ110 GIC BEFORE"),
                    (b"three cache descriptors match",b"unverified")):
            self.assertIn(a,data)
            with self.assertRaises(ValueError):get(data.replace(a,b))
