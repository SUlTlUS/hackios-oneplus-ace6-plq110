"""Pre-GIC PLQ110 profile isolation and USB evidence checks."""
import copy
import json
import os
from pathlib import Path
import unittest

from board import ROOT
from checkpoint import bundle_target
from irq_observe import parse,FMT
from root_checkpoint import decode as root_decode
from ram_root_contract import ENTRY_MARKER,RUNTIME_MARKER,SINGLE_CORE_MARKER
from test_usb_log import packets,TOKEN
from watch_log import clean_lines

class ProfileChecks(unittest.TestCase):
    def test_read_only_survey_order(self):
        def group(phase):
            return [f"PLQ110 GIC {phase} {g} "+" ".join(f"{k}={int(k=='sre')}" for k in keys) for g,keys in FMT]
        before,after=group("BEFORE"),group("AFTER")
        screen="PLQ110 framebuffer check UNCONFIRMED fills=63 ink=Success background=Device Error"
        rows=before+["STOPPED AT CHECKPOINT 10","StartImage returned=Success"]+after+[screen]
        proof=parse("\n".join(rows).encode())
        self.assertEqual(proof["changed_fields"],[])
        self.assertFalse(proof["panel_visibility_verified"])
        self.assertIn("UNCONFIRMED",proof["framebuffer"])
        for bad in (rows[1:], rows+after, before+after+rows[3:5]+[screen], rows[:-1]):
            with self.assertRaises(ValueError):parse("\n".join(bad).encode())

    def test_no_mislabeled_late_gate(self):
        for cp,diag,choices in [(11,None,[999,11]),(10,"platform-cp11",[10]),(11,"ram-root-cp10",[11]),
                                (0,"ram-root-cp10",[0]),(10,"ram-root-cp10",[999,10]),
                                (14,"ram-root-cp31",[14]),(31,"ram-root-cp10",[31]),
                                (31,None,[31]),(10,"clock-config-cp31",[10]),
                                (31,"clock-config-cp31",[999,31]),(31,"ram-root-cp31",[0,31])]:
            with self.subTest(cp=cp,diag=diag),self.assertRaises(ValueError):
                bundle_target(dict(launch_checkpoint=cp,diagnostic=diag,checkpoints=choices,kernel={}))

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PROFILE_EVIDENCE"),"requires private reviewed USB evidence")
    def test_root_evidence_is_not_interchangeable(self):
        b=Path(os.environ['ACE6_TEST_PROFILE_EVIDENCE'])
        good=b.read_bytes(); token=TOKEN
        def transport(v):
            return clean_lines(packets(v,result="PASS"))
        result=root_decode(transport(good),token)[1]
        self.assertTrue(result['root_copy_readback']); self.assertFalse(result['process_execution_observed'])
        for m in (ENTRY_MARKER,RUNTIME_MARKER,SINGLE_CORE_MARKER,'rd=md0','90593c000','180000000 ABI=4'):
            bad=good.replace(m.encode(),b'wrong')
            self.assertNotEqual(bad,good)
            with self.assertRaises(ValueError):root_decode(transport(bad),token)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_C_IMAGES"),"uses private matched PE and owner-bound bundles")
    def test_only_registered_diagnostics(self):
        from c_checkpoint import inspect_image
        from platform_checkpoint import validate
        b=ROOT/'out/ace6'
        for target in ('irqpair','rootdisk','platformc'):
            token,serial,digest=inspect_image(b,target);self.assertEqual(len(digest),64)
        for target in ('rootc','screencheck','../../tmp'):
            with self.assertRaises(ValueError):inspect_image(b,target)
        m=json.loads((b/'xnu26-platformc/manifest.json').read_text())
        self.assertEqual(bundle_target(m),11)
        bad=copy.deepcopy(m['kernel']);bad['platform_return_review']['runs'][0]['irq_masked_every_instruction']=False
        with self.assertRaises(ValueError):validate(bad)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_CLOCK_IMAGES"),"requires the complete reviewed clock carriers")
    def test_fixed_clock_carriers(self):
        from c_checkpoint import inspect_image
        b=ROOT/"out/ace6"
        for name,root in (("clockcpu",False),("clockconfig",False),("rootconfig",True)):
            with self.subTest(name=name):
                self.assertEqual(len(inspect_image(b,name)[2]),64)
                if name=="clockcpu": continue
                m=json.loads((b/("xnu26-"+name)/"manifest.json").read_bytes())
                self.assertEqual(bundle_target(m),31)
                m["diagnostic"]="clock-config-cp31" if root else "ram-root-cp31"
                with self.assertRaises(ValueError):bundle_target(m)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_ROOT_CONFIG_LOG"),"requires root CP31 USB evidence")
    def test_secure_dt_log_matches_kernel_readback(self):
        from root_config import verify_log,RETURN_MARKER,DT_VA
        raw=Path(os.environ["ACE6_TEST_ROOT_CONFIG_LOG"]).read_bytes()
        proof=verify_log(raw,TOKEN)
        self.assertTrue(proof["xnu_secure_dt_observed"])
        self.assertEqual(proof["device_tree_va"],hex(DT_VA))
        self.assertFalse(proof["process_execution_observed"] or proof["root_mount_verified"])
        for o,n in ((b"initialized=1",b"initialized=0"),(RETURN_MARKER.encode(),b"absent"),
                    (b"PLQ110 GIC AFTER D ctl=",b"PLQ110 GIC BEFORE D ctl=")):
            self.assertIn(o,raw)
            with self.assertRaises(ValueError):verify_log(raw.replace(o,n),TOKEN)
