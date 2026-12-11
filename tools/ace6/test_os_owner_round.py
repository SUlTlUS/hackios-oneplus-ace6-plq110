"""Read only the two prior physical receipts and the packed image. No target instructions run."""
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE/'mac/local'),str(HERE/'mac/ram'),str(HERE)]
import os_owner_round as o


class SingleUseSlot(unittest.TestCase):
    def test_each_claim_and_dangling_link_spends_slot_without_a_device(self):
        digest='a'*64
        with tempfile.TemporaryDirectory() as temporary:
            obs=Path(temporary).resolve();o.available(obs,digest)
            for q in (o.gate.batch_slot(obs,3,batch=7),obs/('.normal-os-'+digest+'.claimed'),obs/'.normal-os-batch07-closed.json'):
                q.symlink_to(obs/'missing-prior-write')
                with self.assertRaises(FileExistsError):o.available(obs,digest)
                q.unlink()


class PrivateEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base=o.gate.BASE;obs=base/'observations'
        if not (obs/('.normal-os-'+o.previous.IMAGE_PIN+'.claimed')).is_file():raise unittest.SkipTest('requires private physical slot-two receipts')
        cls.base=base;cls.obs=obs;d=o.gate.claimed_round(obs,o.previous.IMAGE_PIN)
        cls.r=o.gate.checked_json(d/'owner-screen-gic-owners.json',4096,o.SCREEN_PIN)
        cls.st=o.gate.checked_json(d/'independent-stock.json',4096,o.STOCK_PIN);cls.raw=o.gate.private_bytes(d/'stock-fastboot-response.bin',8192)
        cls.ind=o.gate.checked_json(d/'independent-recovery.json',4096,o.RECOVERY_PIN);cls.op=o.gate.checked_json(d/'recovery.json',4096,o.OPERATOR_PIN)
        cls.secret=o.os_progress.checked_pair(o.os_progress.CPU_PIN)[0]['public_run_id']

    def test_receipts_match_without_print_or_device_call(self):
        output=io.StringIO()
        with redirect_stdout(output),patch.object(o.gate.device,'cmd',side_effect=AssertionError('device access forbidden')):
            self.assertTrue(o.gate.digest(o.previous_recovery(self.base)))
        self.assertEqual(output.getvalue(),'')

    def test_verbatim_owner_stage_and_complete_challenge_required(self):
        o.screen(self.r,self.secret)
        for change in ({'owner_verbatim':self.r['owner_verbatim'][1:]},{'owner_verbatim':self.secret+' GIC OWNERS'},
                       {'nonce_nibbles_equal':15},{'display_label':'GIC TIMER'},{'all_ownership_checks_passed':True},
                       {'root_or_el0_proven':True},{'nonce_complete_match':False}):
            with self.assertRaises(ValueError):o.screen(dict(self.r,**change),self.secret)
        altered=('0' if self.secret[0]!='0' else '1')+self.secret[1:]
        with self.assertRaises(ValueError):o.screen(self.r,altered)

    def test_stock_attestation_binds_the_original_raw_reply(self):
        o.stock(self.st,self.raw)
        for changed,raw in (({'batch':6},self.raw),({'raw_crc32':'00000000'},self.raw),({},self.raw[:-1]),
                            ({'raw_bytes':0},self.raw),({'physical_userland_proof':True},self.raw)):
            with self.assertRaises(ValueError):o.stock(dict(self.st,**changed),raw)

    def test_two_independent_sources_of_original_a(self):
        o.original_a(self.ind,self.op,self.st)
        for delta in ({'android_boot_completed':False},{'original_android_slot':'b'}, {'extra_factory_reboot_commands':1},
                      {'submissions':2},{'supervisor_exit':1},{'physical_panel_stage':'GIC READY'}):
            with self.assertRaises(ValueError):o.original_a(dict(self.ind,**delta),self.op,self.st)
        for delta in ({'physical_stage0_proof':True},{'returned_to_original_android_a':False},{'acknowledged':False}):
            with self.assertRaises(ValueError):o.original_a(self.ind,dict(self.op,**delta),self.st)

    def test_new_output_required_before_package_access(self):
        with patch.object(o,'static',side_effect=AssertionError('must refuse first')):
            for path in (o.gate.claimed_round(self.obs,o.previous.IMAGE_PIN),self.base/'outside',self.obs/'unexpected'):
                with self.assertRaises(ValueError):o.prepared(self.base,path)

    def test_an_empty_or_reused_new_pin_cannot_be_admitted(self):
        for digest in (None, '',o.previous.IMAGE_PIN,o.previous.previous.IMAGE_PIN,o.previous.reviewed.KERNEL):
            with patch.object(o,'IMAGE_PIN',digest),self.assertRaises(ValueError):o.static(self.base)

    def test_verified_final_package_is_read_only(self):
        if not o.gate.digest(o.IMAGE_PIN) or not (self.base/o.IMAGE).is_file():self.skipTest('final build is not released on this Mac')
        with patch.object(o.gate.device,'cmd',side_effect=AssertionError('device access forbidden')):
            p,pin=o.static(self.base);self.assertEqual(pin,o.IMAGE_PIN);self.assertEqual(p,self.base/o.IMAGE)

if __name__=='__main__':unittest.main()
