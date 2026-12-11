"""Exercise the one-shot normal-OS operator with in-memory ADB/fastboot only."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
for path in (HERE,HERE/'mac/local'):sys.path.insert(0,str(path))
import os_round as o
import test_rooted_round as fixture


def blob(p,data):
    p.write_bytes(data);p.chmod(0o600)


def put(p,value):
    blob(p,(json.dumps(value)+'\n').encode())


class Gates(unittest.TestCase):
    def test_retired_unknown_and_absent_review_make_zero_calls(self):
        for profile in ('osxa','progress','osgopd','osxtr','unspecified'):
            with self.subTest(profile=profile),patch.object(o,'TRACE_PIN',None),patch.object(o,'TRACE_ADMISSION_PIN',None):
                with self.assertRaisesRegex(ValueError,'retired|no reviewed'):
                    o.one(None,profile=profile,run=lambda *a:self.fail('unexpected device access'))


class Round(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.base=Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.obs=self.base/'observations';self.obs.mkdir(mode=0o700)
        self.image=self.base/o.TRACE_IMAGE;self.image.parent.mkdir(mode=0o700);blob(self.image,b'fictional trace image')
        self.pin=o.sha(self.image);self.api=self.image.parent/'device-admission.json'
        self.report=dict(schema='ace6-os-ram-admission-v1',profile='osxtr',batch=6,slot=1,
                    image_sha256=self.pin,previous_image_sha256=o.PROGRESS_PIN,host_only=True,evidence={})
        for role in o.EVIDENCE_ROLES:
            p=self.image.parent/(role+'.json');put(p,{'artificial':role})
            self.report['evidence'][role]={'path':p.relative_to(self.base).as_posix(),'sha256':o.sha(p)}
        put(self.api,self.report)
        self.first=self.round_dir(o.PIN,'osxa');self.prev=self.round_dir(o.PROGRESS_PIN,'osgopd')
        self.current=hashlib.sha256(fixture.BEFORE.encode()).hexdigest();self.mid='2'*64
        self.boots(self.first,'1'*64,self.mid,1);self.boots(self.prev,self.mid,self.current,3)
        put(self.first/'recovery-after-timeout.json',dict(original_bound_device=True,authorized_adb=True,
            android_boot_completed=True,changed_boot_id_verified=True,read_only_queries=True,original_slot='a',extra_boot_commands=0))
        put(self.prev/'recovery.json',dict(image_sha256=o.PROGRESS_PIN,submissions=1,acknowledged=True,
            returned_to_original_android_a=True,no_partition_command=True))
        self.ind=dict(model='PLQ110',platform='sun',original_android_slot='a',submissions=1,extra_factory_reboot_commands=0,
                authorized_adb=True,original_bound_device=True,android_boot_completed=True,changed_boot_id_verified=True,
                no_partition_commands=True,sending_and_booting_okay=True,stock_raw_bytes=17,stock_raw_crc32='12345678')
        self.stock=dict(sending_okay=True,booting_okay=True,original_qualified_slot='a',raw_bytes=17,raw_crc32='12345678')
        put(self.prev/'independent-recovery.json',self.ind);put(self.prev/'independent-stock.json',self.stock)
        t=self.base/'mac-transfer';t.mkdir(mode=0o700);put(t/'macos-device-binding.json',{
            'serial_sha256':hashlib.sha256(fixture.PHYSICAL.encode()).hexdigest()})
        for name,v in dict(BASE=self.base,TRACE_PIN=self.pin,TRACE_ADMISSION_PIN=o.sha(self.api),
                   PROGRESS_RECOVERY_PIN=o.sha(self.prev/'independent-recovery.json'),
                   PROGRESS_STOCK_PIN=o.sha(self.prev/'independent-stock.json')).items():
            self.stack.enter_context(patch.object(o,name,v))
        self.phone=fixture.FakePhone([]);self.waits=[];self.output=self.obs/'mac-os-stage0-new'

    def round_dir(self,pin,tag):
        d=self.obs/('mac-os-stage0-'+tag);d.mkdir(mode=0o700)
        blob(self.obs/('.normal-os-'+pin+'.claimed'),(d.name+'\n').encode());return d

    def boots(self,d,a,b,t):
        put(d/'boot-id-before.json',dict(sha256=a,observed_unix_seconds=t))
        put(d/'boot-id-after.json',dict(sha256=b,observed_unix_seconds=t+1,changed_from_before=True))

    def wait(self,check,t):
        self.waits.append(t)
        if t in (240,360):self.phone.mode='returned Android'
        v=check()
        if not v:raise ValueError('fake USB or Android not ready')
        return v

    def operate(self,**kwargs):
        return o.one(self.output,run=kwargs.get('run',self.phone.run),wait=kwargs.get('wait',self.wait))

    def preflight_denied(self,error=ValueError):
        with self.assertRaises(error):self.operate()
        self.assertEqual(self.phone.calls,[]);self.assertFalse(self.output.exists())

    def test_one_stock_boot_complete_and_two_original_claims_unchanged(self):
        old=[self.obs/('.normal-os-'+k+'.claimed') for k in (o.PIN,o.PROGRESS_PIN)]
        old += [self.prev/n for n in ('independent-recovery.json','independent-stock.json','recovery.json','boot-id-before.json','boot-id-after.json')]
        original={p:p.read_bytes() for p in old};r=self.operate()
        self.assertTrue(r['returned_to_original_android_a']);self.assertFalse(r['physical_stage0_proof'])
        self.assertEqual((r['acknowledged'],r['submissions'],r['batch'],r['slot'],self.phone.image_boots),(True,1,6,1,1))
        self.assertEqual(self.waits,[45,240]);self.assertEqual({p:p.read_bytes() for p in old},original)
        self.assertTrue(all(not any(x in cmd for x in ('flash','erase','set_active','oem','flashing')) for cmd in self.phone.calls))
        for name in ('recovery.json','boot-id-before.json','boot-id-after.json','stock-fastboot-response.bin'):
            self.assertEqual((self.output/name).stat().st_mode&0o777,0o600)
        self.assertEqual((self.output/'stock-fastboot-response.bin').read_bytes(),b'Sending OKAY\nBooting OKAY\n')
        self.assertEqual(o.batch_slot(self.obs,1).stat().st_mode&0o777,0o600)

    def test_two_private_before_after_boot_ids_and_extended_read_only_wait(self):
        def delayed(check,t):
            if t==240:self.waits.append(t);raise ValueError('simulated first observation deadline')
            return self.wait(check,t)
        self.operate(wait=delayed);self.assertEqual(self.waits,[45,240,360])
        a,b=[json.loads((self.output/n).read_bytes()) for n in ('boot-id-before.json','boot-id-after.json')]
        self.assertEqual(a['sha256'],self.current);self.assertNotEqual(a['sha256'],b['sha256']);self.assertIs(b['changed_from_before'],True)
        self.assertFalse(any(cmd[-1]=='reboot' for cmd in self.phone.calls))

    def test_ambiguous_stock_reply_never_resubmits(self):
        self.phone.ack=False;r=self.operate();self.assertFalse(r['acknowledged']);self.assertEqual(self.phone.image_boots,1)
        self.assertEqual((self.output/'stock-fastboot-response.bin').read_bytes(),b'ack unavailable\n');self.assertTrue(r['returned_to_original_android_a'])

    def test_partial_stock_reply_survives_timeout(self):
        def run(args,t):
            rc,out=self.phone.run(args,t)
            if args[:4]==['fastboot','-s',fixture.PHYSICAL,'boot']:
                raise subprocess.TimeoutExpired('simulated',t,output=b'Sending OKAY\n')
            return rc,out
        r=self.operate(run=run);self.assertFalse(r['acknowledged']);self.assertEqual(self.phone.image_boots,1)
        self.assertEqual((self.output/'stock-fastboot-response.bin').read_bytes(),b'Sending OKAY\n')

    def test_stock_response_storage_fault_does_not_prevent_android_recovery(self):
        real=Path.open
        def bad(p,*args,**kwargs):
            if p.name=='stock-fastboot-response.bin':raise OSError(28,'simulated full response file')
            return real(p,*args,**kwargs)
        with patch.object(Path,'open',bad):r=self.operate()
        self.assertTrue(r['returned_to_original_android_a']);self.assertFalse(r['stock_raw_saved'])
        self.assertEqual(self.phone.image_boots,1)

    def test_stock_bootloader_at_timeout_gets_no_extra_reboot(self):
        def wait(check,t):
            if t==240:
                self.waits.append(t);self.phone.mode='factory';raise ValueError('simulated original loader')
            return self.wait(check,t)
        self.assertTrue(self.operate(wait=wait)['returned_to_original_android_a'])
        self.assertEqual(self.waits,[45,240,360]);self.assertEqual(self.phone.image_boots,1)
        self.assertFalse(any(c[-1]=='reboot' for c in self.phone.calls))

    def test_wrong_factory_product_is_never_booted_or_rebooted(self):
        def run(cmd,t):
            rc,raw=self.phone.run(cmd,t)
            if cmd[-2:]==['getvar','product']:return 0,b'product: different-board\n'
            return rc,raw
        with self.assertRaisesRegex(ValueError,'stock fastboot mismatch'):self.operate(run=run)
        self.assertEqual(self.phone.image_boots,0)
        self.assertFalse(any(c[:1]==['fastboot'] and c[-1]=='reboot' for c in self.phone.calls))

    def test_wrong_android_slot_and_changed_current_boot_make_no_reboot(self):
        self.phone.slot='b'
        with self.assertRaises(ValueError):self.operate()
        self.phone.slot='a';self.boots(self.prev,self.mid,'f'*64,3)
        with self.assertRaisesRegex(ValueError,'boot changed'):self.operate()
        self.assertFalse(any('reboot' in c or 'boot' in c for c in self.phone.calls));self.assertFalse(self.output.exists())

    def test_before_chain_and_independent_recovery_fail_closed(self):
        self.boots(self.prev,'4'*64,self.current,3);self.preflight_denied()
        self.boots(self.prev,self.mid,self.current,3);put(self.prev/'independent-recovery.json',dict(self.ind,original_android_slot='b'))
        self.preflight_denied()
        with patch.object(o,'PROGRESS_RECOVERY_PIN',o.sha(self.prev/'independent-recovery.json')):self.preflight_denied()

    def test_corrupt_image_review_and_changed_evidence_all_stop_offline(self):
        old=self.image.read_bytes();blob(self.image,b'changed');self.preflight_denied();blob(self.image,old)
        orig=self.api.read_bytes();blob(self.api,orig+b' ');self.preflight_denied();blob(self.api,orig)
        blob(self.image.parent/'efi_trace.json',b'changed');self.preflight_denied()

    def test_report_cannot_alias_roles_or_point_outside_private_area(self):
        for rel in ('../elsewhere.json','os-image-osxtr/packed_image.json','./os-image-osxtr/efi_trace.json'):
            with self.subTest(rel=rel):
                self.report['evidence']['efi_trace']['path']=rel;put(self.api,self.report)
                with patch.object(o,'TRACE_ADMISSION_PIN',o.sha(self.api)):self.preflight_denied()

    def test_existing_claims_and_slots_exhaustion_stop_before_usb(self):
        for i in (1,2,3):
            p=o.batch_slot(self.obs,i);blob(p,b'spent\n');self.preflight_denied(FileExistsError);p.unlink()
        for i in (0,4):
            with patch.object(o,'TRACE_SLOT',i):self.preflight_denied()
        with self.assertRaises(ValueError):o.batch_slot(self.obs,4)
        image_claim=self.obs/('.normal-os-'+self.pin+'.claimed')
        blob(image_claim,b'spent\n');self.preflight_denied(FileExistsError);image_claim.unlink()
        self.operate();self.output=self.obs/'mac-os-stage0-second';self.phone.calls.clear()
        self.preflight_denied(FileExistsError);self.assertEqual(self.phone.image_boots,1)

    def test_interrupted_slot_reservation_does_not_reboot_or_release_slot(self):
        actual=o.reserve
        def interrupted(path,data):
            if path.name=='.normal-os-'+self.pin+'.claimed':raise OSError('simulated interruption')
            actual(path,data)
        with patch.object(o,'reserve',side_effect=interrupted):
            with self.assertRaisesRegex(OSError,'interruption'):self.operate()
        self.assertTrue(o.batch_slot(self.obs,1).exists());self.assertEqual(self.phone.image_boots,0)
        self.assertFalse(any('reboot' in cmd for cmd in self.phone.calls));self.phone.calls.clear()
        self.output=self.obs/'mac-os-stage0-followup';self.preflight_denied(FileExistsError)

    def test_unsafe_prior_claim_or_evidence_permissions_stops_offline(self):
        p=self.prev/'independent-recovery.json';p.chmod(0o644);self.preflight_denied();p.chmod(0o600)
        c=self.obs/('.normal-os-'+o.PROGRESS_PIN+'.claimed');raw=c.read_bytes();c.unlink()
        path=self.base/'redirected';blob(path,raw);c.symlink_to(path);self.preflight_denied()


if __name__=='__main__':unittest.main()
