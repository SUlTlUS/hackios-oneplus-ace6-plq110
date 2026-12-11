"""PLQ110 read-only firmware survey, including failure records and USB integrity."""
import hashlib
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zlib

TOOLS=Path(__file__).resolve().parent
sys.path.insert(0,str(TOOLS/'mac/local'))
from fw_survey_decode import parse

TOKEN='0123456789ABCDEF'
BOARD='PLQ110 firmware survey v1\nVM BOARD match=1'
PSCI='VM PSCI version=10001 feature=0'
CORES='VM CORES {} on=1 off=FE pending=0 unknown=0'
LOAD='VM LOAD status=0 protocol=0 self=0 bytes=7802880 geometry=F map_status=0'
INPUT='VM INPUT loaded=1 layout=1 map=1 pages=5 unloaded=1'
SCOPE='VM SCOPE xnu=0 started_child=0 storage=0'


def wire(text,result='PASS',token=TOKEN):
    blob=(text.replace('\n','\r\n')+'\r\n').encode()
    hdr=f'AC6LOG1 {token} {len(blob):04x} {zlib.crc32(blob):08x} 00000000 {result}'
    return [hdr,*[f'L{i:04x} {blob[i:i+24].hex()}' for i in range(0,len(blob),24)],'AC6END']


def record(result='PASS',fail=False):
    pages=[f'VM PAGE id={i} r=1 w={int(i in (2,4))} type={2 if i in (2,4) else 1} attr=0 ro=0 xp=0 par=1'
           for i in range(5)]
    load, inp=LOAD,INPUT
    if fail:
        pages=[]
        load='VM LOAD status=800000000000000e protocol=8000000000000013 self=8000000000000013 bytes=0 geometry=0 map_status=8000000000000013'
        inp='VM INPUT loaded=0 layout=0 map=0 pages=0 unloaded=0'
    return '\n'.join((BOARD,PSCI,CORES.format('before'),*pages,CORES.format('after'),load,inp,SCOPE,
                      'PLQ110 VMSURVEY RESULT '+result))


class FirmwareSurvey(unittest.TestCase):
    def test_valid_snapshot(self):
        b,p=parse(wire(record()),TOKEN)
        self.assertEqual(p['sha256'],hashlib.sha256(b).hexdigest())
        self.assertTrue(p['all_secondaries_off_at_both_samples'])
        self.assertIsNone(p['pages'][0]['execute_protect'])
        self.assertFalse(p['child_started'])

    def test_complete_samples_with_online_or_pending_secondary(self):
        for field in ('on=3 off=FC pending=0','on=1 off=FC pending=2'):
            txt=record().replace('on=1 off=FE pending=0',field,1)
            self.assertFalse(parse(wire(txt),TOKEN)[1]['all_secondaries_off_at_both_samples'])

    def test_reported_execute_protection(self):
        txt=record().replace('attr=0 ro=0 xp=0','attr=1 ro=0 xp=1',1)
        self.assertTrue(parse(wire(txt),TOKEN)[1]['pages'][0]['execute_protect'])

    def test_local_checksum_precedes_firmware_load(self):
        m="VM SOURCE stage=3 meta=130 file=94208 crc=53D56060"
        t=record().replace('survey v1','survey v2').replace(CORES.format('before'),
                        CORES.format('before')+'\n'+m)
        p=parse(wire(t),TOKEN)[1]
        self.assertEqual(p['source']['file_crc32'],'53d56060')
        self.assertEqual(p['survey_version'],2)
        for bad in (m.replace('94208','94207'),m.replace('53D56','00000'),m.replace('stage=3','stage=2'),
                    m.replace('130','129')):
            with self.assertRaises(ValueError):parse(wire(t.replace(m,bad)),TOKEN)
        for stage,ms,fs,crc in ((0,0,0,0),(1,130,0,0),(2,130,94208,0xbeef)):
            row=f'VM SOURCE stage={stage} meta={ms} file={fs} crc={crc:08X}'
            stop=record('STOP',True).replace('survey v1','survey v2').replace(CORES.format('before'),
                        CORES.format('before')+'\n'+row)
            self.assertEqual(parse(wire(stop,'STOP'),TOKEN)[1]['source']['stage'],stage)

    def test_stop_preserves_facts(self):
        txt=record('STOP',True); _,p=parse(wire(txt,'STOP'),TOKEN)
        self.assertEqual(p['input']['load_status'],0x800000000000000e)
        self.assertEqual(p['pages'],[])
        txt=record('STOP').replace('par=1','par=0',1)
        self.assertFalse(parse(wire(txt,'STOP'),TOKEN)[1]['pages'][0]['par_restored'])

    def test_reject_bad_pass(self):
        for old,new in (('id=1','id=0'),('on=1 off=FE','on=3 off=FE'),('unknown=0','unknown=2'),
                        ('type=1','type=0'),('w=1','w=0'),('par=1','par=0'),('attr=0 ro=0','attr=0 ro=1'),
                        ('unloaded=1','unloaded=0'),('map_status=0','map_status=1'),('geometry=F','geometry=3'),
                        ('xnu=0','xnu=1'),('bytes=7802880','bytes=4096'),('RESULT PASS','RESULT STOP')):
            with self.subTest(old=old),self.assertRaises(ValueError):
                parse(wire(record().replace(old,new,1)),TOKEN)

    def test_reject_missing_or_mixed_stream(self):
        lines=wire(record())
        for broken in (lines[:-1],lines[:2]+lines[3:],lines[:1]+[lines[1][:-2]+'00']+lines[2:],
                       wire(record()+'\n'+INPUT)):
            with self.assertRaises(ValueError):parse(broken,TOKEN)
        with self.assertRaises(ValueError):parse(lines,'F'*16)

    def test_unpinned_image_blocks_device(self):
        import fw_survey_round as gate
        with patch.object(gate,'REVIEWED_IMAGE_SHA256',None),patch.object(gate.device,'_roundtrip') as boot:
            with self.assertRaises(ValueError):gate.checked_profile()
            boot.assert_not_called()

    @unittest.skipUnless(os.environ.get('ACE6_FW_SURVEY_PRIVATE'),'private reviewed firmware package not set')
    def test_compiled_input_check(self):
        from fw_survey_round import REVIEWED_TAG
        from fw_survey_replay import replay
        r=replay(REVIEWED_TAG)['tests']
        self.assertEqual([t['accepted'] for t in r],[True,False,False,False])
        self.assertEqual(r[0]['crc32'],'53d56060')

    @unittest.skipUnless(os.environ.get('ACE6_FW_SURVEY_PRIVATE'),'private original USB record not set')
    def test_original_input_stop(self):
        from fw_survey import BASE
        from hardware import read_bounded
        from watch_log import clean_lines
        old=BASE/'observations/mac-fw-survey-v1-vs1vaar4/round/usb'
        blob,p=parse(clean_lines(read_bounded(old/'getvar-001.raw.log',128<<10)),'4F588BCC5B991B53')
        self.assertEqual((len(blob),p['result'],p['crc32']),(427,'STOP','726ea58f'))
        self.assertTrue(p['all_secondaries_off_at_both_samples'])
        self.assertFalse(p['input']['loaded'])

    @unittest.skipUnless(os.environ.get('ACE6_FW_SURVEY_PRIVATE'),'private final USB record not set')
    def test_five_device_pages_and_android_recovery(self):
        import json
        from fw_survey import BASE
        from hardware import read_bounded
        from watch_log import clean_lines
        folder=BASE/'observations/mac-fw-survey-v2-4fr5adne'
        raw=read_bounded(folder/'round/usb/getvar-001.raw.log',128<<10)
        blob,p=parse(clean_lines(raw),'9C34152E9123BAE9')
        self.assertEqual((len(blob),p['result'],p['crc32']),(685,'PASS','dfc1b171'))
        self.assertEqual([e['efi_memory_type'] for e in p['pages']],[1,1,1,3,4])
        self.assertTrue(p['all_secondaries_off_at_both_samples'])
        self.assertTrue(all(e['read_identity'] and e['write_identity'] and
                            e['par_restored'] and not e['attributes_known'] for e in p['pages']))
        hashes=[json.loads(read_bounded(folder/('boot-id-'+label+'.json'),1024))['sha256']
                for label in ('before','after')]
        self.assertNotEqual(*hashes)
        events=[json.loads(l) for l in read_bounded(folder/'round/events.jsonl',4096).splitlines()]
        self.assertEqual(sum(e['event']=='one RAM boot submitted' for e in events),1)
        self.assertTrue(events[-1]['original_device'] and events[-1]['new_boot'])
        self.assertEqual(events[-1]['original_slot'],'a')

    @unittest.skipUnless(os.environ.get('ACE6_FW_SURVEY_PRIVATE'),'private reviewed firmware package not set')
    def test_final_package(self):
        import fw_survey_round as gate
        image,_,_=gate.checked_profile()
        self.assertEqual(gate.sha(image),gate.REVIEWED_IMAGE_SHA256)


if __name__=='__main__':
    unittest.main()
