"""Test Mac handoff integrity, public firmware resume and one strictly bounded reference round."""

from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import zlib
from unittest.mock import patch

from board import ROOT
from test_usb_log import packets, TEXT, TOKEN
from watch_log import collect

HERE=ROOT/"tools/ace6/mac/local"
sys.path.insert(0,str(HERE))
try:
    import device as dev
    import firmware as fw
    import archive_verify as av
    import layout as ly
    import start as kit
finally:
    sys.path.remove(str(HERE))

BIND={"serial_sha256":hashlib.sha256(b"TEST1234").hexdigest()}


class HandoffTests(unittest.TestCase):
    def test_exact_bundle_members_and_corruption(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            keys=[*(f"repos/{n}.pack" for n,*_ in ly.REPOS),*("files/"+n for n in ly.FILES),*ly.ENTRIES]
            m=dict(version=1,files={},revisions={n:ly.PINS.get(n,"1"*40) for n,*_ in ly.REPOS})
            for key in keys:
                p=d/key;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b"x")
                m["files"][key]=dict(bytes=1,sha256=ly.sha(p))
            p=d/"kit.json";p.write_text(json.dumps(m))
            self.assertEqual(kit.checked(d)["revisions"],m["revisions"])
            with self.assertRaisesRegex(ValueError,"existing workspace"):kit.prepare(d,d)
            if os.name != "nt":
                item = d/keys[0]
                original = item.rename(d/"original-pack")
                item.symlink_to(original)
                with self.assertRaisesRegex(ValueError, "changed file"):
                    kit.checked(d)
                item.unlink()
                original.rename(item)
            (d/keys[0]).write_bytes(b"y")
            with self.assertRaisesRegex(ValueError,"changed file"):kit.checked(d)
            m["files"]["../escape"]={};p.write_text(json.dumps(m))
            with self.assertRaisesRegex(ValueError,"kit contents"):kit.checked(d)

    def test_firmware_can_start_resume_and_verify_without_windows(self):
        data=b"valid stored restore data"*8000; start=421
        rec=dict(bytes=len(data),packed=len(data),offset=start,method=0,zip_crc32=f"{zlib.crc32(data):08x}")
        @contextmanager
        def origin(url,lo,hi,total):
            self.assertTrue(start<=lo<=hi<start+len(data));yield io.BytesIO(data[lo-start:hi-start+1])
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);cached=d/"old";cached.write_bytes(data[:82000])
            for name,c in (("fresh",None),("resume",cached)):
                dst=d/name;fw.fetch_member(dst,rec,None,start+len(data),c,origin)
                self.assertEqual(dst.read_bytes(),data)
            self.assertEqual(cached.stat().st_size,82000)
            bad=d/"bad";bad.write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError,"cached bytes"):fw.fetch_member(bad,rec,None,start+len(data),get=origin)
            self.assertEqual(bad.read_bytes(),b"corrupt")
            with self.assertRaisesRegex(ValueError,"CRC mismatch"):
                fw.fetch_member(dst,dict(rec,zip_crc32="00000000"),None,start+len(data),get=origin)

    def test_whole_archive_binds_stored_members_and_unrelated_zip_bytes(self):
        full=b"head"+b"member1"+b"middle"+b"member2"+b"tail"
        wanted=hashlib.sha256(full).hexdigest()
        entries={"one":dict(method=0,offset=4,bytes=7),"two":dict(method=0,offset=17,bytes=7)}
        index=dict(archive_bytes=len(full),entries=entries,url="fixture")
        def origin(url,a,b,n):
            self.assertEqual(n,len(full));return io.BytesIO(full[a:b+1])
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            for k,e in entries.items():(d/k).write_bytes(full[e["offset"]:e["offset"]+e["bytes"]])
            ref=d/"full";ref.write_bytes(full)
            with self.assertRaisesRegex(ValueError,"missing IPSW range"):
                av.receipt(d,index,origin,False,wanted,chunk=3)
            r=av.receipt(d,index,origin,True,wanted,chunk=3)
            self.assertFalse(r["aea_content_authenticated"])
            self.assertEqual(r["stored_member_sha384"]["one"],hashlib.sha384(b"member1").hexdigest())
            self.assertEqual(av.receipt(d,index,None,False,wanted,chunk=3),r)
            self.assertEqual(av.receipt(d,index,None,False,wanted,chunk=3,ipsw=ref),r)
            (d/"one").write_bytes(b"memberX")
            with self.assertRaisesRegex(ValueError,"whole IPSW"):av.receipt(d,index,None,False,wanted,chunk=3)
            with self.assertRaisesRegex(ValueError,"cached member"):av.receipt(d,index,None,False,wanted,chunk=3,ipsw=ref)
            (d/"one").write_bytes(b"member1")
            part=d/"ipsw-archive-ranges/000000000000-3.part";part.write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError,"whole IPSW"):av.receipt(d,index,None,False,wanted,chunk=3)
            with self.assertRaisesRegex(ValueError,"overlapping"):
                list(av.segments(dict(index,entries=dict(entries,bad=dict(method=0,offset=5,bytes=2))),3))

    def test_cached_aea_bytes_are_not_the_manifest_digest(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);x=d/"archive";x.write_bytes(b"unrelatedABCciphertextafter")
            read=fw.local_ranges(x)
            with read("",9,11,x.stat().st_size) as part:
                self.assertEqual(part.read(1),b"A");self.assertEqual(part.read(10),b"BC");self.assertEqual(part.read(1),b"")
            f=d/"member"
            entry=dict(offset=12,bytes=10,packed=10,method=0,zip_crc32=f"{zlib.crc32(b'ciphertext'):08x}",sha384="different scope")
            fw.fetch_member(f,entry,None,x.stat().st_size,get=read)
            self.assertEqual(f.read_bytes(),b"ciphertext")

    def test_enumeration_rejects_other_phones_and_blank_id(self):
        self.assertEqual(dev.identifier(b"List of devices attached\ntEsT1234\tdevice\n","adb",BIND["serial_sha256"]),"tEsT1234")
        for data in (b"\tdevice",b"test1234 unauthorized",b"else1234 fastboot",b"test1234 fastboot\nother1234 fastboot"):
            self.assertIsNone(dev.identifier(data,"fastboot",BIND["serial_sha256"]))

    def test_raw_fastboot_reply_retained_even_when_zero_exit_reports_failure(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);dest=p/"usb"
            raw=packets(TEXT)+b"FAILED (remote: read failed)\n"
            def run(argv,timeout):
                return (0,b"AC6L"+TOKEN.encode()+b" fastboot\n") if argv[-1]=="devices" else (0,raw)
            with patch("watch_log.image_profile",return_value=(TOKEN,"AC6L"+TOKEN,"test",1)), \
                    patch("watch_log.time.sleep",side_effect=TimeoutError("test deadline")),self.assertRaises(TimeoutError):
                collect(p,dest,"fastboot",5,run=run)
            self.assertEqual((dest/"getvar-001.raw.log").read_bytes(),raw)
            self.assertFalse(json.loads((dest/"transport.json").read_bytes())["received"])
            self.assertFalse((dest/"result.json").exists())

    def simulate(self,d,slot="a",result="PASS",good_ack=True):
        argv=[];booted=False
        def run(args,timeout):
            nonlocal booted
            argv.append(tuple(args))
            if args==["adb","devices"]:return 0,b"List of devices attached\nTest1234 device\n"
            if args==["fastboot","devices"]:return 0,b"tEst1234 fastboot\n"
            self.assertIn(args[2],("Test1234","tEst1234"))
            if args[0]=="adb" and "getprop" in args:
                return 0,{"ro.product.model":b"PLQ110","ro.board.platform":b"sun","ro.boot.slot_suffix":b"_a",
                          "sys.boot_completed":b"1","ro.boot.flash.locked":b"0","ro.serialno":b"TEST1234"}[args[-1]]
            if args[0]=="adb" and args[-1]=="boot_id":raise AssertionError()
            if args[0]=="adb" and "cat" in args:
                return 0,(b"22222222" if booted else b"11111111")+b"-0000-0000-0000-000000000000"
            if "getvar" in args:
                k=args[-1];return 0,(k+": "+{"product":"sun","current-slot":slot,"unlocked":"yes","is-userspace":"no"}[k]+"\n").encode()
            if "boot" in args:
                booted=True
                return (0,b"Sending 'boot.img' OKAY\nBooting OKAY") if good_ack else (0,b"FAILED")
            self.assertEqual(args[-2:],["reboot","bootloader"]);return 0,b""
        def wait(test,seconds):
            v=test()
            if not v:raise ValueError("unconfirmed recovery")
            return v
        def cap(folder,dest,exe,seconds,run):
            return dict(result=result,crc32="219bcedc",complete=True)
        ex=None
        with patch.object(dev,"image_profile",return_value=("t","id",dev.GOLD_SHA,5)):
            try: dev.one(d,d/"round",BIND,run,wait,cap)
            except ValueError as e: ex=e
        return ex,argv

    def test_one_ram_boot_check_and_recovery(self):
        for result,ack in (("PASS",True),("STOP",True),("PASS",False)):
            with tempfile.TemporaryDirectory() as td:
                p=Path(td);ex,calls=self.simulate(p,result=result,good_ack=ack)
                self.assertEqual(bool(ex),result=="STOP" or not ack)
                self.assertEqual(sum("boot" in args for args in calls),1)
                self.assertFalse(any(set(args)&{"flash","erase","set_active","flashing","oem"} for args in calls))
                end=json.loads((p/"round/events.jsonl").read_text().splitlines()[-1]);self.assertTrue(end["new_boot"])

    def test_mismatched_slot_and_unknown_image_do_not_boot(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);ex,calls=self.simulate(p,slot="b");self.assertTrue(ex)
            self.assertFalse(any("boot" in args for args in calls))
            with patch.object(dev,"image_profile",return_value=("s","s","0"*64,5)),self.assertRaisesRegex(ValueError,"previously qualified"):
                dev.one(p,p/"bad",BIND,lambda *args:self.fail("unknown image accessed the phone"))
