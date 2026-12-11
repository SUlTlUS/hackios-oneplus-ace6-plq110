"""Test the firmware log encoder and the exact fastboot transcript accepted by the host."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zlib

from board import ROOT
from usb_stage import ms_property
from watch_log import CAP, clean_lines, collect, decode


TOKEN="0123456789ABCDEF"


def packets(data, result="STOP", dropped=0):
    rows=[f"(bootloader) AC6LOG1 {TOKEN} {len(data):04X} {zlib.crc32(data):08X} {dropped:08X} {result}"]
    rows.extend(f"(bootloader) L{at:04X} {data[at:at+24].hex().upper()}" for at in range(0,len(data),24))
    rows+=["ace6-log: AC6END","Finished. Total time: 0.001s"]
    return ("\r\n".join(rows)+"\r\n").encode()


TEXT=b"\r\nPLQ110 XNU 26 RAM diagnostic\r\nCarrier test\r\nPLQ110 CP1 RESULT STOP\r\n"


class UsbLogTests(unittest.TestCase):
    def test_actual_firmware_ring_crc_and_wrap(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            src=d/"trace.c"
            src.write_text(r"""
#include <stdio.h>
#include <stdlib.h>
#include "trace.h"
int main(void) {
    PLQ110_TRACE t={0};
    for (unsigned i=0;i<20000;i++) TraceByte(&t,'a'+i%26);
    printf("%u %u %08x\n",t.Used,t.Dropped,TraceCrc(&t));
    for (unsigned i=0;i<t.Used;) {
        char h[49]; unsigned n=TraceChunk(&t,i,h);
        if (!n || n>24) return 1;
        printf("%s",h); i+=n;
    }
    return 0;
}
""",encoding="utf-8")
            exe=d/("trace.exe" if os.name=="nt" else "trace")
            subprocess.run([shutil.which("clang") or "cc","-std=c11","-Wall","-Werror",
                            "-I",str(ROOT/"devices/ace6/log"),str(src),"-o",str(exe)],check=True)
            hdr,encoded=subprocess.check_output([str(exe)],text=True).splitlines()
            allbytes=bytes(97+i%26 for i in range(20000))
            expected=allbytes[:4096]+allbytes[-12288:]
            self.assertEqual(bytes.fromhex(encoded),expected)
            self.assertEqual(hdr,f"{CAP} {20000-CAP} {zlib.crc32(expected):08x}")

    def test_valid_read_and_failure_status(self):
        b,r=decode(clean_lines(packets(TEXT)),TOKEN)
        self.assertEqual((b,r["result"],r["complete"]),(TEXT,"STOP",True))

    def test_reject_crc_order_identity_final_and_invalid_positive(self):
        good=clean_lines(packets(TEXT))
        for rows in ([good[0],good[2],good[1],*good[3:]],good[:-1],
                     [good[0].replace(TOKEN,"F"*16),*good[1:]],
                     [good[0],good[1][:-2]+"00",*good[2:]],
                     clean_lines(packets(TEXT.replace(b"STOP",b"PASS"),"PASS"))):
            with self.subTest(), self.assertRaises(ValueError):
                decode(rows,TOKEN)

    def test_positive_requires_kernel_and_dxe_agreement(self):
        for n in (1,2,5):
            pre="PLQ110 MMU boot arguments match the host page-table replay.\n" if n==5 else ""
            text=(f"PLQ110 XNU 26 RAM diagnostic\n{pre}STOPPED AT CHECKPOINT {n}\n"
                  f"ACE6 CHECKPOINT {n} PASS; XNU entry returned.\nStartImage returned=Success\nPLQ110 CP{n} RESULT PASS\n")
            decode_text=lambda s, target: decode(clean_lines(packets(s.encode(),"PASS")),TOKEN,target)[1]
            self.assertEqual(decode_text(text,n)["checkpoint"],n)
            for wrong in (text.replace(f"STOPPED AT CHECKPOINT {n}",f"STOPPED AT CHECKPOINT {3-n}"),
                          text.replace("returned=Success","returned=Invalid Parameter"),
                          text.replace("StartImage returned=Success\n","").replace("STOPPED AT", "StartImage returned=Success\nSTOPPED AT")):
                with self.subTest(target=n), self.assertRaises(ValueError):
                    decode_text(wrong,n)
            with self.assertRaises(ValueError):
                decode_text(text,3-n)
            if n==5:
                with self.assertRaises(ValueError):
                    decode_text(text.replace(pre,""),n)

    def test_cp10_requires_the_return_from_the_boot_cpu(self):
        from c_checkpoint import MARKER
        lines=["PLQ110 XNU 26 RAM diagnostic","PLQ110 MMU boot arguments match the host page-table replay.",
               "STOPPED AT CHECKPOINT 10",MARKER,"ACE6 CHECKPOINT 10 PASS; XNU entry returned.",
               "StartImage returned=Success","PLQ110 CP10 RESULT PASS"]
        def check(rows):return decode(clean_lines(packets(("\n".join(rows)+"\n").encode(),"PASS")),TOKEN,10)[1]
        self.assertEqual(check(lines)["checkpoint"],10)
        for bad in (lines[:3]+lines[4:],lines[:2]+[MARKER,lines[2]]+lines[4:],lines[:1]+lines[2:]):
            with self.assertRaises(ValueError):check(bad)

    def test_ms_descriptor_reaches_android_interface(self):
        d=ms_property()
        length,version,index,count=struct.unpack_from("<IHHH",d)
        self.assertEqual((length,version,index,count),(len(d),0x100,5,1))
        size,typ,nlen=struct.unpack_from("<IIH",d,10)
        self.assertEqual((size,typ,nlen),(len(d)-10,1,40))
        self.assertEqual(d[20:20+nlen].decode("utf-16-le"),"DeviceInterfaceGUID\0")
        size,=struct.unpack_from("<I",d,20+nlen)
        self.assertEqual(size,len(d)-24-nlen)
        self.assertEqual(d[24+nlen:].decode("utf-16-le"),"{F72FE0D4-CBCB-407D-8814-9ED673D0DD6B}\0")

    def test_collector_never_queries_another_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); package=base/"image"; package.mkdir()
            image=b"test only"
            (package/"ace6-xnu26-checkpoint1.img").write_bytes(image)
            (package/"manifest.json").write_text(json.dumps(dict(model="PLQ110",checkpoint=1,includes_userland=False,
                sha256={"image":hashlib.sha256(image).hexdigest()},
                usb_log=dict(id=TOKEN,serial="AC6L"+TOKEN,format="AC6LOG1",limit=CAP))),encoding="utf-8")
            calls=[]
            def runner(argv,timeout):
                calls.append(argv)
                if argv[-1]=="devices":
                    return 0,b"factory\tfastboot\n" + (b"" if len(calls)==1 else f"AC6L{TOKEN}\tfastboot\n".encode())
                return 0,packets(TEXT)
            with patch("watch_log.time.sleep"):
                result=collect(package,base/"out","fastboot",5,runner)
            self.assertEqual(result["result"],"STOP")
            self.assertEqual(calls,[["fastboot","devices"],["fastboot","devices"],
                                    ["fastboot","-s","AC6L"+TOKEN,"getvar","ace6-log"]])
            self.assertEqual((base/"out/firmware.log").read_bytes(),TEXT)
            self.assertTrue(json.loads((base/"out/transport.json").read_text())["received"])


if __name__=="__main__":
    unittest.main()
