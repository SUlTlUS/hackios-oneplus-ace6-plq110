"""Cross-check the freestanding EFI checksum against independent IEEE CRC-32 vectors."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zlib

from board import ROOT
from profiles import names


class IntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.tmp.name)
        cls.exe=cls.root/("crc.exe" if os.name=="nt" else "crc")
        src=cls.root/"harness.c"
        src.write_text(r"""
#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include "payload-integrity.h"
int main(int argc,char **argv) {
    if(argc!=2) return 1;
    FILE *f=fopen(argv[1],"rb"); if(!f || fseek(f,0,SEEK_END)) return 2;
    long n=ftell(f); if(n<0 || n>49000000 || fseek(f,0,SEEK_SET)) return 3;
    uint8_t *p=malloc((size_t)n+1); if(!p || fread(p,1,(size_t)n,f)!=(size_t)n) return 4;
    printf("%08x\n",(unsigned)plq110_payload_crc32(p,(uint64_t)n));
    free(p); fclose(f); return 0;
}
""",encoding="utf-8")
        subprocess.run([shutil.which("clang") or "cc","-O2","-std=c11","-Wall","-Werror",
                        "-I",str(ROOT/"devices/ace6"),str(src),"-o",str(cls.exe)],check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def actual(self,path):
        return int(subprocess.check_output([str(self.exe),str(path)]).strip(),16)

    def test_published_vectors_and_one_changed_byte(self):
        f=self.root/"vector"
        for data,expected in [(b"",0),(b"123456789",0xcbf43926),
                              (bytes(range(256))*127,zlib.crc32(bytes(range(256))*127))]:
            with self.subTest(size=len(data)):
                f.write_bytes(data)
                self.assertEqual(self.actual(f),expected)
        f.write_bytes(b"123456788")
        self.assertNotEqual(self.actual(f),0xcbf43926)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE"),"optional private bundle unavailable")
    def test_complete_xnup(self):
        f=ROOT/"out/ace6/xnu26/ace6-xnu26.xnup"
        crc=0
        with f.open("rb") as fh:
            for block in iter(lambda:fh.read(1<<20),b""):
                crc=zlib.crc32(block,crc)
        self.assertEqual(self.actual(f),crc)

    def test_isolated_build_tag(self):
        self.assertEqual(names(True,True,True,"crc"),("PLQ110UsbLog_crc","ace6UsbLog_crc"))
        for tag in ("/tmp/x","a/b","..","a"*17):
            with self.subTest(tag=tag),self.assertRaises(ValueError):
                names(True,True,True,tag)
        with self.assertRaises(ValueError):
            names(True,True,False,"crc")
