"""Fixed CP14 root carrier C, address binding, source isolation and stage tests."""
import ctypes
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

import root_clock as c
import ram_root_contract as r
from sources import copy_reference,common_file

PRIVATE=os.environ.get("ACE6_TEST_RAM_ROOT_PAYLOAD")
CLANG=shutil.which("clang")
FLAGS=["-DHAKIOS_ACE6_HIGH_RAM=1","-DHAKIOS_ACE6_EXPANDED_RAM=1","-DHAKIOS_ACE6_RAM_ROOT=1"]


def component(driver=False):
    b=bytearray(224)
    b[:2]=b"MZ"
    struct.pack_into("<I",b,60,64)
    b[64:70]=b"PE\0\0\x64\xaa"
    struct.pack_into("<H",b,88,0x20b)
    struct.pack_into("<H",b,156,11 if driver else 10)
    text=struct.pack("<2Q",0x3154475436454341,14) if driver else b"\0".join(x.encode() for x in
                       (c.ENTRY_MARKER,c.RUNTIME_MARKER,c.SINGLE_CORE_MARKER,c.RETURN_MARKER,c.FINAL_CMDLINE))+b"\0"
    return bytes(b)+c.WINDOW_STAMP+c.STAMP+c.BIND_STAMP+text


class Clock(unittest.TestCase):
    def test_distinct_firmware(self):
        a=component();d=component(True)
        self.assertTrue(c.verify_pair(a,d))
        for b in (a.replace(c.STAMP,r.STAMP),a+r.STAMP,a+c.BIND_STAMP,a.replace(c.BIND_STAMP[-8:],bytes(8)),
                  a.replace(c.RETURN_MARKER.encode(),b"?"),a.replace(c.WINDOW_STAMP,b"x")):
            with self.assertRaises(ValueError): c.verify_pair(b,d)
        with self.assertRaises(ValueError): r.verify_component(a)
        with self.assertRaises(ValueError): c.verify_pair(a,a)
        with self.assertRaises(ValueError): c.verify_pair(a,d.replace(b"ACE6TGT1"+bytes([14]),b"ACE6TGT1"+bytes([10])))

    def test_stage_and_shutdown_targets(self):
        with tempfile.TemporaryDirectory() as temp:
            b=Path(temp)/"board";b.mkdir()
            copy_reference(b,["stage-uefi.py","validate-early-payload.py","early-loader-contract.h","ram-root-profile.h"])
            p=b/"stage-uefi.py";p.write_text(p.read_text().replace("choices=(0,999,1,2,3,4,5,11,","choices=(14,"))
            c.prepare_stage_files(b)
            s=p.read_text()
            self.assertIn("choices=(14,),required=True",s)
            self.assertNotIn(r.STAMP.hex(),s)
            self.assertIn(c.STAMP.hex(),s)
            self.assertIn(c.BIND_STAMP.hex(),s)
            for n in (0,10,11,13,15,999):
                res=subprocess.run([sys.executable,str(b/"validate-early-payload.py"),str(b/"absent"),"--ram-root",
                                    "--launch-checkpoint",str(n)],capture_output=True)
                self.assertNotEqual(res.returncode,0)
                self.assertIn(b"explicit CP14",res.stderr)
            if PRIVATE:
                subprocess.run([sys.executable,str(b/"validate-early-payload.py"),PRIVATE,"--ram-root","--launch-checkpoint","14"],
                               check=True,stdout=subprocess.DEVNULL)
            if CLANG:
                src=b/"test.c";src.write_text("""
#include "early-loader-contract.h"
int match(uint64_t va, uint64_t n, uint64_t root, uint64_t end, uint64_t size, uint32_t init)
{ return plq110_clock_readback_valid(va,n,root,end,size,init); }
int target(uint64_t n) {return plq110_root_target_valid(PLQ110_ROOT_XNUP_BYTES,n);}
int valid(const uint8_t *p, uint64_t n, uint64_t c) {return ace6_payload_allows_checkpoint(p,n,c);}
""")
                lib=b/"contract.so"
                subprocess.run([CLANG,*FLAGS,"-std=c11","-Wall","-Wextra","-Werror","-fPIC",
                                "-dynamiclib" if sys.platform=="darwin" else "-shared",str(src),"-o",str(lib)],check=True)
                engine=ctypes.CDLL(str(lib));u=ctypes.c_uint64
                engine.match.argtypes=[u]*5+[ctypes.c_uint32]
                engine.target.argtypes=[u];engine.valid.argtypes=[ctypes.c_char_p,u,u]
                ok=[c.DT_VA,0x400c,c.DT_VA,c.DT_VA+0x400c,0x400c,1]
                self.assertTrue(engine.match(*ok))
                for index,value in ((0,c.DT_PA),(1,0),(1,0x10001),(2,c.DT_VA+4),(3,c.DT_VA),(4,0x4008),(5,0),(5,2)):
                    alt=ok.copy();alt[index]=value;self.assertFalse(engine.match(*alt))
                for n in (0,1,10,11,13,15,999): self.assertFalse(engine.target(n))
                self.assertTrue(engine.target(14))
                if PRIVATE:
                    raw=r._blob(PRIVATE,r.XNUP_BYTES,r.XNUP_BYTES)
                    self.assertTrue(engine.valid(raw,len(raw),14))
                    self.assertFalse(engine.valid(raw,len(raw),10))
                    self.assertFalse(engine.valid(raw[:-1],len(raw)-1,14))
                    b1=bytearray(raw);b1[33]^=1
                    self.assertFalse(engine.valid(bytes(b1),len(b1),14))
                obj=b/"contract.obj"
                subprocess.run([CLANG,*FLAGS,"--target=aarch64-unknown-windows","-std=c11","-O1","-ffreestanding",
                                "-mgeneral-regs-only","-fno-builtin","-c",str(src),"-o",str(obj)],check=True)
                blob=obj.read_bytes()
                self.assertEqual(blob.count(c.STAMP),1);self.assertEqual(blob.count(c.BIND_STAMP),1)
                self.assertNotIn(r.STAMP_MAGIC,blob)

    @unittest.skipUnless(PRIVATE,"requires pinned private XNUP")
    def test_addresses_return_sequence_and_cp10_unchanged(self):
        contract=c.inspect_payload(PRIVATE)
        for name,va,width in c.SYMBOLS:
            hit=contract["secure_dt_symbols"][name]
            self.assertEqual((hit["va"],hit["pa"],hit["bytes"]),(hex(va),hex(va-c.VIRT+r.HIGH_BASE),width))
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"cp14";p.mkdir(); a=Path(temp)/"cp10";a.mkdir()
            for b in (p,a): copy_reference(b,["early-loader-entry.h","early-loader-contract.h"])
            r.prepare_loader_headers(a)
            before=[(a/n).read_bytes() for n in ("early-loader-contract.h","early-loader-entry.h","ram-root-profile.h")]
            early=p/"early-loader-entry.h"; s=early.read_text()
            anchor="if (!ace6_launch_options_valid(&options))"
            s=s.replace(anchor,"if (!ace6_launch_options_valid(&options) || (options.checkpoint != 14 && options.checkpoint != 999))")
            anchor="if (loader_ctx[CTX_REASON] == 2 && loader_ctx[CTX_ESR] == options.checkpoint) {"
            s=s.replace(anchor,anchor+'\n        print("Generic clock return.\\n");')
            early.write_text(s)
            c.prepare_loader_headers(p,PRIVATE)
            s=early.read_text()
            marks=[s.index(t) for t in ("run_kernel(1, options.checkpoint)","loader_ctx[CTX_ESR] == PLQ110_ROOT_CP",
                    "READ_SYSREG(SCTLR_EL1)",'__asm__ volatile ("dsb sy; isb"', "uint64_t dt_root =", c.RETURN_MARKER,
                    "Generic clock return.")]
            self.assertEqual(marks,sorted(marks))
            self.assertNotIn("options.checkpoint != 999",s)
            self.assertEqual(before,[(a/n).read_bytes() for n in ("early-loader-contract.h","early-loader-entry.h","ram-root-profile.h")])
        with self.assertRaises(ValueError): c._symbol_review(b"bad")

    def test_loader_source_guards(self):
        common=r.ROOT/"out/ace6/common"
        if not (common/"xnuloader/loader.c").is_file(): self.skipTest("private pinned common is absent")
        with tempfile.TemporaryDirectory() as t:
            tmp=Path(t)
            for n in ("efi.h","loader.c"): common_file(common,"xnuloader/"+n,tmp/"xnuloader"/n)
            subprocess.run(["git","apply","--whitespace=nowarn","--include=xnuloader/loader.c","--include=xnuloader/efi.h",
                            str(r.REFERENCE/"patches/kernel-common.patch")],cwd=tmp,check=True)
            f=tmp/"xnuloader/loader.c";c.prepare_loader_source(f);s=f.read_text()
            seq=[s.index(x) for x in ("memcpy((void *)rd_pa","ba->deviceTreeLength = dt_len;",
                  "PLQ110 CP14 SecureDT initial globals","plq110_clock_dt_len = ba->deviceTreeLength;",
                  c.RUNTIME_MARKER,"if (loader_save_ctx() == 0)")]
            self.assertEqual(seq,sorted(seq))
            self.assertIn("!str_eq(ba->commandLine, \""+c.FINAL_CMDLINE+"\")",s)
            self.assertIn("boot_core != 0 || cpu_count != 1",s)
            self.assertNotIn(r.RUNTIME_MARKER,s)


if __name__=="__main__":
    unittest.main()
