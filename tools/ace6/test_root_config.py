"""Independent tests for the single approved CP31 root carrier and evidence."""
import ctypes
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

import root_config as c
import root_clock as cp14
import ram_root_contract as cp10
from clock_checkpoint import CP31_ENTRY,CP31_RETURN,GENERIC
from sources import copy_reference


def irq(phase):
    return [f"PLQ110 GIC {phase} D ctl=1 typer=2 rd=3 waker=4",
            f"PLQ110 GIC {phase} PPI27 group=1 mod=0 enable=0 pending=0 active=0 prio=80",
            f"PLQ110 GIC {phase} CPU sre=1 ctl=0 pmr=80 bpr=0 en=0 ap1r0=0 vctl=0 daif=3c0"]

def positive(n=0x4028):
    return ["PLQ110 XNU 26 RAM diagnostic",*irq("BEFORE"),
        "RESERVE payload=c0000000 status=Success","HIGH WINDOW add=900000000 bytes=180000000 ABI=4",
        "HIGH RESERVE base=900000000 bytes=180000000 status=Success","HIGH PROFILE window=900000000..a80000000 ABI=4",
        c.ENTRY_MARKER,"DXE-owned high phys window 900000000 size 180000000","ramdisk at pa 90593c000 size 400000",
        "PLQ110 MMU boot arguments match the host page-table replay.",CP31_ENTRY,c.SINGLE_CORE_MARKER,c.RUNTIME_MARKER,
        f"device tree 905d3c000 len {n:x}, boot_args 905d4c000, top 905d50000","cmdline: "+c.FINAL_CMDLINE,
        "STOPPED AT CHECKPOINT 31",CP31_RETURN,
        f"PLQ110 CP31 SecureDT root={c.DT_VA:x} end={c.DT_VA+n:x} bytes={n:x} initialized=1",c.RETURN_MARKER,
        GENERIC,"ACE6 CHECKPOINT 31 PASS; XNU entry returned.","StartImage returned=Success",*irq("AFTER"),
        "PLQ110 framebuffer check PASS","PLQ110 CP31 RESULT PASS"]

def blob(rows): return ("\r\n".join(rows)+"\r\n").encode()
TOKEN="AABBCCDDEEFF1234"

def transport(raw):
    return [f"AC6LOG1 {TOKEN} {len(raw):04x} {zlib.crc32(raw):08x} 00000000 PASS",
            *[f"L{i:04x} {raw[i:i+24].hex()}" for i in range(0,len(raw),24)],"AC6END"]


class Proofs(unittest.TestCase):
    def test_positive_both_rtc_shapes(self):
        for n in c.DT_SIZES:
            raw=blob(positive(n))
            got,fields=c.decode(transport(raw),TOKEN)
            self.assertEqual(got,raw);self.assertEqual(fields["device_tree_bytes"],n)
            self.assertTrue(fields["xnu_secure_dt_observed"]);self.assertEqual(fields["gic_survey"]["changed_fields"],[])
            self.assertFalse(fields["root_mount_verified"]);self.assertFalse(fields["process_execution_observed"])
            self.assertFalse(fields["wfe_event_stream_enabled"])
            self.assertEqual(fields["wfe_timeout_event_index"],4)

    def test_wrong_order_timer_gic_lengths_and_fields(self):
        normal=blob(positive());a=c.RETURN_MARKER.encode();m=GENERIC.encode()
        for old,new in ((a,m),(a,b"other"),(b"905d4c000",b"90594c000"),(b"bytes=4028 initialized=1",b"bytes=3ff4 initialized=1"),
                        (b"initialized=1",b"initialized=0"),(b"end=fffffff009d40028",b"end=fffffff009d4002c"),
                        (b"PLQ110 GIC AFTER CPU sre=1 ctl=0",b"PLQ110 GIC AFTER CPU sre=1 ctl=2"),
                        (b"PLQ110 framebuffer",b"PLQ110 VT guard hz=19200000\r\nPLQ110 framebuffer"),
                        (b"PLQ110 GIC BEFORE D",b"not a GIC sample"),(b"STOPPED AT CHECKPOINT 31",b"STOPPED AT CHECKPOINT 14")):
            self.assertIn(old,normal)
            with self.assertRaises(ValueError):c.decode(transport(normal.replace(old,new)),TOKEN)
        with self.assertRaises(ValueError):c.decode(transport(normal),"0000000000000000")
        with self.assertRaises(ValueError):c.verify_log(blob(positive(0x402c)))
        swap=normal.replace(a,b"__MOVE__").replace(CP31_RETURN.encode(),a).replace(b"__MOVE__",CP31_RETURN.encode())
        with self.assertRaises(ValueError):c.verify_log(swap)


class Firmware(unittest.TestCase):
    def test_stage_strict_variants_and_c_return(self):
        with tempfile.TemporaryDirectory() as d:
            b=Path(d)/"board";b.mkdir()
            copy_reference(b,["early-loader-contract.h","stage-uefi.py","validate-early-payload.py","ram-root-profile.h"])
            c.prepare_stage_files(b)
            py=(b/"stage-uefi.py").read_text()
            self.assertIn("choices=(31,),required=True",py)
            self.assertIn(c.STAMP.hex(),py);self.assertIn(c.BIND_STAMP.hex(),py)
            for p in (cp10.STAMP,cp14.STAMP,cp14.BIND_STAMP): self.assertNotIn(p.hex(),py)
            for target in (0,1,10,14,16,30,32,999):
                bad=subprocess.run([sys.executable,str(b/"validate-early-payload.py"),str(b/"missing"),
                                    "--ram-root","--launch-checkpoint",str(target)],capture_output=True)
                self.assertIn(b"requires explicit CP31",bad.stderr)
            if shutil.which("clang"):
                src=b/"check.c";src.write_text("""
#include "early-loader-contract.h"
int target(uint64_t cp) {return plq110_root_target_valid(PLQ110_ROOT_XNUP_BYTES,cp);}
int dt(uint64_t n, uint64_t size) {
    uint64_t va=0xfffffff009d3c000ULL;return plq110_clock_readback_valid(va,n,va,va+n,size,1);}
int payload(const uint8_t *p, uint64_t n,uint64_t cp){return ace6_payload_allows_checkpoint(p,n,cp);}
""")
                flags=["-DHAKIOS_ACE6_HIGH_RAM=1","-DHAKIOS_ACE6_EXPANDED_RAM=1","-DHAKIOS_ACE6_RAM_ROOT=1"]
                lib=b/"c.so";subprocess.run(["clang",*flags,"-std=c11","-O2","-Werror","-Wall","-Wextra","-fPIC",
                        "-dynamiclib" if sys.platform=="darwin" else "-shared",str(src),"-o",str(lib)],check=True)
                dll=ctypes.CDLL(str(lib));u=ctypes.c_uint64
                dll.target.argtypes=[u];dll.dt.argtypes=[u,u];dll.payload.argtypes=[ctypes.c_char_p,u,u]
                self.assertTrue(dll.target(31))
                for n in (0,1,10,14,16,30,32,999):self.assertFalse(dll.target(n))
                for n in c.DT_SIZES:self.assertTrue(dll.dt(n,n));self.assertFalse(dll.dt(n,n+1))
                self.assertFalse(dll.dt(0x400c,0x400c))
                p=cp10.ROOT/"out/ace6/xnu26-rootconfig/ace6-xnu26.xnup"
                if p.is_file():
                    raw=cp10._blob(p,cp10.XNUP_BYTES,cp10.XNUP_BYTES)
                    self.assertTrue(dll.payload(raw,len(raw),31));self.assertFalse(dll.payload(raw,len(raw),14))
                    changed=bytearray(raw);changed[1100]^=1
                    self.assertFalse(dll.payload(bytes(changed),len(raw),31))

    @unittest.skipUnless((cp10.ROOT/"out/ace6/xnu26-rootconfig/ace6-xnu26.efi").is_file(),"private linked CP31 root EFI absent")
    def test_actual_qualified_compiled_efi(self):
        b=cp10.ROOT/"out/ace6/xnu26-rootconfig"
        e=cp10._blob(b/"ace6-xnu26.efi",2<<20)
        self.assertTrue(c.verify_component(e));self.assertEqual(c.inspect_payload(b/"ace6-xnu26.xnup")["launch_checkpoint"],31)
        for m in (c.ENTRY_MARKER,c.SINGLE_CORE_MARKER,c.RUNTIME_MARKER,c.RETURN_MARKER,CP31_ENTRY,CP31_RETURN,GENERIC):
            self.assertIn(m.encode(),e)
        for f in (cp10.verify_component,cp14.verify_component):
            with self.assertRaises(ValueError):f(e)
        for record in (c.STAMP,c.BIND_STAMP):
            v=record[:-1]+bytes([record[-1]^1])
            with self.assertRaises(ValueError):c.verify_component(e.replace(record,v))


if __name__=="__main__":
    unittest.main()
