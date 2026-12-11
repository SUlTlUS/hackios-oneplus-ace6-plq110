"""Host-only tests for the CP10 APFS carrier. Private payload is optional."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

import ram_root_contract as r
from sources import copy_reference


CLANG = shutil.which("clang")
FLAGS = ["-DHAKIOS_ACE6_HIGH_RAM=1", "-DHAKIOS_ACE6_EXPANDED_RAM=1", "-DHAKIOS_ACE6_RAM_ROOT=1"]
PRIVATE = os.environ.get("ACE6_TEST_RAM_ROOT_PAYLOAD")
C_SOURCE = """
#include "early-loader-contract.h"
int payload(const uint8_t *p, uint64_t n, uint64_t cp) {return ace6_payload_allows_checkpoint(p,n,cp);}
int target(uint64_t n, uint64_t c) {return plq110_root_target_valid(n,c);}
int opt(uint64_t magic, uint32_t v, uint64_t low, uint64_t window, uint64_t cp, uint64_t n) {
    struct ace6_launch_options o={magic,v,64,low,n,window,cp,1,0};
    return ace6_launch_options_valid(&o);
}
int claim(uint32_t t, uint64_t base, uint64_t pages) {return ace6_kernel_claim_valid(t,base,pages);}
int sha(const uint8_t *p, uint64_t n, const uint8_t *want) {return plq110_sha256_matches(p,n,want);}
int tree(const uint8_t *p, uint64_t n, uint64_t base, uint64_t size) {return plq110_dt_root_valid(p,n,base,size);}
int eq(const uint8_t *a,const uint8_t *b,uint64_t size) {return plq110_root_copy_equal(a,b,size);}
int root(const uint8_t *p, uint64_t n) {return ace6_apfs_root_valid(p,n);}
"""


def prop(key, data):
    return struct.pack("<32sI",key.encode(),len(data))+data+bytes((-len(data))%4)


def node(name, props=(), children=()):
    return struct.pack("<II",len(props)+1,len(children))+prop("name",name.encode()+b"\0")+b"".join(props)+b"".join(children)


def image(prefix, *, driver):
    header = bytearray(224)
    header[:2]=b"MZ"
    struct.pack_into("<I",header,60,64)
    header[64:70]=b"PE\0\0\x64\xaa"
    struct.pack_into("<H",header,88,0x20b)
    struct.pack_into("<H",header,156,11 if driver else 10)
    role = (struct.pack("<2Q", 0x3154475436454341, r.CHECKPOINT) if driver
            else r.ENTRY_MARKER.encode()+r.RUNTIME_MARKER.encode()+r.SINGLE_CORE_MARKER.encode()+r.FINAL_CMDLINE.encode()+bytes(1))
    return bytes(header)+prefix+r.WINDOW_STAMP+role


class StageTests(unittest.TestCase):
    def test_private_only(self):
        with self.assertRaises(ValueError):
            r.prepare_stage_files(r.REFERENCE)
        with self.assertRaises(ValueError):
            r.prepare_loader_source(r.ROOT/"out/../devices/ace6/reference/stage-uefi.py")
        with tempfile.TemporaryDirectory() as d:
            b=Path(d)/"b"; b.mkdir()
            (b/"early-loader-contract.h").symlink_to(r.REFERENCE/"early-loader-contract.h")
            with self.assertRaises(ValueError):
                r.prepare_loader_headers(b)

    def test_stage_guards(self):
        with tempfile.TemporaryDirectory() as d:
            b=Path(d)/"board"; b.mkdir()
            copy_reference(b,["stage-uefi.py","validate-early-payload.py","early-loader-contract.h","ram-root-profile.h"])
            p=b/"stage-uefi.py"
            p.write_text(p.read_text().replace("choices=(0,999,1,2,3,4,5,11,","choices=(10,"))
            r.prepare_stage_files(b)
            self.assertIn("choices=(10,),required=True",p.read_text())
            self.assertIn(r.STAMP.hex(),p.read_text())
            profile=json.loads((b/"ram-root-profile.json").read_text())
            self.assertEqual((profile["root_sha256"],profile["kernel_sha256"],profile["launch_checkpoint"]),(r.ROOT_SHA256,r.KERNEL_SHA256,10))
            self.assertNotIn("requires target 0",(b/"validate-early-payload.py").read_text())
            for args in ([],["--ram-root"],["--ram-root","--launch-checkpoint","0"],["--ram-root","--launch-checkpoint","999"],["--launch-checkpoint","10"]):
                result=subprocess.run([sys.executable,str(b/"validate-early-payload.py"),str(b/"missing.xnup"),*args],capture_output=True)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b"requires explicit CP10",result.stderr)
            if PRIVATE:
                result=subprocess.check_output([sys.executable,str(b/"validate-early-payload.py"),PRIVATE,"--ram-root","--launch-checkpoint","10"])
                self.assertTrue(json.loads(result)["contract_valid"])

    def test_driver_loader_pair(self):
        loader=image(r.STAMP,driver=False); dxe=image(r.STAMP,driver=True)
        self.assertTrue(r.verify_pair(loader,dxe))
        for damaged in (r.STAMP[:-1],r.STAMP+ r.STAMP,r.STAMP[:8]+bytes(len(r.STAMP)-8)):
            with self.assertRaises(ValueError):
                r.verify_pair(image(damaged,driver=False),dxe)
        with self.assertRaises(ValueError):
            r.verify_pair(loader,dxe.replace(struct.pack("<2Q",0x3154475436454341,10),struct.pack("<2Q",0x3154475436454341,0)))
        with self.assertRaises(ValueError):
            r.verify_pair(loader.replace(r.RUNTIME_MARKER.encode(),b"x"),dxe)
        with self.assertRaises(ValueError):
            r.verify_pair(loader,dxe.replace(r.WINDOW_STAMP,r.WINDOW_STAMP[:8]+bytes(32)))

    def test_private_source_changes(self):
        common=r.ROOT/"out/ace6/common"
        if not (common/"xnuloader/loader.c").is_file():
            self.skipTest("private pinned common source is absent")
        from sources import common_file
        with tempfile.TemporaryDirectory() as d:
            tmp=Path(d); src=tmp/"xnuloader/loader.c"
            for name in ("efi.h","loader.c"):
                common_file(common,"xnuloader/"+name,tmp/"xnuloader"/name)
            subprocess.run(["git","apply","--whitespace=nowarn","--include=xnuloader/loader.c",
                            "--include=xnuloader/efi.h",str(r.REFERENCE/"patches/kernel-common.patch")],cwd=tmp,check=True)
            r.prepare_loader_source(src)
            s=src.read_text()
            self.assertEqual(s.count(r.RUNTIME_MARKER),1)
            self.assertLess(s.index("PLQ110 root copy bounds differ"),s.index("memcpy((void *)rd_pa"))
            self.assertLess(s.index("ba->deviceTreeLength = dt_len;"),s.index(r.RUNTIME_MARKER))
            self.assertLess(s.index(r.RUNTIME_MARKER),s.index("if (loader_save_ctx() == 0)"))
            self.assertIn("rd_pa, rd_size, plq110_root_profile.root_sha",s)
            self.assertIn("if (!have_checkpoint || checkpoint != PLQ110_ROOT_CP",s)
            run=s[s.index("run_kernel(int have_checkpoint, uint64_t checkpoint)"):s.index("recording_data = NULL;")]
            self.assertNotIn('more_cores |=',run)
            self.assertNotIn('for (const char *c = "cpus=1 "',run)
            self.assertNotIn("PSCI_AFFINITY_INFO",run)
            self.assertIn("const int more_cores = 0;",run)
            self.assertIn("boot_core != 0 || cpu_count != 1",run)
            self.assertIn('!str_eq(ba->commandLine, "'+r.FINAL_CMDLINE+'")',run)
            self.assertIn(r.SINGLE_CORE_MARKER,run)
            # Execute the actual source fragment to catch duplicated cpus arguments,
            # optional mode leakage, or a silently truncated published boot line.
            if CLANG:
                block=run[run.index("    static const char root_prefix[]"):run.index("\t/* --- device tree")]
                testcode = """#include <string.h>
#define BOOT_LINE_LENGTH 1024
#define ACE6_EARLY_CMDLINE "cpus=1 bootcpu=0 -v"
#define str_eq(a,b) (!strcmp(a,b))
#define print(...) ((void)0)
static int sample(const char *input, char *out, int optional){
    struct { const char *cmdline, *kernel_version; } pi={input,0};
    struct { unsigned uart; } plat={0}, *PLAT=&plat;
    struct { char commandLine[1024]; } args={{0}}, *ba=&args;
    int block_enabled=optional, wdt_armed=0;
""" + block + """
    strcpy(out, ba->commandLine); return 1;
}
int main(void) { char out[1024]={0};
    return !(sample("cpus=1 bootcpu=0 -v",out,0) && !strcmp(out,"""+ '"'+r.FINAL_CMDLINE+'"' + """)
           && !sample("cpus=1 bootcpu=0 -v",out,1) && !sample("cpus=2 bootcpu=0 -v",out,0));
}
"""
                replay=tmp/"args.c"; replay.write_text(testcode)
                subprocess.run([CLANG,"-std=c11","-Werror","-Wall",str(replay),"-o",str(tmp/"args")],check=True)
                subprocess.run([tmp/"args"],check=True)


@unittest.skipUnless(CLANG,"clang is required for the freestanding C contract")
class FirmwareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.b=Path(cls.tmp.name)/"board"; cls.b.mkdir()
        copy_reference(cls.b,["early-loader-contract.h","early-loader-entry.h"])
        r.prepare_loader_headers(cls.b)
        cls.src=cls.b/"check.c"; cls.src.write_text(C_SOURCE)
        lib=cls.b/"check.so"
        link="-dynamiclib" if sys.platform=="darwin" else "-shared"
        subprocess.run([CLANG,"-std=c11","-Wall","-Wextra","-Werror","-O2","-fPIC",link,*FLAGS,str(cls.src),"-o",str(lib)],check=True)
        cls.c=C.CDLL(str(lib))
        U=C.c_uint64; W=C.c_uint32; P=C.c_char_p
        for name,args in dict(payload=[P,U,U],target=[U,U],opt=[U,W,U,U,U,U],claim=[W,U,U],sha=[P,U,P],
                              tree=[P,U,U,U],eq=[P,P,U],root=[P,U]).items():
            fn=getattr(cls.c,name); fn.argtypes=args; fn.restype=C.c_int
        if PRIVATE:
            cls.raw=r._blob(PRIVATE,r.XNUP_BYTES,r.XNUP_BYTES)

    def test_freestanding_variant(self):
        command=[CLANG,"--target=aarch64-unknown-windows","-std=c11","-O1","-ffreestanding","-mgeneral-regs-only",
                 "-fno-builtin","-fno-stack-protector","-Wall","-Wextra","-Werror","-c",str(self.src),"-o",str(self.b/"check.obj")]
        subprocess.run(command+FLAGS,check=True)
        self.assertEqual((self.b/"check.obj").read_bytes().count(r.STAMP),1)
        for flags in (FLAGS[:-1],FLAGS[1:],FLAGS[:1]+FLAGS[2:],FLAGS[:-1]+["-DHAKIOS_ACE6_RAM_ROOT=0"],FLAGS+["-DHAKIOS_ACE6_SMP_CHECKPOINT=74"]):
            self.assertNotEqual(subprocess.run(command+flags,capture_output=True).returncode,0)

    def test_sha_padding_and_lengths(self):
        for n in (0,1,3,55,56,57,63,64,65,120,127,128,129,8193):
            data=bytes(i%251 for i in range(n))
            self.assertEqual(self.c.sha(data,n,hashlib.sha256(data).digest()),1,n)
            self.assertEqual(self.c.sha(data,n,bytes(32)),0,n)
        self.assertEqual(self.c.sha(None,0,bytes(32)),0)
        self.assertEqual(self.c.sha(b"x",r.XNUP_BYTES+1,bytes(32)),0)

    def test_runtime_geometry_and_checkpoint(self):
        self.assertEqual(self.c.target(r.XNUP_BYTES,10),1)
        magic=0x3448434e554c3641
        args=[magic,4,r.LOW_BASE,r.LOW_BYTES,10,r.XNUP_BYTES]
        self.assertEqual(self.c.opt(*args),1)
        for key,value in ((0,0x3348434e554c3641),(1,3),(2,r.HIGH_BASE),(3,1<<30),(4,0),(4,1),(4,999),(4,21),(5,r.XNUP_BYTES-1)):
            variant=args.copy(); variant[key]=value
            self.assertEqual(self.c.opt(*variant),0)
        for cp in (0,999,1,5,11,21,74,75):
            self.assertEqual(self.c.payload(None,r.XNUP_BYTES,cp),0)
        self.assertEqual(self.c.payload(None,r.XNUP_BYTES,10),0)
        self.assertEqual(self.c.root(None,r.ROOT_BYTES),0)
        self.assertEqual(self.c.claim(2,r.HIGH_BASE,r.HIGH_BYTES//4096),1)
        self.assertEqual(self.c.claim(2,r.HIGH_BASE,1<<18),0)
        self.assertEqual(self.c.claim(7,r.HIGH_BASE,r.HIGH_BYTES//4096),0)

    def test_memory_map_path_and_copied_bytes(self):
        pa=0x902000000
        data=struct.pack("<QQ",pa,r.ROOT_BYTES)
        disk=prop("RAMDisk",data)
        mmap=lambda props: node("memory-map",props)
        chosen=lambda children: node("chosen",children=children)
        root=lambda children: node("device-tree",children=children)
        full=root([node("soc"),chosen([mmap([disk])])])
        self.assertEqual(self.c.tree(full,len(full),pa,r.ROOT_BYTES),1)
        others=(full+b"\0",full[:-1],root([mmap([disk])]),root([chosen([mmap([disk,disk])])]),
                root([chosen([mmap([disk]),mmap([])])]),root([chosen([mmap([disk])]),chosen([])]),
                root([chosen([mmap([disk,prop("RAMDisk1",data)])])]),root([chosen([mmap([prop("RAMDisk",data[:-1])])])]),
                root([chosen([mmap([prop("RAMDisk",struct.pack("<QQ",pa+0x4000,r.ROOT_BYTES))])])]),
                root([chosen([mmap([prop("RAMDisk",struct.pack("<QQ",pa,r.ROOT_BYTES-4096))])])]))
        for tree in others:
            self.assertEqual(self.c.tree(tree,len(tree),pa,r.ROOT_BYTES),0)
        block=bytes(r.ROOT_BYTES); changed=block[:-1]+b"1"
        self.assertEqual(self.c.eq(block,bytes(bytearray(block)),r.ROOT_BYTES),1)
        self.assertEqual(self.c.eq(block,changed,r.ROOT_BYTES),0)
        self.assertEqual(self.c.eq(block,block,r.ROOT_BYTES-1),0)

    @unittest.skipUnless(PRIVATE,"set ACE6_TEST_RAM_ROOT_PAYLOAD to use the ignored host carrier")
    def test_exact_private_xnup_and_mutations(self):
        raw=self.raw
        self.assertEqual(r.inspect_payload(raw)["root_fnv1a64"],hex(r.ROOT_FNV1A64))
        self.assertEqual(self.c.payload(raw,len(raw),10),1)
        for cp in (0,1,999,21):
            self.assertEqual(self.c.payload(raw,len(raw),cp),0)
        ro=8+24+((r.KERNEL_BYTES+15)&~15)+24
        cmd=ro+r.ROOT_BYTES+24
        for name,index in (("header",4),("entry padding",8+11),("kernel",32+1024),
                           ("kernel padding",32+r.KERNEL_BYTES),("APFS superblock",ro+32),
                           ("root contents",ro+r.ROOT_BYTES-8),("command line",cmd+8),("fallback",cmd+32+24),
                           ("terminator",len(raw)-1)):
            with self.subTest(name=name):
                b=bytearray(raw); b[index]^=1; actual=bytes(b)
                self.assertEqual(self.c.payload(actual,len(actual),10),0)
                with self.assertRaises(ValueError):
                    r.inspect_payload(actual)
        self.assertEqual(self.c.payload(raw,len(raw)-1,10),0)
        with self.assertRaises(ValueError):
            r.inspect_payload(raw[:-1])


if __name__=="__main__":
    unittest.main()
