"""Validate dedicated CP31 evidence, source pinning, ranges and isolated generated EFI code."""

from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

import clock_checkpoint as clock


class ContractTests(unittest.TestCase):
    def test_cpu_fingerprint_and_symbol_window(self):
        self.assertEqual(clock.REAL_CPU["CNTKCTL_EL1"],0)
        self.assertEqual(len(clock.cpu_hash()),64)
        self.assertLessEqual(clock.IMAGE_LO,clock.EVENT_PA)
        self.assertLessEqual(clock.EVENT_PA+4,clock.IMAGE_END)
        self.assertEqual(len(clock.OLD_NO_ROOT_31),6)

    def test_no_guards_for_unsafe_checkpoint(self):
        with self.assertRaises(ValueError):clock.build_guards(None,None,{},None,14)
        with self.assertRaises(ValueError):clock.validate({},31)


@unittest.skipUnless(os.environ.get("ACE6_PROGRESS_PRIVATE"),"requires the private loader source and kernel")
class LinkedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=json.loads(clock.bp.read_bounded(os.environ["ACE6_PROGRESS_PRIVATE"],65536))
        cls.old=json.loads(clock.bp.read_bounded(cls.e["cp31_manifest"],65536))["kernel"]

    def test_old_proof_is_atomic_and_negative_markers(self):
        self.assertTrue(clock.validate(self.old))
        for mutate in ("hash","root","n","stub","value"):
            r=deepcopy(self.old);p=r["clock_return_review"]
            if mutate=="hash":p["source_sha256"]["clock_checkpoint.py"]="0"*64
            if mutate=="root":p["root"]=True
            if mutate=="n":p["runs"][0]["steps"]+=1
            if mutate=="stub":p["runs"][0]["stub"]=p["runs"][1]["stub"]
            if mutate=="value":p["symbol"]["initial"]=4
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):clock.validate(r)

    @staticmethod
    def disk_bytes(manifest):
        b=clock.bp.read_bounded(Path(manifest).with_name("ace6-xnu26.xnup"),48_000_000)
        p=8
        for _ in range(6):
            name,n,pad=struct.unpack_from("<16sII",b,p);p+=24
            if name.rstrip(bytes(1))==b"ramdisk":return b[p:p+n]
            p+=(n+15)&~15
        raise ValueError("source XNUP contains no RAM disk")

    def test_compiled_private_guards_for_both_carriers(self):
        e=self.e
        base=Path(e["loader_src"]);disk=self.disk_bytes(e["root_manifest"])
        for root in (False,True):
            with self.subTest(root=root),tempfile.TemporaryDirectory(dir=e["temporary_parent"]) as tmp:
                dest=Path(tmp);src=dest/"xnuloader";src.mkdir()
                board=dest/"devices/ace6";(board/"smp").mkdir(parents=True)
                for name in ("cpu-topology.h","efi.h","identity.h","identity_v57.h","loader.c","return-path.h"):
                    shutil.copyfile(base/name,src/name)
                for name in ("early-loader-contract.h","early-loader-entry.h","payload-integrity.h","smp/Topology.h"):
                    shutil.copyfile(base.parent/"devices/ace6"/name,board/name)
                early=board/"early-loader-entry.h"
                s=early.read_text()
                old='print("PLQ110 first C checkpoint returned on the boot CPU.\\n");'
                self.assertEqual(s.count(old),1)
                early.write_text(s.replace(old,'print("'+clock.GENERIC+'\\n");'))
                rec=json.loads(clock.bp.read_bounded(e["root_manifest"] if root else e["plain_manifest"],65536))["kernel"]
                proof=clock.build_guards(src,Path(e["kernel"]),rec,Path(e["fdt"]),31,disk if root else None)
                self.assertTrue(clock.validate(rec))
                self.assertEqual(proof["root"],root)
                self.assertTrue(all(r["event_index"]==4 and r["final_cntkctl"]=="0x0" for r in proof["runs"]))
                self.assertLess(early.read_text().index(clock.CP31_RETURN),early.read_text().index(clock.GENERIC))
                # Compile both private guards against the complete loader ABI.
                # The root-profile production pipeline additionally supplies its own headers.
                cc=e["clang"]
                subprocess.run([cc,"--target=aarch64-unknown-windows","-DHAKIOS_ACE6_EARLY=1",
                    "-DHAKIOS_ACE6_HIGH_RAM=1","-ffreestanding","-fno-builtin","-fno-stack-protector",
                    "-fshort-wchar","-mgeneral-regs-only","-O1","-Wall","-Wextra","-Werror",
                    "-Wno-unused-parameter","-Wno-unused-function","-Wno-unused-const-variable",
                    "-c","loader.c","-o","clock.obj"],cwd=src,check=True)
                self.assertGreater((src/"clock.obj").stat().st_size,16000)
                with self.assertRaises(ValueError):clock.build_guards(src,Path(e["kernel"]),rec,Path(e["fdt"]),31,disk if root else None)


if __name__=="__main__":
    unittest.main()
