"""Regression tests for the PLQ110 OS carrier, boot shim, fixed parent and permitted child."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/"mac/local"))
import os_package as p

class OsInputTest(unittest.TestCase):
    def test_names_are_finite_filename_components(self):
        for name in ("", "../root","os../root","os","os/a","os"+"a"*15):
            with self.assertRaises(ValueError):p.ids(name)

    @unittest.skipUnless(p.PAIR.is_dir(),"private paired OS build unavailable")
    def test_paired_contract_full_carrier_and_wrong_authorities(self):
        child,car,heads,prof=p.pair_inputs()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for name,body in heads.items():(root/name).write_bytes(body)
            (root/"OsTarget.h").write_bytes(p.target_header(child))
            source=r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define HAKIOS_ACE6_HIGH_RAM 1
#define HAKIOS_ACE6_EXPANDED_RAM 1
#define HAKIOS_ACE6_RAM_ROOT 1
#define STATIC static
#define CONST const
typedef uint8_t UINT8;
#include "early-loader-contract.h"
#include "OsTarget.h"
#define C(x) do { if (!(x)) return __LINE__; } while(0)
int main(int argc,char **argv){
 C(argc==3);
 uint8_t *b=malloc(PLQ110_ROOT_XNUP_BYTES),*e=malloc(PLQ110_OS_CHILD_BYTES);
 FILE *f=fopen(argv[1],"rb");C(f&&fread(b,1,PLQ110_ROOT_XNUP_BYTES,f)==PLQ110_ROOT_XNUP_BYTES);fclose(f);
 f=fopen(argv[2],"rb");C(f&&fread(e,1,PLQ110_OS_CHILD_BYTES,f)==PLQ110_OS_CHILD_BYTES);fclose(f);
 C(ace6_payload_allows_checkpoint(b,PLQ110_ROOT_XNUP_BYTES,PLQ110_OS_REQUEST));
 C(!ace6_payload_allows_checkpoint(b,PLQ110_ROOT_XNUP_BYTES,1));
 C(!ace6_payload_allows_checkpoint(b,PLQ110_ROOT_XNUP_BYTES,20));
 C(plq110_sha256_matches(b,PLQ110_ROOT_XNUP_BYTES,OsCarrierSha));
 C(plq110_sha256_matches(e,PLQ110_OS_CHILD_BYTES,OsChildSha));
 e[511]^=1;C(!plq110_sha256_matches(e,PLQ110_OS_CHILD_BYTES,OsChildSha));
 b[511]^=1;C(!plq110_sha256_matches(b,PLQ110_ROOT_XNUP_BYTES,OsCarrierSha));b[511]^=1;
 b[PLQ110_ROOT_XNUP_BYTES-25]=255;C(!ace6_payload_allows_checkpoint(b,PLQ110_ROOT_XNUP_BYTES,PLQ110_OS_REQUEST));
 return 0;
}'''
            (root/"contract.c").write_text(source)
            subprocess.run(["clang","-std=c11","-O2",str(root/"contract.c"),"-o",str(root/"contract")],check=True)
            subprocess.run([str(root/"contract"),str(p.PAIR/"os-stage0.xnup"),str(p.PAIR/"os-stage0.efi")],check=True)

@unittest.skipUnless(os.getenv("ACE6_OS_TAG"),"private firmware package unavailable")
class OsArtifactTest(unittest.TestCase):
    def test_actual_parent_and_arm64_fallback(self):
        import os_launcher_review as rev
        tag=os.environ["ACE6_OS_TAG"]
        r=rev.audit(tag);self.assertTrue(r["all_child_returns_only_psci_system_reset"])
        self.assertEqual(len(r["child_return_statuses"]),3)
        self.assertFalse(r["firmware_usb_result_protocol"])

    def test_unchanged_parent_and_wrong_core_child_driver_refused(self):
        tag=os.environ["ACE6_OS_TAG"];out=p.ids(tag)[3];child,_,_,_=p.pair_inputs()
        core=p.current_core();fd=p.read_bounded(out/p.FD,p.cp.package.FD_SIZE)
        old=p.read_bounded(p.PARENT,p.cp.package.FD_SIZE);driver=p.read_bounded(p.launcher_output(tag)/"OsLauncher.efi",256<<10)
        for f,c,x,d in ((old,child,core,driver),(fd,child+b"!",core,driver),(fd,child,core+b"!",driver),(fd,child,core,driver+b"!")):
            with self.assertRaises(ValueError):p.verify_fd(f,c,x,d)

if __name__=="__main__":unittest.main()
