import contextlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import preflight as p

class PreflightTests(unittest.TestCase):
    def test_live_yes(self):
        self.assertIs(p.bootable_result(subprocess.CompletedProcess([],0,"1\n","")),True)
    def test_live_no_is_distinct_from_denied(self):
        self.assertIs(p.bootable_result(subprocess.CompletedProcess([],70,"0\n","")),False)
        for rc,stdout,err in ((70,"","error"),(127,"","not found"),(0,"",""),(3,"0",""),(0,"1","denied")):
            self.assertIsNone(p.bootable_result(subprocess.CompletedProcess([],rc,stdout,err)))
    def test_refuses_changed_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"manifest.json").write_text("{}")
            with self.assertRaisesRegex(ValueError,"manifest differs"):p.backups(Path(d))
    def test_old_gpt_is_not_a_live_read(self):
        x=p.b_slot(p.BACKUP)
        self.assertTrue(x["b_unbootable"]);self.assertIn("not current",x["scope"])
    def test_full_stock_chain(self):
        k=p.parent_chain(p.BACKUP)
        data=p.verify_boot(p.BACKUP/"boot_b.img",k)
        self.assertEqual(data["sha256"],"2178360d572d1f639a03dffbe85891097ac828967625db6755a091201486def7")
    def test_wrong_child_key(self):
        with self.assertRaisesRegex(ValueError,"key"):p.verify_boot(p.BACKUP/"boot_b.img",b"not the OEM binding")
    def test_rollback_floor(self):
        with self.assertRaisesRegex(ValueError,"older"):p.verify_boot(p.BACKUP/"boot_b.img",p.parent_chain(p.BACKUP),2**63)
    def test_standalone_efi_is_not_a_partition_image(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"menu.efi";f.write_bytes(b"MZ")
            with self.assertRaisesRegex(ValueError,"96 MiB"):p.verify_boot(f,b"k")
    def test_fresh_and_archive_are_independent(self):
        blocks=p.gates({"b_unbootable":True},{"slot":"_a","boot_completed":True,"b_bootable":None},None,None)
        self.assertTrue(any("archived" in i for i in blocks));self.assertTrue(any("current B" in i for i in blocks))
    def test_valid_stock_is_not_menu(self):
        stock={"sha256":"same"}
        self.assertTrue(any("not a menu" in i for i in p.gates({},{"slot":"_a","boot_completed":True,"b_bootable":True},stock,stock)))
    def test_cli_no_device_access(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, patch.object(p,"live",side_effect=AssertionError):
            self.assertEqual(p.main(["--candidate",str(p.BACKUP/"boot_b.img")]),2)
        r=json.loads(out.getvalue());self.assertEqual(r["verified_backup_files"],24);self.assertFalse(r["writes_to_device"])
        self.assertEqual(r["decision"],"BLOCKED");self.assertNotIn("android",r)

if __name__=="__main__":unittest.main()
