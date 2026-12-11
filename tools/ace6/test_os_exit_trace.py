"""Validate archived results without starting firmware or its emulator."""
import hashlib,json,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def read(p,lim):
    assert p.is_file() and not p.is_symlink() and 0<p.stat().st_size<lim
    return p.read_bytes()
class Archives(unittest.TestCase):
    def test_contract(self):
        r=json.loads(read(ROOT/'docs/progress/2026-12-04-plq110-efi-exit.json',20000))
        for key,filename in [('os_exit_trace.py','tools/ace6/mac/local/os_exit_trace.py'),('os-exit-display.h','devices/ace6/os-exit-display.h')]:
            self.assertEqual(hashlib.sha256(read(ROOT/filename,18000)).hexdigest(),r['source_sha256'][key])
        self.assertEqual(len(r['cases']),12)
        self.assertEqual(r['cases']['ok']['stages'][-1],['30','0x0'])
        self.assertEqual(r['cases']['stale-all']['stages'][-1],['B6','0x8000000000000002'])
        self.assertEqual(r['cases']['core-guard']['stages'][-1],r['cases']['ppi']['stages'][-1])
        self.assertTrue(all(not v['postexit_efi_accesses'] for v in r['cases'].values()))
if __name__=='__main__':unittest.main()
