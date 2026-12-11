"""Health decoding, freshness and reference K90 header discrimination."""
import datetime as dt
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import oem_slots as o
import preflight as p
class TestSlots(unittest.TestCase):
    def test_success_never_cancels_unbootable(self):
        s=o.classify({"slot-successful:b":"yes","slot-unbootable:b":"yes","slot-retry-count:b":"7"})
        self.assertEqual(s["b"],{"successful":True,"unbootable":True,"remaining":7})
        self.assertIsNone(s["a"]["unbootable"])
    def test_unknown_not_zero(self):
        s=o.classify({"slot-successful:b":"unknown","slot-retry-count:b":"2550","slot-unbootable:b":"N/A"})
        self.assertEqual(s["b"],dict(successful=None,unbootable=None,remaining=None))
    def test_explicit_rejection(self):
        self.assertIn("current B slot explicitly marked unbootable",p.gates({},{"b_bootable":False},None,None))
    def test_saved_report_freshness_and_binding(self):
        with tempfile.TemporaryDirectory() as t:
            base=Path(t);r=base/"observations/oem-slots-test/report.json";r.parent.mkdir(parents=True)
            b=base/"mac-transfer";b.mkdir();(b/"macos-device-binding.json").write_text('{"serial_sha256":"test"}')
            when=dt.datetime(2026,12,9,tzinfo=dt.timezone.utc); raw=dict.fromkeys(o.QUERIES)
            raw.update({"slot-count":"2","has-slot:boot":"yes","slot-successful:b":"yes","slot-unbootable:b":"yes"})
            data=dict(kind="plq110-oem-slot-health-v1",device="PLQ110",binding="test",android_a_restored=True,
                      factory={"product":"sun","current-slot":"a","unlocked":"yes","is-userspace":"no"},raw=raw,slots=o.classify(raw))
            for k in ("started","sampled","returned"):data[k+"_utc"]=when.isoformat()
            with patch.object(p,"OUT",base):
                r.write_text(json.dumps(data));self.assertFalse(p.oem_observation(r,when)["b_bootable"])
                with self.assertRaisesRegex(ValueError,"stale"):p.oem_observation(r,when+dt.timedelta(hours=2))
                data["binding"]="other";r.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError,"foreign"):p.oem_observation(r,when)
    def test_real_k90_matcher(self):
        # Link only the two pure classifiers, never the full upstream loader.
        folder=o.OUT/"mac-build/menu7dd1cac9-hnrkfluh"; menu=folder/"menu.img"
        if not menu.exists():self.skipTest("unit-private RAM build not present")
        headers=[p.BACKUP/"boot_a.img",p.BACKUP/"boot_b.img",menu]
        with tempfile.TemporaryDirectory() as td:
            t=Path(td)
            src='#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n#include "slot_choice.h"\n'
            src+='int main(int n,char **v){unsigned char b[SLOT_HEAD_BYTES]; int got[4];for(int i=1;i<n;i++){FILE*f=fopen(v[i],"rb");if(!f || fread(b,1,sizeof(b),f)!=sizeof(b))return 2;fclose(f);got[i-1]=boot_image_is_loader(b,sizeof(b));printf("%d ",got[i-1]);}char l=0,a=0;slot_choose(got[0],got[2],&l,&a);printf("%d %d",l,a);return 0;}'
            c=t/"k.c";c.write_text(src)
            subprocess.run(["/usr/bin/clang","-std=c11","-I"+str(o.ROOT/"hackios-xnu-kernel/xnuloader"),c,"-o",t/"k"],check=True)
            b=bytearray(8192);b[:8]=b"ANDROID!";struct.pack_into("<II",b,36,4096,1);b[4096:4098]=b"\x1f\x8b"
            positive=t/"v1";positive.write_bytes(b)
            self.assertEqual(subprocess.check_output([t/"k",*headers,positive]),b"0 0 0 1 0 0")
if __name__=="__main__":unittest.main()
