"""Host regressions for the pinned menu and physical-report boundary."""
import subprocess, tempfile, unittest, zlib
from pathlib import Path
import smoke
UID="0123456789ABCDEF"
def rows(blob,status):
    return [f"AC6LOG1 {UID} {len(blob):04x} {zlib.crc32(blob):08x} 00000000 {status}",
            *[f"L{i:04x} {blob[i:i+24].hex()}" for i in range(0,len(blob),24)],"AC6END"]
def sample(fields):
    return b"PLQ110 MENU 1 "+fields+b"\r\n"
class MenuTests(unittest.TestCase):
    def test_no_keyboard_action_is_not_input_acceptance(self):
        p=smoke.decode(rows(sample(b"gop=1 pixels=1 keys=1 code=0 polls=1250 edges=0 moves=0 choice=1 confirm=0"),"PASS"),UID)[1]
        self.assertEqual((p["keys"],p["moves"],p["confirm"]),(1,0,0))
    def test_loss_of_input_preserves_diagnostic(self):
        p=smoke.decode(rows(sample(b"gop=1 pixels=1 keys=0 code=3 polls=0 edges=0 moves=0 choice=1 confirm=0"),"STOP"),UID)[1]
        self.assertEqual((p["pixels"],p["keys"],p["result"]),(1,0,"STOP"))
    def test_reject_false_pass(self):
        with self.assertRaises(ValueError):
            smoke.decode(rows(sample(b"gop=1 pixels=0 keys=1 code=0 polls=500 edges=0 moves=0 choice=1 confirm=0"),"PASS"),UID)
    def test_crc_rejection(self):
        r=rows(sample(b"gop=1 pixels=1 keys=1 code=0 polls=900 edges=5 moves=1 choice=2 confirm=1"),"PASS")
        r[1]=r[1][:-2]+"00"
        with self.assertRaises(ValueError):smoke.decode(r,UID)
    def test_card_renderer_on_native_geometry(self):
        src=smoke.ui_sources()
        prolog="#include <stdint.h>\n#include <stddef.h>\n#include <assert.h>\n"
        source=prolog+smoke.section(src["Diagnostic.c"].decode(),"static struct {uintptr_t",'#include "Keys.h"')
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp)
            for n in ("Cards.h","Pixels.h"):(t/n).write_bytes(src[n])
            (t/"test.c").write_text(source+"""
            static uint32_t buf[1272*2800+2];
            int main(void) {
              SCREEN.base=(uintptr_t)&buf[1];SCREEN.width=1272;SCREEN.height=2800;SCREEN.stride=5088;
              buf[0]=0x12345678;buf[1272*2800+1]=0x89abcdef;
              for(int choice=0;choice<3;choice++){
                for(int j=0;j<3;j++)ui_draw_menu_card(j,j==choice);
                for(int j=0;j<3;j++)assert(buf[1+(632+j*236)*1272+636]==(j==choice?UI_CARD_SEL_BG:UI_CARD_BG));
                assert(buf[0]==0x12345678&&buf[1272*2800+1]==0x89abcdef);
              }return 0;}
            """)
            subprocess.run(["/usr/bin/clang","-std=c11","-O2",t/"test.c","-o",t/"t"],check=True)
            subprocess.run([t/"t"],check=True)
if __name__=="__main__":unittest.main()
