"""Exercise the actual C timer sequencing in a host model, including all restore paths."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from board import ROOT

C=r"""
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
typedef uint64_t UINT64; typedef uint32_t UINT32; typedef unsigned long UINTN;
typedef char CHAR8; typedef int BOOLEAN;
#define VOID void
#define STATIC static
#define CONST const
#define TRUE 1
#define FALSE 0
#define MAX_UINT64 UINT64_MAX
#define PLQ110_TIMER_HOST_TEST 1
#define Line(...) ((void)0)
static unsigned writes,kind,reads; static uint64_t count,compare,ctl;
static uint64_t rd(const char *s) {
    if (!strcmp(s,"CNTVCT_EL0")) {
        reads++;
        if (kind==3) return count;
        if (kind==4) return count+=(reads%16==0); /* >3M reads for 10 ms */
        return count+=64;
    }
    if (!strcmp(s,"CNTV_CTL_EL0")) return ctl | ((ctl&1 && count>=compare)?4:0);
    if (!strcmp(s,"CNTV_CVAL_EL0")) return compare;
    if (!strcmp(s,"CNTFRQ_EL0")) return 19200000;
    if (!strcmp(s,"DAIF")) return kind==2?0x200:0x2c0;
    if (!strcmp(s,"ICC_IGRPEN1_EL1") || !strcmp(s,"ICC_AP1R0_EL1")) return 0;
    if (!strcmp(s,"ICC_RPR_EL1")) return 255;
    abort();
}
static void wr(const char*s,uint64_t n) {
    if (!strcmp(s,"CNTV_CTL_EL0")) ctl=n;
    else if (!strcmp(s,"CNTV_CVAL_EL0")) compare=n;
    else abort();
    writes++;
}
static unsigned mmio(uint64_t a) {
    if (a==0x16090000+0x200) return (kind==1 || (ctl==1 && count>=compare))?1u<<27:0;
    if (a==0x16090000+0x80) return 1u<<27;
    if (a==0x16080014) return 6;
    if (a==0x16090000+0xc04 || a==0x16090000+0x100 || a==0x16090000+0x300) return 0;
    abort();
}
#define VREAD(x) rd(#x)
#define VWRITE(x,y) wr(#x,y)
#define VRD32(x) mmio(x)
#include "virtual-timer.inc"
int main(int argc,char**v){
 kind=atoi(v[1]);count=1000000;compare=300;ctl=1;
 int ok=VtimerProbe();
 if (kind==2) return ok || writes;
 if (kind==4 && reads<=2000000) return 1;
 return (ok!=(kind<2 || kind==4)) || writes!=6 || compare!=300 || ctl!=1;
}"""
class TimerTest(unittest.TestCase):
    def test_model(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);(p/"t.c").write_text(C)
            subprocess.run(["cc","-O2","-I",str(ROOT/"devices/ace6"),str(p/"t.c"),"-o",str(p/"t")],check=True)
            for i in range(5):
                with self.subTest(case=i):subprocess.run([str(p/"t"),str(i)],check=True)


class TimerLogTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("ACE6_TEST_TIMER_STOP"),"requires the private early timer STOP")
    def test_real_stop(self):
        from virtual_timer import stopped_before_launch
        data=Path(os.environ["ACE6_TEST_TIMER_STOP"]).read_bytes()
        r=stopped_before_launch(data,10)
        self.assertEqual(r["ticks_before_deadline"],53029)
        self.assertTrue(r["original_control_and_deadline_restored"])
        self.assertFalse(r["xnu_entered"] or r["expired_at_sample"])
        self.assertIsNone(stopped_before_launch(data,31))
        self.assertIsNone(stopped_before_launch(b"STOPPED AT CHECKPOINT 10\n"+data,10))
        with self.assertRaises(ValueError):
            stopped_before_launch(data.replace(b"VT EXPIRED",b"VT FUTURE"),10)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_TIMER_PASS"),"requires the private CP31 comparison")
    def test_real_deadline(self):
        from virtual_timer import parse
        data=Path(os.environ["ACE6_TEST_TIMER_PASS"]).read_bytes()
        result=parse(data,31)
        self.assertTrue(result["deadline_wait"]["crossed"])
        self.assertFalse(result["irq_delivered"])
        self.assertTrue(result["original_control_and_deadline_restored"])
        for old,new in ((b"crossed=1",b"crossed=0"),(b"VT wait ",b"nofield "),(b"VT RESTORED",b"VT FUTURE")):
            self.assertIn(old,data)
            with self.assertRaises(ValueError):parse(data.replace(old,new),31)
