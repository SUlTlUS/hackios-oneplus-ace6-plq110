"""Exercise the patched kernel's actual board probe against DT fixtures."""

from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

from board import ROOT


class BoardDriverTests(unittest.TestCase):
    def test_loader_affinity_roundtrip_preserves_the_prime_cluster(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root/"test.c"
            src.write_text(r"""
#include <assert.h>
#include <stdint.h>
#include "cpu-topology.h"
int main(void) {
    uint32_t cpus[] = {0,0x100,0x200,0x300,0x400,0x500,0x10000,0x10100};
    uint64_t reg;
    assert(loader_cpu_topology_valid(cpus, 8, 8));
    for (int i=0; i<8; i++) {
        assert(loader_cpu_mpidr(cpus, 8, 8, i, &reg));
        assert(reg == cpus[i] && loader_cpu_index(cpus, 8, 8, reg) == i);
    }
    assert(loader_cpu_index(cpus,8,8,0x600) == -1);
    cpus[7]=0x10000; assert(!loader_cpu_topology_valid(cpus,8,8));
    assert(!loader_cpu_mpidr(cpus,8,8,8,&reg));
    assert(!loader_cpu_topology_valid(cpus,9,8));
    assert(loader_cpu_topology_valid(0,8,8));
}
""",encoding="utf-8")
            exe = root/("affinity.exe" if os.name=="nt" else "affinity")
            subprocess.run([shutil.which("clang") or "cc", "-Wall","-Werror","-std=c11",
                            "-I",str(ROOT/"devices/ace6"),str(src),"-o",str(exe)],check=True)
            subprocess.run([str(exe)],check=True)

    def test_shared_gic_requires_the_k90_board_identity(self):
        src = "xnu/files/bsd/dev/annibale/annibale_input.c"
        change = ROOT / "devices/ace6/xnu26/board-id.patch"
        base = ROOT / "hackios-xnu-kernel"
        text = subprocess.check_output(["git","-C",str(base),"show",f"HEAD:{src}"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/src
            path.parent.mkdir(parents=True)
            path.write_bytes(text)
            subprocess.run(["git","init","-q",str(root)],check=True)
            subprocess.run(["git","-C",str(root),"apply",str(change)],check=True)
            text = path.read_text(encoding="utf-8")
            start = text.index("static bool\nplatform_is_annibale(void)\n{")
            func = text[start:text.index("\n}",start)+2]
            harness = root/"test.c"
            harness.write_text(r"""
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>
typedef int DTEntry;
enum { kSuccess = 0 };
static const char *board;
static unsigned bytes, gic_present = 1;
static uint64_t reg[] = {0x15c00000, 0x10000, 0x15c80000, 0x200000};
static int SecureDTLookupEntry(void *unused, const char *s, DTEntry *e) {
    (void)unused;
    if (strcmp(s, "/arm-io") == 0 && board) { *e = 1; return 0; }
    if (strcmp(s, "/arm-io/gic") == 0 && gic_present) { *e = 2; return 0; }
    return 1;
}
static int SecureDTGetProperty(DTEntry e, const char *key, const void **prop, unsigned *n) {
    if (e == 1 && strcmp(key,"device_type") == 0) { *prop=board; *n=bytes; return 0; }
    if (e == 2 && strcmp(key,"reg") == 0) { *prop=reg; *n=sizeof(reg); return 0; }
    return 1;
}
static uint64_t pe_arm_get_soc_base_phys(void) { return 0x400000; }
""" + func + r"""
int main(void) {
    board="annibale"; bytes=9; assert(platform_is_annibale());
    board="ace6-early"; bytes=11; assert(!platform_is_annibale());
    board="annibaleX"; bytes=9; assert(!platform_is_annibale());
    board="annibale"; bytes=8; assert(!platform_is_annibale());
    bytes=9; gic_present=0; assert(!platform_is_annibale());
    gic_present=1; reg[0]=0; assert(!platform_is_annibale());
    board=0; assert(!platform_is_annibale());
}
""",encoding="utf-8")
            exe = root/("probe.exe" if os.name=="nt" else "probe")
            subprocess.run([shutil.which("clang") or "cc","-Wall","-Werror","-std=c11",str(harness),"-o",str(exe)],check=True)
            subprocess.run([str(exe)],check=True)


if __name__ == "__main__":
    unittest.main()
