"""Run the private loader's Apple DT writer as native host C, with a modeled timer and RTC."""
from pathlib import Path
import subprocess
import tempfile

def build(src,root_disk=False,epoch=0,hz=19200000):
    """src is the private xnuloader source from loader.prepare, never a reference tree."""
    s=(src/"loader.c").read_text()
    if s.count('#include "../devices/ace6/early-loader-contract.h"')!=1: raise ValueError("unpatched loader")
    def between(x,y):
        a=s.index(x);return s[a:s.index(y,a)]
    writer=(between("struct dt_writer {","static uint64_t\nfirmware_epoch(void)")+
            between("static void\ndt_prop_padded(","/* Platform description"))
    platform=(between("struct platform {","static const struct platform platform_qemu_virt")+
              between("#ifdef HAKIOS_ACE6_EARLY\n#include \"../devices/ace6/smp/Topology.h\"","static void\nreboot("))
    nvram=between("static void\nnvram_chrp_header(","/* Running the kernel")
    commands=between("/* --- device tree ---","\tba->deviceTreeP = dt_pa - slide;")
    # Keep the DT property address unchanged. Only the clearing of private scratch
    # RAM is redirected into a buffer. The host never maps physical addresses.
    old="memset((void *)PANIC_LOG_BASE, 0, PANIC_LOG_SIZE);"
    if commands.count(old)!=1: raise ValueError("changed panic scratch clear in DT writer")
    commands=commands.replace(old,"memset(scratch, 0, sizeof scratch);")
    c="""
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "identity.h"
#include "cpu-topology.h"
#define HAKIOS_ACE6_EARLY 1
#define NVRAM_BANK_SIZE 0x2000U
#define PANIC_LOG_SIZE 0x80000U
#define PANIC_LOG_BASE 0xc3f00000ULL
#define PSCI_NOT_SUPPORTED (-1)
#define PSCI_AFFINITY_INFO 0xc4000004U
#define psci_call(...) (abort(),0)
#define print(...) ((void)0)
#define str_len strlen
#define str_eq(a,b) (strcmp((a),(b))==0)
#define READ_SYSREG(k) model_##k()
static uint64_t model_CNTVCT_EL0(void) { static uint64_t n; return ++n; }
static uint64_t model_CNTFRQ_EL0(void) { return MODEL_HZ; }
static uint64_t firmware_epoch(void) {return MODEL_EPOCH;}
"""
    c+=writer+platform+nvram+"""
static uint8_t tree[0x10000], scratch[PANIC_LOG_SIZE];
static int record(FILE *out) {
    const struct platform *PLAT=&platform_ace6_early;
    uint64_t dt_pa=(uintptr_t)tree,dt_max=sizeof tree,phys_base=0x900000000ULL,win_size=MODEL_RAM;
    uint64_t rd_pa=0x90593c000ULL,rd_size=MODEL_DISK,rd1_size=0,rd1_pa=0;
    uint64_t this_mpidr=0,kernel_mpidr=0;
    int more_cores=(MODEL_DISK==0),torch_requested=0,camera_requested=0;
"""+commands+"""
    if (w.depth || !dt_len || dt_len>sizeof tree || fwrite(tree,1,dt_len,out)!=dt_len) return 0;
    return 1;
}
int main(int argc,char **argv) {
    if(argc!=2) return 1;
    FILE *f=fopen(argv[1],"wb");
    if(!f) return 1;
    return !(record(f) && fclose(f)==0);
}
"""
    with tempfile.TemporaryDirectory() as t:
        p=Path(t);(p/"writer.c").write_text(c)
        args=["/usr/bin/cc","-std=c11","-O2","-I",str(src),f"-DMODEL_HZ={hz}ULL",f"-DMODEL_EPOCH={epoch}ULL",
              f"-DMODEL_RAM={(6 if root_disk else 1)<<30}ULL",f"-DMODEL_DISK={4<<20 if root_disk else 0}ULL"]
        subprocess.run([*args,str(p/"writer.c"),"-o",str(p/"writer")],check=True)
        subprocess.run([str(p/"writer"),str(p/"tree")],check=True)
        b=(p/"tree").read_bytes()
        if not 0<len(b)<=0x10000: raise ValueError("bad modeled DT length")
        return b
