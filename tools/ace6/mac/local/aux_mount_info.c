#include <stdint.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include "aux-volumes.h"

extern long mini_syscall(long,long,long,long,long,long,long);
extern int printf(const char *,...);
extern int errno;

static int same(const char *actual, const char *expected, unsigned capacity)
{
    for (unsigned i=0; i<capacity; i++) {
        if (actual[i]!=expected[i]) { return 0; }
        if (!actual[i]) { return 1; }
    }
    return 0;
}

static int nx_uuid(const char *path, const unsigned char known[16])
{
    struct attrlist a = {.bitmapcount=ATTR_BIT_MAP_COUNT,.volattr=ATTR_VOL_INFO|ATTR_VOL_UUID};
    struct {uint32_t length; unsigned char uuid[16];} r = {0};
    if (mini_syscall(SYS_getattrlist,(long)path,(long)&a,(long)&r,(long)sizeof(r),0,0) != 0) {
        printf("PLQ110 AUX STOP %s volume UUID errno %d\n",path,errno);
        return -1;
    }
    if (r.length != sizeof(r)) { printf("PLQ110 AUX STOP %s UUID size\n",path); return -1; }
    for (unsigned i=0; i<16; i++) {
        if (known[i] != r.uuid[i]) { printf("PLQ110 AUX STOP %s container UUID\n",path); return -1; }
    }
    return 0;
}

int plq110_aux_mounts(int fd)
{
    struct statfs root, aux;
    static const unsigned char root_id[16]=PLQ_ROOT_NX, aux_id[16]=PLQ_AUX_NX;
    _Static_assert(SYS_statfs64==345 && SYS_fstatfs64==346 && SYS_getattrlist==220, "Darwin syscall ABI");
    if (mini_syscall(SYS_statfs64,(long)"/",(long)&root,0,0,0,0) != 0 ||
        mini_syscall(SYS_fstatfs64,fd,(long)&aux,0,0,0,0) != 0) {
        printf("PLQ110 AUX STOP statfs errno %d\n",errno); return -1;
    }
    if (!same(root.f_fstypename,"apfs",sizeof(root.f_fstypename)) ||
        !same(aux.f_fstypename,"apfs",sizeof(aux.f_fstypename)) ||
        !same(root.f_mntonname,"/",sizeof(root.f_mntonname)) ||
        !same(aux.f_mntonname,"/annibale",sizeof(aux.f_mntonname)) ||
        (root.f_flags & (MNT_ROOTFS|MNT_RDONLY))!=(MNT_ROOTFS|MNT_RDONLY) ||
        (aux.f_flags & (MNT_ROOTFS|MNT_RDONLY))!=MNT_RDONLY ||
        (root.f_fsid.val[0]==aux.f_fsid.val[0] && root.f_fsid.val[1]==aux.f_fsid.val[1])) {
        printf("PLQ110 AUX STOP APFS mounts flags %x %x\n",root.f_flags,aux.f_flags); return -1;
    }
    if (nx_uuid("/",root_id) || nx_uuid("/annibale",aux_id)) { return -1; }
    /* The port may expose disk1s1 for both volumes. Its name is only diagnostic. */
    unsigned end=0; while (end<sizeof(aux.f_mntfromname) && aux.f_mntfromname[end]) { end++; }
    if (end==sizeof(aux.f_mntfromname)) {
        printf("PLQ110 AUX STOP invalid source name\n"); return -1;
    }
    printf("init: /annibale APFS reports source %s\n",aux.f_mntfromname);
    return 0;
}
