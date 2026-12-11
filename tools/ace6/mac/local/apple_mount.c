/* Darwin SDK ABI for the read-only, no-exec Apple volume in the project PID 1. */
#include <stdint.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include "apple-volume.h"
extern long mini_syscall(long,long,long,long,long,long,long);
extern int printf(const char *,...);
extern int errno;

#define REQUIRED (MNT_RDONLY|MNT_NOEXEC|MNT_NOSUID|MNT_NODEV)
_Static_assert(REQUIRED==0x1d && SYS_statfs64==345 && SYS_fstatfs64==346 && SYS_getattrlist==220, "Darwin ABI");
static const char point[]="/annibale/ios";
static fsid_t mounted_id;

static int same_id(fsid_t a, fsid_t b) {return a.val[0]==b.val[0] && a.val[1]==b.val[1];}
static int isname(const char *p,const char *v,unsigned bound)
{
    for (unsigned i=0;i<bound;i++) {if (p[i]!=v[i]) return 0;if (!v[i]) return 1;}
    return 0;
}
static int correct(struct statfs *s)
{
    return isname(s->f_fstypename,"apfs",sizeof(s->f_fstypename)) &&
           isname(s->f_mntonname,point,sizeof(s->f_mntonname)) &&
           (s->f_flags & (REQUIRED|MNT_ROOTFS))==REQUIRED;
}

int plq110_apple_mount(void)
{
    struct statfs aux,covered,ios;
    if (mini_syscall(SYS_statfs64,(long)"/annibale",(long)&aux,0,0,0,0) ||
        mini_syscall(SYS_statfs64,(long)point,(long)&covered,0,0,0,0)) {
        printf("APPLE STOP COVER STATFS errno %d\n",errno);return -1;
    }
    if (!same_id(aux.f_fsid,covered.f_fsid) || !isname(covered.f_mntonname,"/annibale",sizeof(covered.f_mntonname))) {
        printf("APPLE STOP COVER MOUNTPOINT\n");return -1;
    }
    if (mount("apfs",point,REQUIRED,(void *)"/dev/osroot0") != 0) {
        int e=errno; printf("APPLE STOP MOUNT errno %d\n",e);return -1;
    }
    if (mini_syscall(SYS_statfs64,(long)point,(long)&ios,0,0,0,0)) {
        printf("APPLE STOP MOUNT STATFS errno %d\n",errno);return -1;
    }
    if (!correct(&ios) || same_id(ios.f_fsid,aux.f_fsid)) {printf("APPLE STOP MOUNT FLAGS OR FSID\n");return -1;}
    static const unsigned char nx[16]=PLQ_APPLE_NX;
    struct attrlist al={.bitmapcount=ATTR_BIT_MAP_COUNT,.volattr=ATTR_VOL_INFO|ATTR_VOL_UUID};
    struct {uint32_t len;unsigned char uuid[16];} got={0};
    if (mini_syscall(SYS_getattrlist,(long)point,(long)&al,(long)&got,sizeof(got),0,0)) {
        printf("APPLE STOP UUID errno %d\n",errno);return -1;
    }
    if (got.len!=sizeof(got)) {printf("APPLE STOP UUID LENGTH\n");return -1;}
    for (unsigned i=0;i<sizeof(nx);i++) if (got.uuid[i]!=nx[i]) {printf("APPLE STOP UUID MISMATCH\n");return -1;}
    mounted_id=ios.f_fsid;
    printf("APPLE 23G90 APFS MOUNT RO NOEXEC OK\n");return 0;
}

int plq110_apple_filemount(int fd)
{
    struct statfs s;
    if (mini_syscall(SYS_fstatfs64,fd,(long)&s,0,0,0,0)) {
        printf("APPLE STOP FILE STATFS errno %d\n",errno);return -1;
    }
    if (!correct(&s) || !same_id(s.f_fsid,mounted_id)) {printf("APPLE STOP FILE MOUNT ID\n");return -1;}
    return 0;
}
