/* Host-only bounded random access to the named original cache files. Never maps executable pages. */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "apfs_lib.h"

#define EX __attribute__((visibility("default")))
#define LOGICAL 5261754368ULL
#define MEMBERS 84
#define MAXREAD (128*1024)
static struct apfs_nx nx;
static struct apfs_vol vol;
static struct { int open; struct apfs_inode ino; struct apfs_cfile cf; } files[MEMBERS];
static int fd=-1;
static uint64_t physical_calls,physical_bytes;

static int read_device(void *ctx,uint64_t off,void *buf,size_t n)
{
    (void)ctx;
    if(off>LOGICAL || n>LOGICAL-off || n>2*1024*1024) return EIO;
    size_t got=0;
    while(got<n) {
        ssize_t r=pread(fd,(char *)buf+got,n-got,(off_t)(off+got));
        if(r<0 && errno==EINTR) continue;
        if(r<=0) return EIO;
        got+=(size_t)r;
    }
    physical_calls++;physical_bytes+=got;return 0;
}

EX int cache_source_open(const char *path)
{
    struct stat st;
    if(fd>=0) return EBUSY;
    fd=open(path,O_RDONLY|O_NOFOLLOW);
    if(fd<0) return errno;
    if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size!=LOGICAL) {close(fd);fd=-1;return EINVAL;}
    memset(files,0,sizeof(files));physical_calls=physical_bytes=0;
    struct apfs_dev d={.ctx=NULL,.size=LOGICAL,.read=read_device,.read_data=read_device};
    int e=apfs_nx_open(&nx,&d);if(e) {close(fd);fd=-1;return e;}
    if(!nx.fs_oid[0] || (e=apfs_vol_open(&nx,0,&vol)) || strcmp(vol.name,"LuckG23G90.V57SystemCryptex")) {
        apfs_nx_close(&nx);close(fd);fd=-1;return e?e:EINVAL;
    }
    return 0;
}

EX int cache_member_open(unsigned index,const char *suffix,uint64_t size)
{
    if(fd<0 || index>=MEMBERS || files[index].open || !size || size>(256ULL<<20)) return EINVAL;
    if(strlen(suffix)>25 || (index==0)!=(suffix[0]==0)) return EINVAL;
    for(const char *p=suffix;*p;p++) if(!((*p>='0'&&*p<='9')||(*p>='a'&&*p<='z')||*p=='.')) return EINVAL;
    char path[130];
    snprintf(path,sizeof(path),"/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e%s",suffix);
    uint64_t id,n;uint8_t type;
    int e=apfs_path_lookup(&vol,path,&id,&type);
    if(e || type!=8) return e?e:EINVAL;
    if((e=apfs_inode_get(&vol,id,&files[index].ino))) return e;
    if((e=apfs_inode_size(&vol,&files[index].ino,&n))) return e;
    if(n!=size || files[index].ino.mode!=0100755 || files[index].ino.owner!=0) return EINVAL;
    files[index].ino.size=n;files[index].cf.held=APFS_NO_PIECE;files[index].open=1;
    return 0;
}

EX int cache_read(unsigned index,uint64_t off,void *buf,size_t size)
{
    if(index>=MEMBERS || !files[index].open || !size || size>MAXREAD ||
       off>files[index].ino.size || size>files[index].ino.size-off) return EINVAL;
    size_t done=0;
    int e=apfs_read_file(&vol,&files[index].ino,&files[index].cf,off,buf,size,&done);
    return e?e:done==size?0:EIO;
}

EX void cache_io(uint64_t counts[2]) {counts[0]=physical_calls;counts[1]=physical_bytes;}
EX void cache_done(void)
{
    if(fd<0) return;
    for(unsigned i=0;i<MEMBERS;i++) if(files[i].open) {
        apfs_cfile_fini(&files[i].cf);files[i].open=0;
    }
    apfs_nx_close(&nx);close(fd);fd=-1;
}
