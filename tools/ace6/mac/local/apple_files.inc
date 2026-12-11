/* Included by the real project init after its existing root/md1/PID1 checks. */
#include "apple_sha256.h"
#include "apple-volume.h"
extern int plq110_apple_mount(void);
extern int plq110_apple_filemount(int);

static int
plq110_apple_hash_file(const char *label,const char *path,unsigned length,const unsigned char expected[32])
{
    struct stat entry,file;
    if (lstat(path,&entry)) {printf("APPLE STOP %s LSTAT errno %d\n",label,errno);return -1;}
    if ((entry.st_mode&S_IFMT)!=S_IFREG) {printf("APPLE STOP %s NOT REGULAR\n",label);return -1;}
    int fd=open(path,O_RDONLY,0);
    if (fd<0) {printf("APPLE STOP %s OPEN errno %d\n",label,errno);return -1;}
    int ok=-1;
    if (fstat(fd,&file)) {printf("APPLE STOP %s FSTAT errno %d\n",label,errno);goto done;}
    if (entry.st_ino!=file.st_ino || entry.st_dev!=file.st_dev || (file.st_mode&(S_IFMT|07777))!=(S_IFREG|0755) ||
        file.st_uid!=0 || file.st_gid!=0 || file.st_size!=(off_t)length) {
        printf("APPLE STOP %s FILE METADATA\n",label);goto done;
    }
    if (plq110_apple_filemount(fd)) goto done;
    struct apple_sha256 sha;
    unsigned char data[4096],out[32];
    unsigned count=0;
    apple_sha_init(&sha);
    while (count<length) {
        unsigned want=length-count; if (want>sizeof(data)) want=sizeof(data);
        ssize_t n=read(fd,data,want);
        if (n<0) {int error=errno;printf("APPLE STOP %s READ errno %d at %u\n",label,error,count);goto done;}
        if (n==0 || (size_t)n>want) {printf("APPLE STOP %s SHORT READ at %u\n",label,count);goto done;}
        apple_sha_add(&sha,data,(size_t)n);count+=(unsigned)n;
    }
    ssize_t rest=read(fd,data,1);
    if (rest<0) {printf("APPLE STOP %s EOF errno %d\n",label,errno);goto done;}
    if (rest!=0) {printf("APPLE STOP %s LENGTH\n",label);goto done;}
    apple_sha_end(&sha,out);
    if (memcmp(out,expected,sizeof(out))) {printf("APPLE STOP %s SHA256\n",label);goto done;}
    ok=0;
done:
    if (close(fd)) {printf("APPLE STOP %s CLOSE errno %d\n",label,errno);return -1;}
    if (ok==0) printf("APPLE %s SHA256 OK\n",label);
    return ok;
}

static int plq110_apple_profile(void)
{
    static const unsigned char launch[32]=PLQ_LAUNCH_SHA,dyld[32]=PLQ_DYLD_SHA;
    if (plq110_apple_mount()) return 1;
    if (plq110_apple_hash_file("LAUNCHD","/annibale/ios/sbin/launchd",PLQ_LAUNCH_SIZE,launch) ||
        plq110_apple_hash_file("DYLD","/annibale/ios/usr/lib/dyld",PLQ_DYLD_SIZE,dyld)) return 1;
    printf("APPLE 23G90 RO LAUNCHD DYLD SHA256 OK\n");return 0;
}
