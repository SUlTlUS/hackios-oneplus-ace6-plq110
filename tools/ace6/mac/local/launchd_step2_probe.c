#include "mini.h"

#define RB_HALT 0x08

int
main(int argc, char **argv, char **envp)
{
	(void)argc;
	(void)argv;
	(void)envp;
	int fd = open("/dev/console", O_RDWR, 0);
	if (fd >= 0) {
		dup2(fd, 0);
		dup2(fd, 1);
		dup2(fd, 2);
		if (fd > 2) {
			close(fd);
		}
	}

	printf("\n=== PLQ110 LAUNCHD JOB ALIVE: pid=%d ppid=%d uid=%d ===\n",
	    getpid(), getppid(), getuid());

	struct stat sv, dsc;
	int ok_sv = stat("/System/Library/CoreServices/SystemVersion.plist", &sv) == 0;
	int ok_dsc = stat("/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e", &dsc) == 0;
	printf("PLQ110 STEP2 FILES: sv=%d(%lld) dsc=%d(%lld)\n",
	    ok_sv, ok_sv ? (long long)sv.st_size : -1LL,
	    ok_dsc, ok_dsc ? (long long)dsc.st_size : -1LL);

	usleep(4000000);
	printf("=== PLQ110 STEP2 LAUNCHD VERIFIED: HALTING ===\n");
	reboot(RB_HALT);
	return 0;
}
