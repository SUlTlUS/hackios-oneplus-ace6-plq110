/* Selected only in the project init's PLQ110 RAM profile, after opening the console.
 * The unchanged first executable on md0 mounts md1 at /annibale and execs us. */
extern int plq110_aux_mounts(int file);

static int
plq110_aux_profile(int argc, char **argv, int console_ready)
{
    const char expected[] = "board=PLQ110\nroot=md0\naux=md1\nbackend=none\n";
    const char *file = in_image("/etc/plq110-ram.conf");
    struct stat pathstat, filestat;
    char got[sizeof(expected)], tail;
    size_t used = 0;
    int fd = -1, result = 1;
    if (getpid() != 1) {
        printf("PLQ110 AUX STOP not PID1\n");
        return 1;
    }
    if (!console_ready || argc != 1 || !argv || !argv[0] ||
        strcmp(argv[0], "/annibale/sbin/init") || strcmp(base, "/annibale")) {
        printf("PLQ110 AUX STOP console or entry path\n");
        goto halt;
    }
    printf("\n=== init: process %d, started as %s ===\n", getpid(), argv[0]);
    if (lstat(file, &pathstat) || (pathstat.st_mode & S_IFMT) != S_IFREG ||
        (fd = open(file, O_RDONLY, 0)) < 0 || fstat(fd, &filestat)) {
        printf("PLQ110 AUX STOP configuration open/stat errno %d\n", errno);
        goto halt;
    }
    if ((filestat.st_mode & (S_IFMT|07777)) != (S_IFREG|0444) || filestat.st_uid != 0 ||
        filestat.st_gid != 0 || filestat.st_nlink != 1 || filestat.st_size != (off_t)(sizeof(expected)-1) ||
        pathstat.st_ino != filestat.st_ino || pathstat.st_dev != filestat.st_dev) {
        printf("PLQ110 AUX STOP configuration metadata\n");
        goto halt;
    }
    if (plq110_aux_mounts(fd) != 0) {
        goto halt;
    }
    while (used < sizeof(expected)-1) {
        ssize_t n = read(fd, got+used, sizeof(expected)-1-used);
        if (n <= 0) {
            printf("PLQ110 AUX STOP configuration short read errno %d\n", n < 0 ? errno : 0);
            goto halt;
        }
        used += (size_t)n;
    }
    if (read(fd, &tail, 1) != 0 || memcmp(got, expected, sizeof(expected)-1)) {
        printf("PLQ110 AUX STOP configuration bytes or EOF\n");
        goto halt;
    }
    if (close(fd) != 0) {
        fd = -1;
        printf("PLQ110 AUX STOP configuration close errno %d\n", errno);
        goto halt;
    }
    fd = -1;
    printf("PLQ110 AUX INIT PID1 MD1 RO FILE OK\n");
    printf("init: no system image or service backend is configured; halting\n");
    result = 0;
halt:
    if (fd >= 0) { (void)close(fd); }
    if (reboot(RB_HALT) != 0) { printf("PLQ110 AUX STOP halt errno %d\n", errno); return 1; }
    return result;
}
