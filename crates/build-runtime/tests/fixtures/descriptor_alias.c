#define _GNU_SOURCE
#include <fcntl.h>
#include <errno.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
static int read_value(int fd, const char *expected) {
    char name[128], bytes[64] = {0};
    snprintf(name, sizeof(name), "/proc/thread-self/fd/%d", fd);
    int alias = open(name, O_RDONLY);
    if (alias < 0) return 0;
    ssize_t count = read(alias, bytes, sizeof(bytes));
    close(alias);
    return count == (ssize_t)strlen(expected) && !memcmp(bytes, expected, count);
}
static int lookup(int dir, const char *path, unsigned long resolve, int error) {
    struct open_how how = { .flags = O_PATH, .resolve = resolve };
    int fd = syscall(SYS_openat2, dir, path, &how, sizeof(how));
    int actual = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    if (actual != error) fprintf(stderr, "openat2 %s: expected %d, got %d\n", path, error, actual);
    return actual == error;
}
static int check_mount_crossings(void) {
    int tmp = open("/tmp", O_PATH | O_DIRECTORY);
    int dev = open("/dev", O_PATH | O_DIRECTORY);
    int proc = open("/proc", O_PATH | O_DIRECTORY);
    int out = open("/out", O_PATH | O_DIRECTORY);
    if (tmp < 0 || dev < 0 || proc < 0 || out < 0) return 0;
    unsigned long flags = RESOLVE_NO_XDEV;
    if (symlink("caller-input", "/tmp/local-link") ||
        symlink("/tmp/caller-input", "/tmp/absolute-link") ||
        symlink("../out/nested", "/tmp/escape-link")) return 0;
    int success =
        lookup(tmp, "caller-input", flags, 0) &&
        lookup(tmp, "local-link", flags, 0) &&
        lookup(tmp, "missing", flags, ENOENT) &&
        lookup(tmp, "../tmp/caller-input", flags, EXDEV) &&
        lookup(tmp, "absolute-link", flags, EXDEV) &&
        lookup(tmp, "escape-link", flags, EXDEV) &&
        lookup(tmp, "/tmp/caller-input", flags, EXDEV) &&
        lookup(tmp, "/caller-input", flags | RESOLVE_IN_ROOT, 0) &&
        lookup(tmp, "absolute-link", flags | RESOLVE_IN_ROOT, ENOENT) &&
        lookup(tmp, "../caller-input", flags | RESOLVE_BENEATH, EXDEV) &&
        lookup(dev, "null", flags, EXDEV) &&
        lookup(dev, "shm", flags, 0) &&
        lookup(proc, "self/status", flags, 0) &&
        lookup(proc, "self/cwd", flags, EXDEV) &&
        lookup(out, "nested", flags, EXDEV);
    close(tmp); close(dev); close(proc); close(out);
    return success;
}
int main(void) {
    if (!check_mount_crossings()) return 11;
    int fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
    if (fd < 0 || write(fd, "anonymous", 9) != 9) return 1;
    char name[128];
    snprintf(name, sizeof(name), "/proc/thread-self/fd/%d", fd);
    if (linkat(fd, "", AT_FDCWD, "/tmp/first", AT_EMPTY_PATH) &&
        linkat(AT_FDCWD, name, AT_FDCWD, "/tmp/first", AT_SYMLINK_FOLLOW)) return 2;
    if (linkat(AT_FDCWD, name, AT_FDCWD, "/tmp/second", AT_SYMLINK_FOLLOW)) return 3;
    if (rename("/tmp/first", "/tmp/second") || access("/tmp/first", F_OK)) return 4;
    if (unlink("/tmp/first") || unlink("/tmp/second") || !read_value(fd, "anonymous")) return 5;
    close(fd);
    fd = open("/tmp/caller-input", O_PATH);
    if (fd < 0 || unlink("/tmp/caller-input")) return 6;
    int replacement = open("/tmp/caller-input", O_CREAT | O_WRONLY, 0600);
    if (replacement < 0 || write(replacement, "replacement", 11) != 11) return 7;
    close(replacement);
    if (!read_value(fd, "original")) return 8;
    close(fd);
    fd = memfd_create("probe", 0);
    if (fd < 0 || write(fd, "memfd", 5) != 5 || !read_value(fd, "memfd")) return 9;
    close(fd);
    int output = open("/out/nested/object", O_CREAT | O_WRONLY, 0600);
    if (output < 0 || write(output, "verified", 8) != 8) return 10;
    return close(output);
}
