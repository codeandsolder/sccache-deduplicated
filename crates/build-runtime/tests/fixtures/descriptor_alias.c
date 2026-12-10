#define _GNU_SOURCE
#include <fcntl.h>
#include <errno.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdint.h>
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
struct record64 {
    uint64_t ino;
    int64_t next;
    unsigned short length;
    unsigned char type;
    char name[];
};
static int directory_entry(int fd, const char *expected, int64_t cookie) {
    union { uint64_t align; char bytes[24]; } buffer;
    long n = syscall(SYS_getdents64, fd, buffer.bytes, sizeof(buffer.bytes));
    if (expected == NULL) return n == 0;
    struct record64 *r = (struct record64 *) buffer.bytes;
    if (n != 24 || r->length != 24 || r->next != cookie || strcmp(r->name, expected)) {
        fprintf(stderr, "getdents expected %s at %ld, got %ld bytes\n", expected, (long)cookie, n);
        return 0;
    }
    return 1;
}
static int check_directory_order(void) {
    if (mkdir("/tmp/ordered", 0700)) return 0;
    const char *names[] = {"z", "a", "m", "!"};
    int dir = open("/tmp/ordered", O_RDONLY | O_DIRECTORY);
    if (dir < 0) return 0;
    for (unsigned i = 0; i < sizeof(names)/sizeof(*names); ++i) {
        int f = openat(dir, names[i], O_CREAT | O_WRONLY, 0600);
        if (f < 0 || close(f)) return 0;
    }
    int alias = dup(dir);
    int ok = alias >= 0 &&
        directory_entry(dir, ".", 1) &&
        directory_entry(alias, "..", 2) &&
        directory_entry(dir, "!", 3) &&
        directory_entry(alias, "a", 4) &&
        directory_entry(dir, "m", 5) &&
        directory_entry(dir, "z", 6) &&
        directory_entry(alias, NULL, 0) &&
        lseek(alias, -1, SEEK_END) == 5 &&
        directory_entry(dir, "z", 6) &&
        lseek(dir, 2, SEEK_END) == 8 &&
        directory_entry(alias, NULL, 0) &&
        lseek(alias, -9, SEEK_END) == -1 && errno == EINVAL &&
        lseek(dir, 0, SEEK_CUR) == 8 &&
        lseek(alias, 3, SEEK_SET) == 3 &&
        directory_entry(dir, "a", 4) &&
        unlinkat(dir, "m", 0) == 0 &&
        directory_entry(alias, "z", 5) &&
        directory_entry(dir, NULL, 0) &&
        lseek(alias, 0, SEEK_END) == 5 &&
        directory_entry(dir, NULL, 0) &&
        lseek(dir, 0, SEEK_SET) == 0 &&
        directory_entry(alias, ".", 1);
    close(alias); close(dir);
    return ok;
}
static int check_readonly_extent(void) {
    int fd = open("/extent-fixture", O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 0;
    int success = lseek(fd, 0, SEEK_END) == 4 &&
        directory_entry(fd, NULL, 0) &&
        lseek(fd, -1, SEEK_END) == 3 &&
        directory_entry(fd, "z", 4);
    close(fd);
    return success;
}
int main(void) {
    if (!check_directory_order()) return 12;
    if (!check_readonly_extent()) return 13;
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
