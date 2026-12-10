#define _GNU_SOURCE
#include <fcntl.h>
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
int main(void) {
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
