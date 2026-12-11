#define _GNU_SOURCE
#include <fcntl.h>
#include <errno.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/sysmacros.h>
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x4000U
#endif
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdlib.h>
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
    struct stat attr;
    if (fstatat(fd, expected, &attr, AT_SYMLINK_NOFOLLOW) || r->ino != attr.st_ino) {
        fprintf(stderr, "directory inode disagrees with stat: %s\n", expected);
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
    int success = directory_entry(fd, ".", 1) &&
        directory_entry(fd, "..", 2) &&
        directory_entry(fd, "a", 3) &&
        directory_entry(fd, "z", 4) &&
        directory_entry(fd, NULL, 0) &&
        lseek(fd, 0, SEEK_END) == 4 &&
        directory_entry(fd, NULL, 0) &&
        lseek(fd, -1, SEEK_END) == 3 &&
        directory_entry(fd, "z", 4);
    close(fd);
    return success;
}
static int wait_success(pid_t child) {
    int status;
    return child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
static int check_exec_image(void) {
    // The executable may have no remaining name or may have a replacement
    // at its old name. /proc/self/exe must still identify the installed ELF.
    unsigned char magic[4];
    int fd = open("/proc/self/exe", O_RDONLY);
    return fd >= 0 && read(fd, magic, 4) == 4 &&
        !memcmp(magic, "\177ELF", 4) && close(fd) == 0;
}
static int run_exec(int fd, const char *path, int flags) {
    pid_t child = fork();
    if (child == 0) {
        char *const args[] = {"descriptor-child", "--exec-image", NULL};
        if (fd >= 0)
            syscall(SYS_execveat, fd, path, args, environ, flags);
        else
            execve(path, args, environ);
        perror("executable selection");
        _exit(80);
    }
    return wait_success(child);
}
static int copy_image(int fd) {
    int in = open("/proc/self/exe", O_RDONLY);
    if (in < 0) return 0;
    char bytes[4096];
    ssize_t count;
    while ((count = read(in, bytes, sizeof(bytes))) > 0) {
        ssize_t offset = 0;
        while (offset < count) {
            ssize_t n = write(fd, bytes + offset, count - offset);
            if (n <= 0) return 0;
            offset += n;
        }
    }
    return count == 0 && close(in) == 0;
}
static int check_exec_selection(void) {
    if (!run_exec(-1, "/proc/self/exe", 0)) return 0;
    int fd = open("/tmp/caller-helper", O_PATH | O_CLOEXEC);
    if (fd < 0 || unlink("/tmp/caller-helper")) return 0;
    int replacement = open("/tmp/caller-helper", O_CREAT | O_WRONLY, 0700);
    if (replacement < 0 || write(replacement, "not an executable", 17) != 17 ||
        close(replacement)) return 0;
    // The old caller inode survives replacement and the descriptor closes
    // during the successful exec transition.
    if (!run_exec(fd, "", AT_EMPTY_PATH)) return 0;
    char alias[128];
    snprintf(alias, sizeof(alias), "/proc/thread-self/fd/%d", fd);
    if (!run_exec(-1, alias, 0) || close(fd)) return 0;
    int mem = memfd_create("executable", MFD_CLOEXEC);
    if (mem < 0 || !copy_image(mem)) return 0;
    snprintf(alias, sizeof(alias), "/proc/thread-self/fd/%d", mem);
    fd = open(alias, O_PATH | O_CLOEXEC);
    if (fd < 0 || close(mem) || !run_exec(fd, "", AT_EMPTY_PATH) || close(fd)) return 0;

    static const char script[] = "#!/bin/sh\nexit 0\n";
    int script_fd = open("/tmp/exec-script", O_CREAT | O_WRONLY, 0700);
    if (script_fd < 0 || write(script_fd, script, sizeof(script)-1) != sizeof(script)-1 ||
        close(script_fd)) return 0;
    script_fd = open("/tmp/exec-script", O_PATH | O_CLOEXEC);
    if (script_fd < 0) return 0;
    char *const args[] = {"script", NULL};
    // Linux rejects an execveat script if the interpreter would not have
    // access to its descriptor after the CLOEXEC transition.
    syscall(SYS_execveat, script_fd, "", args, environ, AT_EMPTY_PATH);
    if (errno != ENOENT || close(script_fd)) return 0;
    script_fd = open("/tmp/exec-script", O_PATH);
    if (script_fd < 0 || !run_exec(script_fd, "", AT_EMPTY_PATH) || close(script_fd)) return 0;
    if (symlink("/tmp/exec-script", "/tmp/script-link")) return 0;
    syscall(SYS_execveat, AT_FDCWD, "/tmp/script-link", args, environ, AT_SYMLINK_NOFOLLOW);
    if (errno != ELOOP) return 0;
    static const char missing[] = "#!/tmp/missing-interpreter\nexit 0\n";
    script_fd = open("/tmp/missing-script", O_CREAT | O_WRONLY, 0700);
    if (script_fd < 0 || write(script_fd, missing, sizeof(missing)-1) != sizeof(missing)-1 ||
        close(script_fd)) return 0;
    script_fd = open("/tmp/missing-script", O_PATH);
    if (script_fd < 0) return 0;
    syscall(SYS_execveat, script_fd, "", args, environ, AT_EMPTY_PATH);
    if (errno != ENOENT || close(script_fd)) return 0;
    return 1;
}
static int same_inode(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}
static int check_metadata(int out, int cross_mount_hardlink) {
    struct stat a, b, renamed, removed, replaced, immutable, alias;
    struct statx sx;
    if (stat("/extent-fixture/z", &immutable) ||
        stat("/extent-fixture/a", &a) || same_inode(&a, &immutable) ||
        stat("/tmp/caller-input", &alias) ||
        same_inode(&a, &alias) != cross_mount_hardlink) return 0;
    int fd = open("/tmp/numeric", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0 || fstat(fd, &a) || stat("/tmp/numeric", &b) ||
        !same_inode(&a, &b)) return 0;
    if (statx(fd, "", AT_EMPTY_PATH, STATX_INO, &sx) ||
        !(sx.stx_mask & STATX_INO) || sx.stx_ino != a.st_ino ||
        makedev(sx.stx_dev_major, sx.stx_dev_minor) != a.st_dev) return 0;
    if (link("/tmp/numeric", "/tmp/numeric-alias") ||
        stat("/tmp/numeric-alias", &b) || !same_inode(&a, &b) ||
        rename("/tmp/numeric", "/tmp/numeric-renamed") ||
        stat("/tmp/numeric-renamed", &renamed) || !same_inode(&a, &renamed) ||
        unlink("/tmp/numeric-alias") || unlink("/tmp/numeric-renamed") ||
        fstat(fd, &removed) || !same_inode(&a, &removed)) return 0;
    int fresh = open("/tmp/numeric", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fresh < 0 || fstat(fresh, &replaced) || same_inode(&a, &replaced) ||
        close(fresh) || close(fd)) return 0;
    int anon = memfd_create("numeric", MFD_CLOEXEC);
    if (anon < 0 || fstat(anon, &b) || same_inode(&a, &b) ||
        statx(anon, "", AT_EMPTY_PATH, STATX_INO, &sx) ||
        !(sx.stx_mask & STATX_INO) || sx.stx_ino != b.st_ino ||
        makedev(sx.stx_dev_major, sx.stx_dev_minor) != b.st_dev ||
        close(anon)) return 0;
    // Compare the actual numeric output across independent materializations.
    // The cross-binding hardlink variant changes only the identity of
    // caller-input, which is intentionally not part of this sample.
    uint64_t numbers[] = {
        immutable.st_dev, immutable.st_ino, a.st_dev, a.st_ino,
        replaced.st_dev, replaced.st_ino, b.st_dev, b.st_ino
    };
    return write(out, numbers, sizeof(numbers)) == sizeof(numbers);
}
static int find_dirent(int fd, const char *name, uint64_t *ino) {
    union { uint64_t align; char bytes[256]; } buffer;
    if (lseek(fd, 0, SEEK_SET) != 0) return 0;
    for (;;) {
        long count = syscall(SYS_getdents64, fd, buffer.bytes, sizeof(buffer.bytes));
        if (count <= 0) return 0;
        for (long offset = 0; offset < count;) {
            struct record64 *r = (struct record64 *)(buffer.bytes + offset);
            if (!r->length || offset + r->length > count) return 0;
            if (!strcmp(r->name, name)) {
                *ino = r->ino;
                return 1;
            }
            offset += r->length;
        }
    }
}
static int check_mount_numbers(int out) {
    struct statx root, tmp, other, leaf, byfd, unique, unique_leaf;
    if (statx(AT_FDCWD, "/extent-fixture/a", 0, STATX_MNT_ID, &root) ||
        statx(AT_FDCWD, "/tmp/caller-input", 0, STATX_MNT_ID, &tmp) ||
        statx(AT_FDCWD, "/independent", 0, STATX_MNT_ID | STATX_INO, &other) ||
        statx(AT_FDCWD, "/independent/leaf", 0, STATX_MNT_ID, &leaf)) return 0;
    if (!(root.stx_mask & tmp.stx_mask & other.stx_mask & leaf.stx_mask & STATX_MNT_ID) ||
        root.stx_mnt_id == tmp.stx_mnt_id || root.stx_mnt_id == other.stx_mnt_id ||
        tmp.stx_mnt_id == other.stx_mnt_id || leaf.stx_mnt_id != other.stx_mnt_id) return 0;
    int fd = open("/independent", O_RDONLY | O_DIRECTORY);
    int top = open("/", O_RDONLY | O_DIRECTORY);
    uint64_t dot, dotdot, covered;
    if (fd < 0 || top < 0 ||
        statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &byfd) ||
        !(byfd.stx_mask & STATX_MNT_ID) || byfd.stx_mnt_id != other.stx_mnt_id ||
        !find_dirent(fd, ".", &dot) || !find_dirent(fd, "..", &dotdot) ||
        !find_dirent(top, "independent", &covered) ||
        dot != other.stx_ino || dotdot != dot || covered == dot ||
        close(fd) || close(top)) return 0;
    // Newer kernels expose a separate 64-bit mount ID space.
    if (!statx(AT_FDCWD, "/independent", 0, STATX_MNT_ID_UNIQUE, &unique) &&
        (unique.stx_mask & STATX_MNT_ID_UNIQUE)) {
        if (statx(AT_FDCWD, "/independent/leaf", 0, STATX_MNT_ID_UNIQUE, &unique_leaf) ||
            !(unique_leaf.stx_mask & STATX_MNT_ID_UNIQUE) ||
            unique.stx_mnt_id != unique_leaf.stx_mnt_id ||
            unique.stx_mnt_id == other.stx_mnt_id) return 0;
    }
    uint64_t numbers[] = {
        root.stx_mnt_id, tmp.stx_mnt_id, other.stx_mnt_id, dot, dotdot, covered
    };
    return write(out, numbers, sizeof(numbers)) == sizeof(numbers);
}
static int check_allocation(int out) {
    struct stat input, dir, generated;
    struct statx sx;
    if (stat("/extent-fixture/z", &input) || stat("/extent-fixture", &dir)) return 0;
    if (input.st_blocks != (input.st_size + 511) / 512 ||
        dir.st_size != 0 || dir.st_blocks != 0 ||
        input.st_blksize != 4096 || dir.st_blksize != 4096) return 0;
    int fd = open("/tmp/allocation", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0 || ftruncate(fd, 10001) || fstat(fd, &generated) ||
        statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) ||
        generated.st_size != 10001 || generated.st_blocks != 20 ||
        generated.st_blksize != 4096 || sx.stx_size != 10001 ||
        sx.stx_blocks != 20 || sx.stx_blksize != 4096 ||
        !(sx.stx_mask & STATX_SIZE) || !(sx.stx_mask & STATX_BLOCKS) ||
        close(fd) || unlink("/tmp/allocation")) return 0;
    uint64_t numbers[] = {
        input.st_size, input.st_blocks, input.st_blksize,
        dir.st_size, dir.st_blocks, generated.st_blocks
    };
    return write(out, numbers, sizeof(numbers)) == sizeof(numbers);
}
static int check_filesystem_statistics(int out) {
    struct statfs input, descriptor, other, missing;
    int fd = open("/extent-fixture/z", O_RDONLY);
    if (fd < 0 || statfs("/extent-fixture/z", &input) || fstatfs(fd, &descriptor) ||
        close(fd) || statfs("/independent/leaf", &other)) return 0;
    if (memcmp(&input.f_fsid, &descriptor.f_fsid, sizeof(input.f_fsid)) ||
        !memcmp(&input.f_fsid, &other.f_fsid, sizeof(input.f_fsid)) ||
        input.f_type != descriptor.f_type || input.f_bsize != descriptor.f_bsize ||
        input.f_blocks != descriptor.f_blocks || input.f_bfree != descriptor.f_bfree ||
        input.f_bavail != descriptor.f_bavail || input.f_files != descriptor.f_files ||
        input.f_ffree != descriptor.f_ffree || input.f_frsize != descriptor.f_frsize ||
        input.f_namelen != descriptor.f_namelen || input.f_flags != descriptor.f_flags ||
        statfs("/extent-fixture/absent", &missing) != -1 || errno != ENOENT) return 0;
    uint64_t numbers[] = {
        input.f_type, input.f_bsize, input.f_blocks, input.f_bfree,
        input.f_bavail, input.f_files, input.f_ffree, input.f_frsize,
        input.f_namelen, input.f_flags
    };
    return write(out, numbers, sizeof(numbers)) == sizeof(numbers) &&
        write(out, &input.f_fsid, sizeof(input.f_fsid)) == sizeof(input.f_fsid) &&
        write(out, &other.f_fsid, sizeof(other.f_fsid)) == sizeof(other.f_fsid);
}
static int check_timestamp_metadata(int out) {
    struct stat input, generated;
    struct statx sx;
    if (stat("/extent-fixture/z", &input) ||
        input.st_uid != getuid() || input.st_gid != getgid()) return 0;
    int fd = open("/tmp/timestamp", O_CREAT | O_EXCL | O_RDWR, 0600);
    const struct timespec explicit_times[2] = {{12345, 123}, {23456, 456}};
    if (fd < 0 || futimens(fd, explicit_times) || fstat(fd, &generated) ||
        statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS | STATX_BTIME, &sx) ||
        generated.st_atim.tv_sec != explicit_times[0].tv_sec ||
        generated.st_atim.tv_nsec != explicit_times[0].tv_nsec ||
        generated.st_mtim.tv_sec != explicit_times[1].tv_sec ||
        generated.st_mtim.tv_nsec != explicit_times[1].tv_nsec ||
        (generated.st_mode & 0777) != 0600 || generated.st_nlink != 1 ||
        generated.st_uid != getuid() || generated.st_gid != getgid() ||
        (sx.stx_mask & STATX_BTIME) || !(sx.stx_mask & STATX_CTIME) ||
        sx.stx_btime.tv_sec || sx.stx_btime.tv_nsec ||
        sx.stx_ctime.tv_sec != generated.st_ctim.tv_sec ||
        sx.stx_ctime.tv_nsec != generated.st_ctim.tv_nsec ||
        sx.stx_mtime.tv_sec != generated.st_mtim.tv_sec ||
        sx.stx_mtime.tv_nsec != generated.st_mtim.tv_nsec ||
        sx.stx_atime.tv_sec != generated.st_atim.tv_sec ||
        sx.stx_atime.tv_nsec != generated.st_atim.tv_nsec ||
        input.st_ctim.tv_sec != generated.st_ctim.tv_sec ||
        input.st_ctim.tv_nsec != generated.st_ctim.tv_nsec ||
        sx.stx_attributes & ~STATX_ATTR_MOUNT_ROOT ||
        sx.stx_attributes_mask != STATX_ATTR_MOUNT_ROOT || close(fd)) return 0;
    uint64_t numbers[] = {
        input.st_uid, input.st_gid, input.st_ctim.tv_sec, input.st_ctim.tv_nsec,
        generated.st_atim.tv_sec, generated.st_atim.tv_nsec,
        generated.st_mtim.tv_sec, generated.st_mtim.tv_nsec
    };
    return write(out, numbers, sizeof(numbers)) == sizeof(numbers);
}
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--exec-image")) return check_exec_image() ? 0 : 79;
    int numeric = open("/out/nested/numeric", O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (numeric < 0 || !check_metadata(numeric, argc == 2) ||
        !check_mount_numbers(numeric) || !check_allocation(numeric) ||
        !check_filesystem_statistics(numeric) || !check_timestamp_metadata(numeric) || close(numeric)) return 15;
    if (!check_exec_selection()) return 14;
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
