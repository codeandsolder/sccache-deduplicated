#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

static void marker(uint64_t op, const char *path) {
    unsigned long size = path ? strlen(path) : 0;
#if defined(__x86_64__)
    register long r10 __asm__("r10") = size;
    register long r8 __asm__("r8") = 0;
    register long result __asm__("rax") = SYS_prctl;
    __asm__ volatile ("syscall" : "+a"(result) :
        "D"(0x53524350UL), "S"(op), "d"(path), "r"(r10), "r"(r8) :
        "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = 0x53524350UL;
    register long x1 __asm__("x1") = op;
    register const char *x2 __asm__("x2") = path;
    register long x3 __asm__("x3") = size;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = SYS_prctl;
    __asm__ volatile ("svc #0" : "+r"(x0) : "r"(x1), "r"(x2),
        "r"(x3), "r"(x4), "r"(x8) : "memory");
#endif
}
static int read_source(const char *path) {
    char byte;
    int fd = open(path, O_RDONLY);
    return fd >= 0 && read(fd, &byte, 1) == 1 && byte == 'x' && close(fd) == 0;
}
int main(void) {
    marker(2, "/src/source.rs");
    if (!read_source("/src/source.rs") || !read_source("/src/alias")) return 1;
    marker(0, 0);
    if (!read_source("/src/source.rs")) return 2;
    marker(4, "/src/source.rs");
    marker(5, 0);
    int out = open("/out/nested/object", O_WRONLY | O_CREAT, 0600);
    if (out < 0 || write(out, "ok", 2) != 2 || close(out)) return 3;
    marker(6, 0);
    return 0;
}
