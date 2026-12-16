/* rawsyscall.c  -  PEN-300 Module 01 lab (local, legal, inert).
 *
 * Issues the write(2) system call WITHOUT the glibc wrapper, by setting up the
 * Linux x86-64 syscall ABI by hand and executing the 'syscall' instruction:
 *
 *   rax = syscall number (1 = write on x86-64 Linux)
 *   rdi = fd        (arg1)
 *   rsi = buf       (arg2)
 *   rdx = count     (arg3)      [note: syscalls use r10 for arg4, not rcx]
 *   -> syscall ->  result in rax (negative = -errno)
 *
 * This is the Linux mirror of the Windows ntdll stub idea. Nothing malicious:
 * it writes one line to stdout.
 *
 * Build:   gcc -O0 -g -o rawsyscall rawsyscall.c
 * Observe: strace -e trace=write ./rawsyscall
 *          objdump -d -M intel rawsyscall | grep -A3 -i syscall
 */
#include <stddef.h>
#include <unistd.h>

static long raw_write(long fd, const void *buf, long count) {
    long ret;
    __asm__ volatile (
        "mov $1, %%rax\n\t"   /* SSN for write on x86-64 Linux */
        "syscall\n\t"
        : "=a"(ret)
        : "D"(fd), "S"(buf), "d"(count)   /* rdi, rsi, rdx */
        : "rcx", "r11", "memory"          /* syscall clobbers rcx and r11 */
    );
    return ret;
}

int main(void) {
    const char msg[] = "rawsyscall: wrote this via 'syscall', no libc wrapper\n";
    raw_write(1, msg, (long)(sizeof(msg) - 1));
    return 0;
}
