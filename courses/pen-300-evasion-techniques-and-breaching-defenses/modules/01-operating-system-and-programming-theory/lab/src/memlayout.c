/* memlayout.c  -  PEN-300 Module 01 lab (local, legal, inert).
 *
 * A deliberately long-running program whose purpose is to be INSPECTED, not to
 * do anything. It places recognisable objects in each memory region so you can
 * find them in /proc/<pid>/maps and in the ELF section/segment tables:
 *
 *   - a const string  -> .rodata  (R   region)
 *   - an initialised global -> .data (RW region)
 *   - a large zero global   -> .bss  (RW region, zero bytes on disk)
 *   - a malloc()'d buffer    -> [heap]
 *   - a local buffer         -> [stack]
 *
 * It prints its own PID and the addresses, writes one line to stdout (so you
 * can watch the write() syscall with strace), then sleeps so you can inspect
 * /proc/<pid>/maps while it is alive. Nothing here is malicious.
 *
 * Build (predictable addresses for learning only):
 *   gcc -O0 -no-pie -g -o memlayout memlayout.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

const char   rodata_marker[] = "RODATA: const string lives in .rodata (read-only)";
int          data_global      = 0x1234;        /* initialised -> .data     */
char         bss_global[65536];                /* zero-init   -> .bss       */

int main(void) {
    char  stack_buf[64];
    char *heap_buf = malloc(4096);

    strcpy(stack_buf, "STACK: local buffer lives on the thread stack");
    if (heap_buf) strcpy(heap_buf, "HEAP: malloc'd buffer lives on the heap");

    /* One explicit write() so 'strace -e trace=write' shows the boundary. */
    const char *line = "memlayout: inspect me via /proc/<pid>/maps\n";
    write(STDOUT_FILENO, line, strlen(line));

    printf("pid           = %d\n", (int)getpid());
    printf(".rodata addr  = %p  (%s)\n", (void*)rodata_marker, rodata_marker);
    printf(".data   addr  = %p  (data_global=0x%x)\n", (void*)&data_global, data_global);
    printf(".bss    addr  = %p  (size=%zu, zero-filled by loader)\n",
           (void*)bss_global, sizeof(bss_global));
    printf("heap    addr  = %p  (%s)\n", (void*)heap_buf, heap_buf ? heap_buf : "(null)");
    printf("stack   addr  = %p  (%s)\n", (void*)stack_buf, stack_buf);
    fflush(stdout);

    printf("sleeping 600s; run:  cat /proc/%d/maps   then kill me.\n", (int)getpid());
    fflush(stdout);
    sleep(600);

    free(heap_buf);
    return 0;
}
