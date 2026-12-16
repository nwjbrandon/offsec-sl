/* fddemo.c  -  PEN-300 Module 01 lab (local, legal, inert).
 *
 * Demonstrates the file-descriptor / inode / memory-mapped-file layer:
 *
 *   - opens a file and keeps the descriptor open (visible in /proc/<pid>/fd)
 *   - mmap()s that file into its address space (visible as a file-backed
 *     region in /proc/<pid>/maps)
 *   - then sleeps so you can inspect it.
 *
 * The file bytes literally become memory via the mapping; this is the same
 * primitive (mmap / MapViewOfFile) that image loading and several injection
 * variants are built on. Nothing malicious here.
 *
 * Build: gcc -O0 -g -o fddemo fddemo.c
 * Run:   ./fddemo   (creates ./fddemo.dat in the cwd)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

int main(void) {
    const char *path = "fddemo.dat";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { perror("open"); return 1; }

    const char *content = "FDDEMO: these file bytes are mapped into memory\n";
    if (write(fd, content, strlen(content)) < 0) { perror("write"); return 1; }

    size_t len = 4096;
    void *view = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
    if (view == MAP_FAILED) { perror("mmap"); return 1; }

    printf("pid        = %d\n", (int)getpid());
    printf("fd         = %d  -> see: ls -l /proc/%d/fd\n", fd, (int)getpid());
    printf("map view   = %p (file-backed; see /proc/%d/maps)\n", view, (int)getpid());
    printf("first bytes via the mapping: %.40s\n", (const char*)view);
    printf("sleeping 600s; inspect /proc/%d/fd and /proc/%d/maps\n",
           (int)getpid(), (int)getpid());
    fflush(stdout);

    sleep(600);
    munmap(view, len);
    close(fd);
    return 0;
}
