/* mystery_elf.c  -  PEN-300 Module 01 CAPSTONE target (local, legal, inert).
 *
 * A generic, harmless ELF. setup.sh compiles this and then injects an extra
 * section named ".osep_elf" whose contents you must locate and decode in the
 * capstone. The flag is NOT in this source: it is added to the binary at build
 * time, so you have to enumerate the ELF sections to find it. Nothing here is
 * malicious; it just prints a line and exits.
 */
#include <stdio.h>

int helper(int a, int b) { return a * b + 7; }

int main(void) {
    printf("mystery ELF: enumerate my sections to find the hidden one.\n");
    printf("helper(6,7) = %d\n", helper(6, 7));
    return 0;
}
