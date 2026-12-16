/*
 * netcheck - deliberately vulnerable SUID helper for the PEN-200 Module 14 lab.
 *
 * It is installed SUID-root and calls system("ps ...") by *relative* name, so
 * whatever directory comes first in PATH decides which "ps" runs. Because it
 * setuid(0)s first, the child shell keeps full root (dash does not drop a real
 * uid of 0), which is exactly what makes a writable-PATH hijack escalate here.
 *
 * This file has no purpose outside the local, intentionally-misconfigured lab.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setgid(0);
    setuid(0);
    puts("[netcheck] gathering process summary ...");
    system("ps aux");          /* relative command name -> resolved via PATH */
    return 0;
}
