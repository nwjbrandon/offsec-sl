/* callconv.c  -  PEN-300 Module 01 lab (local, legal, inert).
 *
 * A function with SEVEN integer parameters so you can recover the calling
 * convention from the disassembly:
 *
 *   - System V AMD64 (native Linux gcc):   args 1..6 in rdi,rsi,rdx,rcx,r8,r9
 *                                          arg 7 on the stack; result in rax
 *   - Microsoft x64 (x86_64-w64-mingw32):  args 1..4 in rcx,rdx,r8,r9
 *                                          args 5+ on the stack ABOVE 32-byte
 *                                          shadow space; 'sub rsp,0x20' before calls
 *
 * Build Linux:    gcc -O0 -g -o callconv callconv.c
 * Build Windows:  x86_64-w64-mingw32-gcc -O0 -g -o callconv.exe callconv.c
 * Inspect:        objdump -d --disassemble=call_me -M intel callconv
 */
#include <stdio.h>

/* 'volatile'/no-inline tricks keep the compiler from optimising the args away
 * at -O0; this stays legible in the disassembly. */
__attribute__((noinline))
long call_me(long a, long b, long c, long d, long e, long f, long g) {
    long r = a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7;
    return r;
}

int main(void) {
    long r = call_me(1, 2, 3, 4, 5, 6, 7);
    printf("call_me(1..7) = %ld\n", r);   /* expect 1+4+9+16+25+36+49 = 140 */
    return 0;
}
