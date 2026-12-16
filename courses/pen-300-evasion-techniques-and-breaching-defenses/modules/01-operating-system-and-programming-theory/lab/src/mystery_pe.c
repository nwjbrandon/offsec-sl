/* mystery_pe.c  -  PEN-300 Module 01 CAPSTONE target (local, legal, inert).
 *
 * A generic, harmless Windows DLL cross-compiled with MinGW. It EXPORTS a
 * function (so you can read the export table and work out its Microsoft x64
 * calling convention from the disassembly) and IMPORTS Win32 functions (so it
 * has an import table / IAT to enumerate). setup.sh injects an extra PE
 * section named ".osep" whose contents you must locate and decode in the
 * capstone; the flag is NOT in this source. The DLL is never executed in the
 * lab, only parsed.
 */
#include <windows.h>

/* Exported function: four integer args exercise rcx, rdx, r8, r9. */
__declspec(dllexport)
int compute(int a, int b, int c, int d) {
    int r = a + b * 2 + c * 3 + d * 4;
    char buf[64];
    wsprintfA(buf, "r=%d", r);        /* import from user32 */
    OutputDebugStringA(buf);          /* import from kernel32 */
    return r;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reason; (void)reserved;
    return TRUE;
}
