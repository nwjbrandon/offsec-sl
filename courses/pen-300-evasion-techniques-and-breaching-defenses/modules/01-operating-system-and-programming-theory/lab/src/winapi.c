/* winapi.c  -  PEN-300 Module 01 lab (local, legal, inert).
 *
 * A tiny Windows DLL, cross-compiled on Linux with MinGW, built purely to be
 * PARSED as a PE file. It IMPORTS a couple of Win32 functions (so it has an
 * import table / IAT to read) and EXPORTS one function (so it has an export
 * table), and uses the Microsoft x64 calling convention. It is never executed
 * in this lab; you only inspect its PE structures.
 *
 * Build:   x86_64-w64-mingw32-gcc -O1 -shared -o winapi.dll winapi.c
 * Inspect: python3 scripts/pe_inspect.py winapi.dll
 *          x86_64-w64-mingw32-objdump -x winapi.dll
 */
#include <windows.h>

/* Exported: appears in the PE export directory (EAT). */
__declspec(dllexport)
int add_and_report(int a, int b) {
    int sum = a + b;
    char buf[64];
    /* wsprintfA + OutputDebugStringA force imports from user32/kernel32,
     * giving us an import table (IAT) to read. Never actually run here. */
    wsprintfA(buf, "sum=%d", sum);
    OutputDebugStringA(buf);
    return sum;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reason; (void)reserved;
    return TRUE;
}
