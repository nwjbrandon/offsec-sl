/*
 * reporter.c  -  DELIBERATELY VULNERABLE host program for the DLL-hijack exercise.
 *
 * It loads "hijackme.dll" BY NAME (not by full path). Windows therefore searches the
 * application's own directory first (C:\ReportTool), which the lab makes writable by the
 * low-priv user. A planted C:\ReportTool\hijackme.dll is loaded with no competition
 * (a "missing DLL" hijack). The scheduled task ReportGen runs this as SYSTEM.
 *
 * Build on Kali (64-bit, to match a 64-bit Windows VM):
 *     x86_64-w64-mingw32-gcc -o reporter.exe reporter.c
 * then copy reporter.exe into C:\ReportTool on the victim.
 *
 * This is lab scaffolding for a VM you own. Do not deploy it anywhere else.
 */
#include <windows.h>
#include <stdio.h>

int main(void) {
    /* Load by name -> triggers the search order; the app dir is checked first. */
    HMODULE h = LoadLibraryA("hijackme.dll");
    if (h == NULL) {
        printf("reporter: hijackme.dll not found (NAME NOT FOUND) - nothing loaded.\n");
        return 1;
    }
    printf("reporter: loaded hijackme.dll\n");
    FreeLibrary(h);
    return 0;
}
