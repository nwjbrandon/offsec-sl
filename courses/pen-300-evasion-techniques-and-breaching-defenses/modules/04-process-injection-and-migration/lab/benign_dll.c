/*
 * benign_dll.c - benign DLL for the PEN-300 Module 04 DLL-injection exercise.
 *
 * Its DllMain pops a MessageBox showing the PID of whatever process loaded it.
 * That is the ENTIRE payload: an inert, visible proof that your injector made
 * the target load and run this code. It touches no network and no files.
 *
 * Build (x64 Native Tools Command Prompt for VS 2022):
 *     cl /nologo /LD /Zi benign_dll.c /Fe:benign.dll user32.lib
 *
 * Then inject the resulting benign.dll with inject.exe (technique 1).
 */

#include <windows.h>
#include <stdio.h>

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID reserved)
{
    (void)hMod; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        char msg[128];
        sprintf_s(msg, sizeof(msg),
                  "Injected! I am running inside PID %lu.\n"
                  "This is a benign lab DLL.", GetCurrentProcessId());
        /* MB_SERVICE_NOTIFICATION so it shows even from a non-interactive host */
        MessageBoxA(NULL, msg, "PEN-300 M04 benign_dll",
                    MB_OK | MB_ICONINFORMATION | MB_SERVICE_NOTIFICATION);
    }
    return TRUE;
}
