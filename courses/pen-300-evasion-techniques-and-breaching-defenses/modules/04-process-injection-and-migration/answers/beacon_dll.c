/*
 * beacon_dll.c - benign "beacon" DLL for the PEN-300 Module 04 migration exercise.
 *
 * Its only behaviour is to append one timestamped line per second to
 * C:\lab\beacon.log, recording the PID of whatever process currently hosts it.
 * There is NO network, NO command handling, NO persistence - it is a visible,
 * inert stand-in for an implant so you can prove that "migration" (injecting into
 * a second host and killing the first) preserves execution. It is the payload you
 * DLL-inject with inject.exe into victim A, then into victim B.
 *
 * Build (x64 Native Tools Command Prompt for VS 2022):
 *     cl /nologo /LD /Zi beacon_dll.c /Fe:beacon.dll
 */

#include <windows.h>
#include <stdio.h>

static DWORD WINAPI beacon(LPVOID arg)
{
    (void)arg;
    for (;;) {
        SYSTEMTIME st; GetLocalTime(&st);
        FILE *f = fopen("C:\\lab\\beacon.log", "a");
        if (f) {
            fprintf(f, "%02d:%02d:%02d  alive in host PID %lu\n",
                    st.wHour, st.wMinute, st.wSecond, GetCurrentProcessId());
            fclose(f);
        }
        Sleep(1000);
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hMod);
        /* Do real work off a new thread, never inside the loader lock. */
        CloseHandle(CreateThread(NULL, 0, beacon, NULL, 0, NULL));
    }
    return TRUE;
}
