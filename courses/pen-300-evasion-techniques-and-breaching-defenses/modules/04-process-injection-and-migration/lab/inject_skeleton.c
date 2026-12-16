/*
 * inject_skeleton.c - SKELETON injector for the PEN-300 Module 04 lab.
 *
 * Fill in the TODOs to implement each technique against the benign victim you
 * started (victim.exe). Every payload is inert: a benign DLL load, a MessageBox
 * shellcode you assembled (msgbox.bin), or spawning notepad.exe. The completed
 * reference is in ../answers/inject.c - try first.
 *
 * SCOPE / SAFETY: inject ONLY into a victim process you launched yourself, inside
 * your own lab VM. Do not target system processes or anything you did not start.
 *
 * Build (x64 Native Tools Command Prompt for VS 2022):
 *     cl /nologo /Zi inject_skeleton.c /Fe:inject.exe
 *
 * Usage (examples):
 *     inject.exe dll      <pid> C:\lab\benign.dll
 *     inject.exe sc       <pid> C:\lab\msgbox.bin
 *     inject.exe apc      <pid> C:\lab\msgbox.bin      (victim must be --alertable)
 *     inject.exe hijack   <pid> C:\lab\msgbox.bin
 */

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>

/* Read a flat binary file (your assembled shellcode) into a heap buffer. */
static unsigned char *read_file(const char *path, SIZE_T *outLen)
{
    FILE *f = fopen(path, "rb");
    if (!f) { printf("[!] cannot open %s\n", path); return NULL; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *buf = (unsigned char *)malloc(n);
    fread(buf, 1, n, f); fclose(f);
    *outLen = (SIZE_T)n;
    return buf;
}

static HANDLE open_target(DWORD pid)
{
    /* TODO: request exactly the rights each technique needs, and check the
     * result. Minimal injection rights:
     *   PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
     *   PROCESS_QUERY_INFORMATION   (add PROCESS_VM_READ for hollowing).
     */
    HANDLE h = OpenProcess(/* TODO rights */ 0, FALSE, pid);
    if (!h) printf("[!] OpenProcess(%lu) failed: %lu\n", pid, GetLastError());
    return h;
}

static int inject_dll(DWORD pid, const char *dllPath)
{
    HANDLE h = open_target(pid);
    if (!h) return 1;
    /* TODO:
     * 1. VirtualAllocEx a PAGE_READWRITE buffer sized strlen(dllPath)+1
     * 2. WriteProcessMemory the path into it
     * 3. GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA")
     * 4. CreateRemoteThread(h, ..., pLoadLibraryA, remotePath, 0, NULL)
     * 5. WaitForSingleObject(thread, INFINITE)
     */
    (void)dllPath;
    CloseHandle(h);
    return 0;
}

static int inject_shellcode(DWORD pid, const char *scPath)
{
    SIZE_T len; unsigned char *sc = read_file(scPath, &len);
    if (!sc) return 1;
    HANDLE h = open_target(pid);
    if (!h) { free(sc); return 1; }
    /* TODO (W^X, not RWX):
     * 1. remote = VirtualAllocEx(h, NULL, len, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
     * 2. WriteProcessMemory(h, remote, sc, len, NULL)
     * 3. VirtualProtectEx(h, remote, len, PAGE_EXECUTE_READ, &old)
     * 4. FlushInstructionCache(h, remote, len)
     * 5. CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)remote, NULL, 0, NULL)
     */
    free(sc); CloseHandle(h);
    return 0;
}

static int inject_apc(DWORD pid, const char *scPath)
{
    /* TODO:
     * - write+protect the shellcode as in inject_shellcode (same VirtualAllocEx etc)
     * - snapshot the target's threads (CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD))
     * - for each thread owned by `pid`: OpenThread(THREAD_SET_CONTEXT, ...),
     *   QueueUserAPC((PAPCFUNC)remote, hThread, (ULONG_PTR)remote)
     * - the victim must be running --alertable so the APC dispatches.
     */
    (void)pid; (void)scPath;
    return 0;
}

static int inject_hijack(DWORD pid, const char *scPath)
{
    /* TODO:
     * - write+protect the shellcode (as above)
     * - pick a thread of `pid`; OpenThread(THREAD_ALL_ACCESS,...)
     * - SuspendThread; GetThreadContext(CONTEXT_CONTROL); SAVE the old context
     * - set ctx.Rip = (DWORD64)remote; SetThreadContext; ResumeThread
     * - (correct form: have the shellcode restore the saved context or exit the thread)
     */
    (void)pid; (void)scPath;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        printf("usage: %s <dll|sc|apc|hijack> <pid> <path>\n", argv[0]);
        return 1;
    }
    DWORD pid = (DWORD)strtoul(argv[2], NULL, 10);
    const char *path = argv[3];

    if      (strcmp(argv[1], "dll")    == 0) return inject_dll(pid, path);
    else if (strcmp(argv[1], "sc")     == 0) return inject_shellcode(pid, path);
    else if (strcmp(argv[1], "apc")    == 0) return inject_apc(pid, path);
    else if (strcmp(argv[1], "hijack") == 0) return inject_hijack(pid, path);

    printf("[!] unknown technique %s\n", argv[1]);
    return 1;
}
