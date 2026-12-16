/*
 * victim.c - benign target process for the PEN-300 "Process Injection and
 * Migration" lab (Module 04).
 *
 * This is the process you inject INTO. It does nothing but idle, print its own
 * PID, and (optionally) sit in an ALERTABLE wait so you can practise APC
 * injection. It is deliberately harmless and is started by YOU inside your own
 * lab VM. Never target a process you did not start.
 *
 * Modes:
 *     victim.exe                 idle loop (Sleep), good for CreateRemoteThread,
 *                                shellcode injection, thread hijacking
 *     victim.exe --alertable     alertable loop (SleepEx(..., TRUE)) so a queued
 *                                APC will actually dispatch (Exercise: APC)
 *     victim.exe --threads N      spawn N extra worker threads (also alertable)
 *                                so you can pick a thread to hijack/queue onto
 *
 * Build (x64 Native Tools Command Prompt for VS 2022):
 *     cl /nologo /Zi victim.c
 */

#include <windows.h>
#include <stdio.h>

static volatile BOOL g_alertable = FALSE;

static DWORD WINAPI worker(LPVOID arg)
{
    DWORD id = GetCurrentThreadId();
    for (;;) {
        if (g_alertable)
            SleepEx(1000, TRUE);     /* alertable: APCs on THIS thread dispatch */
        else
            Sleep(1000);
        /* keep the thread id visible so you can target it */
        (void)id;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int extra = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--alertable") == 0) g_alertable = TRUE;
        else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) extra = atoi(argv[++i]);
    }

    printf("[victim] pid=%lu  alertable=%s  extra_threads=%d\n",
           GetCurrentProcessId(), g_alertable ? "yes" : "no", extra);
    printf("[victim] main thread id=%lu. Inject away; Ctrl-C to quit.\n",
           GetCurrentThreadId());
    fflush(stdout);

    for (int i = 0; i < extra; i++)
        CloseHandle(CreateThread(NULL, 0, worker, NULL, 0, NULL));

    /* main thread idles the same way the workers do */
    worker(NULL);
    return 0;
}
