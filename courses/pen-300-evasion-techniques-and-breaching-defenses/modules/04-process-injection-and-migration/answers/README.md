# Answers: Process Injection and Migration

> PEN-300 · Module 04 · Level 300 — worked solutions.
>
> These are *a* solution path, not the only one. PIDs, module bases, and
> granted-access masks depend on your run; the method is what transfers.
> Everything stays inside the VM and every payload is inert. The reference code
> lives beside this file: `inject.c` (the four techniques), `beacon_dll.c` (the
> benign migration beacon), `detect.yar` (the detection rules). The benign victim,
> DLL, shellcode skeleton, and helpers are in `../lab/`.

Build once from an **x64 Native Tools Command Prompt**:

```
C:\lab> build.bat            :: victim.exe, benign.dll, inject.exe
C:\lab> build.bat payload    :: + msgbox.bin   (benign MessageBox shellcode)
C:\lab> cl /nologo /LD /Zi ..\answers\beacon_dll.c /Fe:beacon.dll   :: for Ex 6
```

Start a target in its own window and note the PID it prints:

```
C:\lab> victim.exe --alertable
[victim] pid=4321  alertable=yes  extra_threads=0
```

---

## Exercise 1 - Classic DLL injection (remote `LoadLibraryA`)

See `inject_dll()` in `inject.c`. The four primitives, in order:

```
inject.exe dll 4321 C:\lab\benign.dll
[*] payload at 000001F3A2C40000 in pid (RW)
[+] remote LoadLibraryA("C:\lab\benign.dll") running in pid 4321
```

A MessageBox pops titled `PEN-300 M04 benign_dll` reading *"I am running inside PID
4321"* — the victim's PID, proving the DLL loaded **in the victim**, not the
injector. Confirm in Process Explorer ▸ `victim.exe` ▸ lower pane (DLLs): `benign.dll`
is listed with its `C:\lab` path.

**Why these rights.** `OpenProcess` needs `PROCESS_VM_OPERATION` (to allocate),
`PROCESS_VM_WRITE` (to write the path), `PROCESS_CREATE_THREAD` (to start the
thread), and `PROCESS_QUERY_INFORMATION`. Drop any one and the corresponding call
fails with `ERROR_ACCESS_DENIED` (5).

**Why `LoadLibraryA`'s address is valid remotely.** `kernel32.dll` is mapped at the
same base in every process of the session (ASLR is per-boot), so the pointer we
resolve locally with `GetProcAddress` is the right entry point for the remote
thread.

> Dead end worth knowing: reading the loaded module base from
> `GetExitCodeThread` is wrong on x64 — the thread exit code is a `DWORD`, so
> `LoadLibraryA`'s 64-bit `HMODULE` is truncated. Read the victim's module list
> instead if you need the base.

**Success:** benign MessageBox with the victim's PID; `benign.dll` in the victim's
module list; you can justify each access right.

---

## Exercise 2 - Remote shellcode injection, RWX vs. W^X

Assemble the benign payload (`build.bat payload` → `msgbox.bin`; if your hand-written
stub misbehaves, the honesty note in `msgbox_x64.asm` gives the benign msfvenom
fallback). `inject_shellcode()` supports both allocation styles:

```
inject.exe sc 4322 C:\lab\msgbox.bin        :: W^X (default): RW -> write -> RX
[*] payload at 00000226F7A10000 in pid (RX after W^X)

inject.exe sc 4323 C:\lab\msgbox.bin rwx    :: one-step RWX (loud)
[*] payload at 000001D9C4B80000 in pid (RWX - loud)
```

Both pop the MessageBox inside the victim. Inspect the region in Process Explorer
(▸ victim ▸ Properties ▸ Memory, or Process Hacker ▸ Memory): the `rwx` run shows a
`Private` region with protection `RWX`; the default run shows `RX`. If you added
`pe-sieve`, run it against each victim — the RWX private region is flagged
immediately; the RX region is `unbacked` (executable, not image-backed) and still
reported, but it is the subtler of the two.

**Why W^X.** Simultaneously writable+executable private memory is the single loudest
memory indicator; separating write-time (`RW`) from run-time (`RX`) removes it. You
still have executable memory with no file backing — which is why even W^X is
catchable, just quieter.

**Success:** both pop the box; you can state each region's protection and why W^X is
quieter. (`FlushInstructionCache` after the write avoids stale-I-cache surprises.)

---

## Exercise 3 - APC injection (early-bird / alertable)

See `inject_apc()`. It writes+protects the shellcode (W^X), snapshots the target's
threads, and `QueueUserAPC`s the payload onto each.

```
inject.exe apc 4321 C:\lab\msgbox.bin        :: victim started with --alertable
[*] payload at 0000020B18C30000 in pid (RX after W^X)
[+] queued APC on 1 thread(s) of pid 4321. It fires when a thread next enters an
    alertable wait (run victim.exe --alertable).
```

Because `victim.exe --alertable` sits in `SleepEx(1000, TRUE)`, the queued APC
dispatches within a second and the MessageBox pops — **and your injector never
called `CreateRemoteThread`** (confirm: no Sysmon EID 8 from `inject.exe` for this
run; see Exercise 8).

Now repeat against a plain `victim.exe` (no `--alertable`):

```
inject.exe apc 5555 C:\lab\msgbox.bin
[+] queued APC on 1 thread(s) of pid 5555 ...
```

Nothing pops. The thread is in a non-alertable `Sleep`, so the APC sits in the queue
forever. **This is the classic "my APC injection silently did nothing" bug.** The
early-bird pattern (create the host suspended, queue, then resume) fixes it because
the initial thread *will* hit an alertable wait inside `ntdll` during process
initialisation.

**Success:** box pops with `--alertable`, does not without; you can explain the
alertable-wait requirement.

---

## Exercise 4 - Thread hijacking (`SetThreadContext`)

See `inject_hijack()`. Start `victim.exe --threads 2` so there are worker threads to
hijack (don't hijack the main thread you watch). The injector suspends a thread,
reads its `CONTEXT` (`CONTEXT_CONTROL`), points `Rip` at the shellcode, and resumes:

```
inject.exe hijack 4444 C:\lab\msgbox.bin
[*] payload at 000001AaBC7E0000 in pid (RX after W^X)
[+] hijacked thread in pid 4444; Rip -> 000001AaBC7E0000
```

The hijacked thread runs the benign MessageBox — again with no remote thread
created.

**The crash lesson.** If your shellcode does **not** restore the thread's original
`CONTEXT` (or cleanly `ExitThread`), the thread resumes from the payload's tail into
garbage when it tries to continue its real work, and the victim crashes. Correct
tradecraft saves the `CONTEXT` before overwriting `Rip` and the payload restores it
(or jumps back to the saved `Rip`); the inert `msgbox` stub here ends with a clean
thread exit so the victim survives. Confirm by watching the victim in Process
Explorer after the box closes: it keeps running with the clean stub, and dies if you
deliberately omit the exit/restore.

**Success:** box pops via the hijacked thread; you can describe the save/restore (or
clean-exit) requirement and demonstrate the crash when it is missing.

---

## Exercise 5 - Process hollowing (RunPE), traced

This is a guided trace (see the Exercise 5 note in `lab/README.md`): you observe the
mechanics on a live suspended `notepad.exe` rather than ship a loader. Compile a
benign payload PE of your own (a console exe that pops a MessageBox and exits, built
with the default relocation table) if you want to attempt the write-back.

Start the host suspended and attach:

```powershell
# from the injector, or a few lines of C:
#   CreateProcessA("C:\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
#                  CREATE_SUSPENDED, NULL, NULL, &si, &pi);
# then observe pi.hProcess / pi.hThread before ResumeThread.
```

The six steps, and what to observe for each:

1. **Create suspended.** `CreateProcess(..., CREATE_SUSPENDED, ...)`. The loader has
   mapped notepad's image and built the PEB but has **not** run the entry point. In
   Process Explorer the process exists, suspended.
2. **Read the image base.** `NtQueryInformationProcess(hProcess,
   ProcessBasicInformation, &pbi, ...)` → `pbi.PebBaseAddress`; then
   `ReadProcessMemory(hProcess, PebBaseAddress + 0x10, &imageBase, 8, ...)` reads the
   PEB `ImageBaseAddress` (offset 0x10 on x64). In WinDbg: `!peb` on the suspended
   process shows the same `ImageBaseAddress`.
3. **Make room.** `NtUnmapViewOfSection(hProcess, imageBase)` frees notepad's mapped
   image (or allocate your PE elsewhere and only patch the entry). Watch the region
   disappear in Process Hacker's memory map.
4. **Write your PE.** `VirtualAllocEx(hProcess, preferredBase, nt->SizeOfImage,
   MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)`; `WriteProcessMemory` the headers
   (`SizeOfHeaders`), then each section at `base + section->VirtualAddress` from
   `buffer + section->PointerToRawData`.
5. **Fix the entry point.** `GetThreadContext(hThread, CONTEXT_FULL)`; set
   `ctx.Rip = base + nt->OptionalHeader.AddressOfEntryPoint`; patch the PEB
   `ImageBaseAddress` to `base`; `SetThreadContext`. Inspect the suspended thread's
   `CONTEXT` (`~0s; r` in WinDbg) to see the entry you are overwriting.
6. **Resume.** `ResumeThread(hThread)`. A process named `notepad.exe` now runs your
   benign PE.

**Relocations (the common gotcha).** If `VirtualAllocEx` at the PE's preferred
`ImageBase` fails (something already occupies it), you must allocate elsewhere and
walk the base-relocation directory (`IMAGE_DIRECTORY_ENTRY_BASERELOC`), adding
`delta = actualBase - preferredBase` to each `IMAGE_REL_BASED_DIR64` entry, before
resuming — otherwise the code references the wrong absolute addresses and crashes.
After `NtUnmapViewOfSection` frees notepad's ASLR'd image, the PE's preferred base is
usually free, so a straightforward hollow often skips this — but a robust loader
handles it.

**Success:** on the live suspended notepad you can show (a) the PEB
`ImageBaseAddress`, (b) the mapped image at that base, and (c) the suspended thread's
`CONTEXT`/entry; you can list the six steps and explain why the on-disk vs in-memory
image mismatch is a reliable **Sysmon EID 25 (ProcessTampering)** detection.

> Why hollowing is fading from real tradecraft: that image mismatch, the
> `CREATE_SUSPENDED` + `NtUnmapViewOfSection` + base-address write sequence, and the
> PEB base pointing at private memory are all strongly signatured now. Reflective
> loading and module stomping produce fewer of these tells — which is why
> `content.md` frames hollowing as the brittle, loud end of the spectrum.

---

## Exercise 6 - Migration of a benign beacon

Build the benign beacon and start two victims:

```
C:\lab> cl /nologo /LD /Zi ..\answers\beacon_dll.c /Fe:beacon.dll
C:\lab> start victim.exe          :: note PID, e.g. A = 6001
C:\lab> start victim.exe          :: note PID, e.g. B = 6002
```

Inject into A, confirm the log grows, then "migrate" into B and kill A:

```
C:\lab> inject.exe dll 6001 C:\lab\beacon.dll
C:\lab> type C:\lab\beacon.log
   10:15:01  alive in host PID 6001
   10:15:02  alive in host PID 6001
C:\lab> inject.exe dll 6002 C:\lab\beacon.dll
C:\lab> taskkill /PID 6001 /F
C:\lab> powershell Get-Content C:\lab\beacon.log -Wait
   10:15:09  alive in host PID 6002        <-- access survived A's death
```

Once A is dead the log keeps growing with **B's PID** — execution persisted across
the death of the original host. That is migration: the same injection primitives,
chosen so the implant outlives a fragile host.

**Target selection (the real lesson).** Before migrating in a live engagement you
would check the candidate's **bitness** (match your payload), **integrity level**
(≤ yours unless you escalated), **lifetime** (long-lived, e.g. `explorer.exe`, not a
transient), and **plausibility** (a host expected to make the network connections
your implant makes, so C2 egress blends in — and *not* a protected process like
`lsass`). Here both targets are benign victims you started, so the only lesson is the
general checklist.

**Success:** `beacon.log` continues with B's PID after A is killed; you can list the
four target-selection properties.

---

## Exercise 7 - Detect what you wrote: static (YARA)

See `detect.yar`. Rule 1 requires `OpenProcess` **plus** two of the heavy-hitter
imports, so a tool that merely calls `OpenProcess` (every task manager) does not
match:

```
yara detect.yar inject.exe                       -> Module04_Injector_Indicators inject.exe
copy C:\Windows\System32\notepad.exe .
yara detect.yar notepad.exe                      -> (no output: no match)
yara detect.yar msgbox.bin                       -> Module04_Shellcode_InMemory msgbox.bin
```

**Why a combination.** `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`,
`SetThreadContext` each appear in legitimate debuggers, profilers, and
anti-cheat/injection-based products. Any one alone false-positives. The *set* that
spells "allocate in another process, write to it, and run it" is the signal — which
is exactly the behaviour the runtime detections in Exercise 8 confirm. The strongest
single import is `CreateRemoteThread` (rare outside injection), but requiring the
combination with `OpenProcess`-for-write removes the benign remainder.

**Success:** matches `inject.exe`, silent on `notepad.exe`; you can explain why the
combination, not any single import, is the discriminator.

---

## Exercise 8 - Detect what you wrote: runtime (Sysmon)

Re-run techniques 1–4 with Sysmon logging (the Vagrant provisioner installs it;
otherwise `Sysmon64 -accepteula -i sysmon.xml`). Query the operational log:

**Remote thread (Exercises 1–2), Sysmon EID 8:**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=8} -MaxEvents 20 |
  Where-Object { $_.Message -match 'inject.exe' } | Format-List TimeCreated, Message
```

Shows `SourceImage=...\inject.exe`, `TargetImage=...\victim.exe`, and the
`StartAddress` — which for the shellcode run lies in a private region, not in any
module.

**Process access / `OpenProcess` (all four), Sysmon EID 10:**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=10} -MaxEvents 40 |
  Where-Object { $_.Message -match 'victim.exe' } | Format-List TimeCreated, Message
```

The `GrantedAccess` mask records the rights (e.g. `0x1F3FFF` for all-access, or the
narrower injection mask). A write-capable access to `victim.exe` from `inject.exe` is
the tell — and it fires even for the APC and hijack runs that emit **no EID 8**.

**DLL load (Exercise 1), Sysmon EID 7:** the unusual `benign.dll` from `C:\lab`
loaded into `victim.exe`. **Process create (spawning notepad), EID 1:** the
parent/child pair. **Hollowing (Exercise 5), EID 25 (ProcessTampering):** image
replacement, on builds that emit it.

**The telemetry that survives "no CreateRemoteThread".** Exercises 3 (APC) and 4
(hijack) never create a remote thread, so EID 8 is silent — but EID 10
`ProcessAccess` still records the write-capable `OpenProcess`/`OpenThread`, and at
the kernel level `PsSetCreateThreadNotifyRoutine` (and EDR `Nt*` hooks on
`NtQueueApcThread` / `NtSetContextThread`) still see the activity. Evading one sensor
rarely evades all of them.

**Mitigations.** Name one per technique: **ACG** blocks the RWX/RX allocation
(techniques 2–4 and hollowing); **CIG/BlockDLL** blocks loading the unsigned
`benign.dll` (technique 1); **CFG/CET** constrain the hijacked indirect
control-flow (technique 4); **DEP + ASLR** force the signature-rich resolver and the
`VirtualProtect` event that EDR watches.

**Success:** you produce EID 8/10/7 (and 1/25 where relevant) records and map each to
an API call; you can name a technique with no EID 8 that still leaves telemetry, and
a mitigation per technique.

---

## Teardown

Close all MessageBox/notepad windows, `Ctrl-C` the victims, `del C:\lab\msgbox.bin
C:\lab\beacon.log C:\lab\*.obj`, `Sysmon64 -u` if you only installed it for this
module, and restore the VM snapshot (or `vagrant destroy -f`). Nothing left the VM.

---

## Self-check quiz

1. Name the four injection primitives and the single Win32 call that implements
   each in the classic chain. Which of the four differs most between techniques?
2. Exactly which `OpenProcess` access rights does `VirtualAllocEx` +
   `WriteProcessMemory` + `CreateRemoteThread` require, and what error do you get if
   each is missing?
3. Why is the address you get from
   `GetProcAddress(GetModuleHandle("kernel32"),"LoadLibraryA")` valid as a
   `CreateRemoteThread` start routine *in a different process*?
4. Contrast RWX and W^X allocation for shellcode injection. What does a memory
   scanner see in each case, and why is even W^X not invisible?
5. What must be true of a target thread for `QueueUserAPC` to actually run your
   payload? Describe the early-bird pattern and why it reliably satisfies that
   condition.
6. Thread hijacking redirects a thread's `Rip` and resumes it. Why does the victim
   often crash afterward, and what are the two correct fixes?
7. List the six process-hollowing steps in order. Which step requires base
   relocations, and when do you get to skip it?
8. Define "migration" in terms of injection. Name the four properties you check when
   selecting a process to migrate into, and why each matters.
9. Give two Sysmon event IDs that catch classic DLL/shellcode injection and one that
   is specific to process hollowing. Which technique in this lab produces **no**
   `CreateRemoteThread` (EID 8) event, and what still detects it?
10. For each of (a) making injected memory executable, (b) loading an unsigned
    attacker DLL, (c) a hijacked indirect call, name one Windows exploit-mitigation
    that raises the cost.

### Answers

1. **Obtain a handle** (`OpenProcess`/`CreateProcess`), **allocate** in the target
   (`VirtualAllocEx`), **write** the payload (`WriteProcessMemory`), **execute** it
   (`CreateRemoteThread`, or `QueueUserAPC`, `SetThreadContext`+`ResumeThread`,
   `NtCreateThreadEx`). The **execute** step differs most between techniques; the
   other three are nearly constant.
2. `PROCESS_VM_OPERATION` (else `VirtualAllocEx`/`VirtualProtectEx` fail with
   `ERROR_ACCESS_DENIED`, 5), `PROCESS_VM_WRITE` (else `WriteProcessMemory` fails,
   5), `PROCESS_CREATE_THREAD` (else `CreateRemoteThread` fails, 5), plus
   `PROCESS_QUERY_INFORMATION`. You also cannot open a higher-integrity/`SYSTEM`
   target for write without `SeDebugPrivilege` and adequate integrity.
3. `kernel32.dll` is mapped at the same base in every process of the session (ASLR
   randomises per boot, not per process), so `LoadLibraryA`'s address in your process
   equals its address in the target; the remote thread can call it directly, with the
   remotely-written path string as its one argument.
4. RWX = one `PAGE_EXECUTE_READWRITE` allocation you write and run — a memory scanner
   sees a *private* region that is simultaneously writable and executable, the top
   indicator. W^X = allocate `PAGE_READWRITE`, write, `VirtualProtectEx` to
   `PAGE_EXECUTE_READ`; no RWX region exists. It is still **unbacked executable
   memory** (executable pages with no image file behind them), which scanners also
   flag — quieter, not invisible.
5. The thread must enter an **alertable wait** (`SleepEx`/`WaitFor*Ex`/
   `MsgWaitForMultipleObjectsEx` with `bAlertable=TRUE`) for the kernel to dispatch
   the queued APC. Early-bird: `CreateProcess(CREATE_SUSPENDED)`, queue the APC on the
   primary thread, `ResumeThread`; the initial thread hits an alertable wait inside
   `ntdll` during load, so the APC fires reliably (and before user-mode EDR hooks are
   fully in place).
6. You overwrote a live thread's `Rip`; when your payload ends, the thread resumes
   from wherever it lands instead of its original work, so it faults. Fixes: (a) save
   the original `CONTEXT` before `SetThreadContext` and have the payload restore it
   (jump back to the saved `Rip`); or (b) have the payload cleanly `ExitThread` so the
   thread terminates rather than returning into garbage.
7. (1) `CreateProcess(CREATE_SUSPENDED)`; (2) read the child PEB's `ImageBaseAddress`
   (via `NtQueryInformationProcess`); (3) `NtUnmapViewOfSection` the original image
   (or allocate elsewhere); (4) `VirtualAllocEx` + `WriteProcessMemory` headers and
   sections; (5) set the suspended thread's `Rip` to `base+AddressOfEntryPoint` and
   patch the PEB base; (6) `ResumeThread`. Step 4/5 needs **base relocations** if you
   could not allocate at the PE's preferred `ImageBase`; you skip it when the
   preferred base is free (common after unmapping the host's ASLR'd image).
8. Migration is **injection chosen for lifetime and plausibility**: inject into a
   second process and hand off so the original host can die without losing access.
   Check **bitness** (must match the payload), **integrity** (≤ yours), **lifetime**
   (long-lived host), and **plausibility** (expected to make your network
   connections; not a protected process) — each governs whether the injection
   succeeds and whether it blends in.
9. DLL/shellcode: **EID 8 (CreateRemoteThread)** and **EID 10 (ProcessAccess, the
   write-capable `OpenProcess`)**; also **EID 7 (ImageLoad)** for DLL injection.
   Hollowing-specific: **EID 25 (ProcessTampering)**. **APC injection** (and thread
   hijacking) produce no EID 8; EID 10 `ProcessAccess`, the kernel
   `PsSetCreateThreadNotifyRoutine` callback, and EDR `Nt*` hooks
   (`NtQueueApcThread`/`NtSetContextThread`) still detect them.
10. (a) **ACG (Arbitrary Code Guard)** forbids creating/modifying executable memory
    in a protected process (DEP also forces a `VirtualProtect` tell); (b) **CIG (Code
    Integrity Guard)** / **BlockDLL** blocks loading unsigned non-Microsoft DLLs;
    (c) **CFG (Control Flow Guard)** validates indirect call targets and **CET shadow
    stacks** catch return-address tampering.
