# Process Injection and Migration

> PEN-300 · Module 04 · Level 300 (OSEP)
>
> Scope: by now you can get code running on a victim through client-side vectors
> (Modules 02–03) and you understand the Windows process/memory model from Module 01.
> That initial foothold almost always runs inside a short-lived, suspicious host:
> a Word macro's spawned process, a `wscript.exe` running your JScript, a staged
> loader. The moment that host closes, or an analyst kills it, your access is gone —
> and the process itself (`winword.exe` spawning `powershell.exe`) is exactly what
> an EDR flags. **Process injection** moves your code *into another process's address
> space* so it runs under that process's identity and lifetime; **process migration**
> is the operational use of injection to relocate your implant out of a fragile or
> noisy host into a stable, plausible one. This module opens the Win32 machinery:
> how `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread`
> actually works, why each call is necessary, and the four or five canonical
> variations (DLL injection, shellcode injection, APC injection, thread hijacking,
> process hollowing, reflective loading). Every demonstrator is **benign and local**:
> you inject a payload *you wrote* that pops a `MessageBox` or spawns `notepad.exe`
> into a *victim process you started*, all inside a VM you own — never real malware,
> never another person's machine. The back half of the module is the mirror image:
> how defenders turn each of those API chains into a detection.

This module assumes the course prerequisites plus Module 01 (Windows memory, virtual
address spaces, the PEB/TEB, handles and access rights) and comfort reading C and the
Win32 API. C# is a plus — the same calls exist via P/Invoke and the ideas transfer
directly — but the walkthroughs are in C against `kernel32`/`ntdll` so the API
contract is explicit. The target architecture is **64-bit** (the realistic OSEP
case); 32-bit and WOW64 differences are called out where they bite.

## Learning objectives

By the end of this module you can:

1. Explain **why** code injected into a remote process needs a specific sequence of
   Win32 calls — a handle with the right access rights, a remote allocation, a remote
   write, and a remote thread — and state what each of `OpenProcess`,
   `VirtualAllocEx`, `WriteProcessMemory`, and `CreateRemoteThread` contributes,
   including the access-right masks and page protections involved.
2. Implement and contrast **classic DLL injection** (remote `LoadLibraryA`) and
   **remote shellcode injection** (write bytes, run them), articulating the on-disk
   vs. in-memory trade-off and why the former is louder but simpler.
3. Implement **APC injection** (`QueueUserAPC` / the early-bird pattern into a
   suspended process) and **thread hijacking** (`SetThreadContext`), explaining the
   alertable-wait requirement and why these avoid `CreateRemoteThread`.
4. Implement **process hollowing** (RunPE): create a process suspended, unmap or
   over-map its image, write a new PE, fix the entry point in the thread context, and
   resume — citing every structure used (`PROCESS_INFORMATION`, `CONTEXT`, the PE
   headers, `ImageBaseAddress` in the PEB).
5. Describe **reflective DLL loading** — a payload that maps, relocates, and resolves
   imports for *itself* with no `LoadLibrary` and no disk file — and say why it is the
   stealth end-state of everything above.
6. Define **migration** operationally: choose a sound target process, inject, and
   hand off execution so the original host can die without losing access — and
   enumerate the ways this goes wrong (integrity level, bitness, session, protected
   processes).
7. **Detect and mitigate** every technique above: the Sysmon event IDs, EDR
   user-mode hooks, kernel callbacks (`PsSetCreateThreadNotifyRoutine`), memory-scan
   indicators (private RWX, unbacked executable regions), and the platform
   mitigations (CFG, ACG/CIG, DEP, CET, BlockDLL / `PROCESS_CREATION_MITIGATION`)
   that raise the cost of each.

## Background

### What "injection" has to accomplish

Each Windows process has its own private virtual address space. Code in process A
cannot simply write into process B's memory or call B's functions — the MMU and the
kernel enforce the boundary. To make B run your code you therefore have to ask the
kernel, through documented APIs, to reach across that boundary on your behalf. Every
injection technique is some arrangement of four primitives:

| Primitive | Who does it | API | What it gives you |
|-----------|-------------|-----|-------------------|
| **Obtain a handle** to the target with sufficient rights | you (in A) | `OpenProcess` / `CreateProcess` | a kernel handle the next calls operate through |
| **Allocate** executable or writable memory in B | kernel, on your request | `VirtualAllocEx` | an address in B's space you control |
| **Write** your bytes (a DLL path, shellcode, or a whole PE) into B | kernel | `WriteProcessMemory` | your payload is now present in B |
| **Execute** them under B's identity | kernel/scheduler | `CreateRemoteThread`, `QueueUserAPC`, `SetThreadContext`+`ResumeThread`, `NtCreateThreadEx` | a thread in B runs your code |

Techniques differ almost entirely in the **execute** step and in *what* gets written.
Understanding the four primitives means you can read, write, and detect any of the
dozens of named variants, because they are permutations of this table.

### Access rights: the handle is the gate

`OpenProcess(dwDesiredAccess, FALSE, pid)` returns `NULL` unless your token permits
the requested access to that target. The combination injection needs is:

```
PROCESS_CREATE_THREAD   | PROCESS_QUERY_INFORMATION |
PROCESS_VM_OPERATION    | PROCESS_VM_WRITE          | PROCESS_VM_READ
```

or simply `PROCESS_ALL_ACCESS` (louder, and a detection cue in itself). You can only
open a process at your **integrity level or below** and generally in your **session**
unless you hold `SeDebugPrivilege` (which administrators can enable and which is
itself audited). This is the first place migration fails: a medium-integrity foothold
cannot `OpenProcess` a high-integrity or `SYSTEM` process with write access until you
have escalated. Bitness matters too — a 32-bit (WOW64) process injecting into a
64-bit process (and vice versa) needs the right `LoadLibrary`/thread-start addresses
and is a common source of silent failure.

### Page protections and the W^X tension

`VirtualAllocEx` takes a protection constant. The lazy choice is
`PAGE_EXECUTE_READWRITE` (RWX): one allocation you can write to *and* execute. It is
also the single loudest memory indicator in existence — legitimate code almost never
needs simultaneously writable and executable pages (JIT engines are the notable, and
enumerable, exception). The quieter pattern is **W^X**: allocate `PAGE_READWRITE`,
`WriteProcessMemory` the payload, then `VirtualProtectEx` to `PAGE_EXECUTE_READ`
before running it. You will do both and measure the difference a memory scanner sees.

### The road map

```
   foothold runs in a fragile/noisy host (winword child, wscript, your stager)
        |
   pick a target process B  ---- right bitness, integrity <= yours, plausible, long-lived
        |
   OpenProcess(B, rights)    ---- the handle is the capability
        |
   put the payload in B      ---- VirtualAllocEx + WriteProcessMemory
        |                          (payload = a DLL path, raw shellcode, or a whole PE)
   make B run it             ---- CreateRemoteThread | QueueUserAPC | SetThreadContext
        |
   (migration) hand off, let the original host die, keep access in B
```

### A note on "migration"

Meterpreter popularised the word: `migrate <pid>` injects the implant's reflective
DLL into another process and resumes the session there, so you can kill the exploited
service or let a document viewer close without losing your shell. Operationally,
migration is nothing more than *injection chosen for lifetime and plausibility*. The
hard parts are not the API calls (they are the ones below) but the **target
selection**: a process that is long-lived, expected to make the network connections
your implant makes (so your C2 egress blends in), at an integrity level you can reach,
of the right bitness, and not a protected process. Picking `lsass.exe` is
technically possible with the right privileges and spectacularly loud; picking a
user's `explorer.exe` or a spawned `notepad.exe` is quieter. This module injects into
a **benign victim process you start yourself**, so the only lesson about target
selection is the safe, general one above.

### Keeping the payload inert

The demonstrators throughout are deliberately harmless and local:

- **`MessageBoxA` shellcode / DLL** — the canonical proof. If the box pops *in the
  victim's session with the victim's PID in the title*, the whole write-and-execute
  chain worked and you can see which process owns it.
- **Spawning `notepad.exe`** — proves a full `WinExec`/`CreateProcess` chain and gives
  you a child process with a visible, checkable parent for the detection exercises.

Turning any of these into a reverse shell, a C2 stager, or an evasion loader is a
mechanical substitution of the payload bytes — and squarely out of scope. The skills
that matter for the OSEP (the API contracts, the W^X discipline, the hollowing
mechanics, the detection surface) are all exercised by the inert variants.

## Technique walkthroughs

Full compilable sources are in the lab (`inject_skeleton.c`, `victim.c`,
`benign_dll.c`, `msgbox_x64.asm`) and the worked answers (`inject.c`, `hollow.c`).
The snippets below are the load-bearing parts.

### 1. Classic DLL injection (remote `LoadLibraryA`)

**What.** Make the target load a DLL *from disk* by running `LoadLibraryA("C:\\path\\
benign.dll")` on a thread inside it. The DLL's `DllMain` then runs under the target.
**Why it works.** `LoadLibraryA` lives in `kernel32.dll`, which is mapped at the
**same base in every process in a session** (ASLR randomises per-boot, not
per-process), so the address you resolve locally with
`GetProcAddress(GetModuleHandle("kernel32"),"LoadLibraryA")` is valid *in the target*
too. `CreateRemoteThread` can therefore use it directly as the thread start routine,
with your remotely-written path string as its single argument.

```c
HANDLE h = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                       PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid);

LPVOID remote = VirtualAllocEx(h, NULL, strlen(dllPath) + 1,
                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
WriteProcessMemory(h, remote, dllPath, strlen(dllPath) + 1, NULL);

LPTHREAD_START_ROUTINE pLoadLib =
    (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                           "LoadLibraryA");

HANDLE t = CreateRemoteThread(h, NULL, 0, pLoadLib, remote, 0, NULL);
WaitForSingleObject(t, INFINITE);     // DllMain has run by now
```

**Expected result.** The victim pops the benign `MessageBox` from `DllMain`
(`DLL_PROCESS_ATTACH`); its title shows the victim's PID. `LoadLibraryA`'s return
value (the module base in the target) is the remote thread's exit code
(`GetExitCodeThread`) — on 64-bit it is truncated to 32 bits, a classic gotcha.

**Trade-off.** Simple and reliable, but the DLL must exist **on disk** (an artifact a
defender can find and hash) and the load is visible as a normal `LoadImage`/Sysmon
EID 7 event with an unusual DLL path. This is the loudest technique and the baseline
everything else improves on.

### 2. Remote shellcode injection (write bytes, run them)

**What.** Instead of a DLL path, write **position-independent shellcode** into the
target and start a thread on it directly — nothing touches disk.
**Why it works.** Once the bytes are in executable memory, the shellcode's own PEB
walk + export-parse (the Module-01/OSED machinery) resolves the APIs it needs; the
remote thread's start address is simply the allocation.

```c
LPVOID remote = VirtualAllocEx(h, NULL, scLen, MEM_COMMIT | MEM_RESERVE,
                               PAGE_READWRITE);                 // W^X: RW first
WriteProcessMemory(h, remote, shellcode, scLen, NULL);
DWORD old;
VirtualProtectEx(h, remote, scLen, PAGE_EXECUTE_READ, &old);    // then RX, not RWX
CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)remote, NULL, 0, NULL);
```

**Expected result.** The benign `MessageBoxA` shellcode (`msgbox_x64.asm`, which you
assemble) pops inside the victim. Compare a run that used `PAGE_EXECUTE_READWRITE`
in one step against this W^X version with a memory scanner (`pe-sieve`/Moneta-style)
in the lab — the RWX region is flagged immediately; the RX-but-unbacked region is
subtler but still catchable.

**Why prefer it.** No disk artifact and no `LoadImage` event. The cost is that the
payload must be true PIC shellcode, and the private executable allocation and the
`CreateRemoteThread` into non-image memory are strong behavioural tells.

### 3. APC injection (`QueueUserAPC`, early-bird)

**What.** Queue your payload as an **Asynchronous Procedure Call** on an existing
thread instead of creating a new one. The APC runs when that thread next enters an
**alertable wait** (`SleepEx`, `WaitForSingleObjectEx`, `MsgWaitForMultipleObjectsEx`
with `bAlertable = TRUE`).
**Why it works.** The kernel maintains a per-thread APC queue; `QueueUserAPC(pfn,
hThread, arg)` appends `pfn` (here, your shellcode address or `LoadLibraryA`) and the
scheduler dispatches it at the next alertable point. No `CreateRemoteThread` is
called, so detections keyed only on remote thread creation miss it.

```c
LPVOID remote = /* VirtualAllocEx + WriteProcessMemory + VirtualProtectEx, as above */;
// Enumerate the target's threads (Toolhelp) and queue the APC on each, or on the
// one thread of a process you created suspended:
QueueUserAPC((PAPCFUNC)remote, hThread, (ULONG_PTR)remote);
```

**Early-bird variant.** Create a process **suspended**
(`CreateProcess(..., CREATE_SUSPENDED, ...)`), queue the APC on its single primary
thread, then `ResumeThread`. The APC fires during the process's early initialisation
(inside `ntdll` before the entry point), which is both reliable (the initial thread
*will* hit an alertable wait during load) and evasive (user-mode EDR hooks may not be
installed yet). This is the cleanest APC pattern and the one the lab uses with the
benign victim.

**Expected result.** The payload runs when the alertable wait is reached — in the
lab, `victim.exe --alertable` enters `SleepEx(..., TRUE)` so the queued `MessageBoxA`
fires. **Pitfall:** `QueueUserAPC` into a thread that never alerts does nothing — the
single most common "it didn't work" cause.

### 4. Thread hijacking (`SetThreadContext`)

**What.** Suspend an existing thread in the target, rewrite its register context so
`RIP` points at your payload, and resume it — the thread "returns" into your code.
**Why it works.** `GetThreadContext`/`SetThreadContext` expose the saved register
file of a suspended thread. Set `RIP` (x64) / `EIP` (x86) to your allocation (and
preserve or stage the original so you can resume the legitimate code), and the next
scheduling quantum runs your bytes on an existing, legitimate thread — again with no
new thread object.

```c
SuspendThread(hThread);
CONTEXT ctx = { .ContextFlags = CONTEXT_CONTROL };
GetThreadContext(hThread, &ctx);
ctx.Rip = (DWORD64)remote;          // redirect into the payload
SetThreadContext(hThread, &ctx);
ResumeThread(hThread);
```

**Expected result.** The hijacked thread runs the payload. **Pitfall:** you clobbered
a live thread — unless the payload saves and restores the original `CONTEXT` (or the
shellcode cleanly exits the thread), the target crashes when the thread tries to
continue its real work. The lab hijacks a thread in a victim you started so a crash is
harmless, and shows the save/restore done correctly.

### 5. Process hollowing (RunPE)

**What.** Start a legitimate process **suspended**, replace its in-memory image with
a *different* PE, fix up the entry point, and resume. The process on the task list is
`svchost.exe` (or your chosen host) but the code running is yours.
**Why it works.** When you `CreateProcess(..., CREATE_SUSPENDED, ...)`, the loader has
mapped the host image and set up the PEB but **not run the entry point**. You can:

1. Read the child's PEB to find its `ImageBaseAddress` (`GetThreadContext` → `Rdx`
   points near the PEB on x64, or read `PROCESS_BASIC_INFORMATION` via
   `NtQueryInformationProcess`).
2. Unmap the original image (`NtUnmapViewOfSection`/`ZwUnmapViewOfSection`) **or**
   allocate your payload elsewhere and only patch the entry.
3. `VirtualAllocEx` at your PE's preferred `ImageBase` (size = `SizeOfImage`),
   `PAGE_EXECUTE_READWRITE` for simplicity in the lab.
4. `WriteProcessMemory` the PE headers, then each section at its RVA.
5. Apply base relocations if you could not allocate at the preferred base.
6. Set the suspended thread's `RIP`/`Eax` to your PE's `AddressOfEntryPoint + base`
   and patch the PEB's `ImageBaseAddress` to your base.
7. `ResumeThread`.

```c
CreateProcessA("C:\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
               CREATE_SUSPENDED, NULL, NULL, &si, &pi);
// ... read PEB base, NtUnmapViewOfSection(pi.hProcess, baseAddr) ...
LPVOID base = VirtualAllocEx(pi.hProcess, preferredBase, sizeOfImage,
                             MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
WriteProcessMemory(pi.hProcess, base, image, sizeOfHeaders, NULL);
// ... write each section at base+VirtualAddress ...
ctx.Rcx = (DWORD64)base + entryRVA;     // x64: initial RIP delivered via Rcx shim / set Rip
SetThreadContext(pi.hThread, &ctx);
ResumeThread(pi.hThread);
```

**Expected result.** A process named `notepad.exe` in Task Manager runs *your* benign
PE (one that pops a `MessageBox` and exits). The lab payload is a tiny self-contained
PE you compile; nothing malicious is hollowed in. **Pitfalls:** relocations (if the
host occupies your preferred base), getting `SizeOfImage`/section alignment wrong, and
x64 vs x86 `CONTEXT` fields. Hollowing is powerful but **brittle and increasingly
signatured** — the mismatch between the on-disk image and the in-memory image is a
reliable detection, which is why reflective loading and module stomping have largely
replaced it in modern tradecraft.

### 6. Reflective DLL loading (overview)

**What.** A DLL that contains its *own* minimal PE loader. You inject the raw DLL
bytes as shellcode (technique 2) and start a thread on an exported `ReflectiveLoader`
stub; that stub maps the DLL's sections into memory, applies relocations, resolves
imports by walking the export tables of `kernel32`/`ntdll` (the PEB walk again), and
finally calls the real `DllMain` — all **without `LoadLibrary` and without a file on
disk**.
**Why it is the end-state.** It combines "no disk artifact" (technique 2) with "a
fully-functional DLL with imports and a `DllMain`" (technique 1) and avoids the
`LoadImage`/module-list entry that both the loader and `LoadLibrary` create — the
loaded module is **unbacked** and not in the PEB's module list. This is the mechanism
behind Meterpreter's `migrate` and most modern loaders.

This module treats reflective loading at the *conceptual* level: you will read a
public reflective-loader implementation and map its steps onto techniques 1–2, and the
detection section covers the unbacked-module indicator it produces. Writing a full
reflective loader is a Module-05/06 (AV-evasion) and custom-tooling exercise; the
inert lab proves the primitives it is built from.

### 7. Migration, end to end

Chaining the above into migration: from your foothold, (a) enumerate candidate
processes (Toolhelp `CreateToolhelp32Snapshot`), (b) filter by bitness, integrity and
plausibility, (c) inject (shellcode via W^X + `CreateRemoteThread`, or APC early-bird
into a freshly spawned host), (d) have the injected payload re-establish whatever your
implant needs, and (e) let the original host exit. In the lab you "migrate" a benign
beacon — a loop that writes a timestamped line to `C:\lab\beacon.log` — from one
victim process into a second one, then kill the first and confirm the log keeps
growing from the new PID.

## Tools reference

| Tool | Role | Key usage |
|------|------|-----------|
| `cl.exe` (VS 2022 Build Tools, x64) | Build the injectors, victim, DLL, hollow payload | `cl /nologo /Zi inject.c` (from an **x64** Native Tools prompt) |
| `nasm` | Assemble the benign `MessageBoxA` shellcode | `nasm -f win64 msgbox_x64.asm -o msgbox.obj` or `-f bin` for raw bytes |
| `extract.py` (lab) | Bad-char check + byte dump of the shellcode | `python extract.py msgbox.bin` |
| Process Hacker / Process Explorer | Inspect handles, threads, memory regions, module lists | find private RWX/unbacked regions; watch the remote thread appear |
| WinDbg (x64) | Observe the remote write and thread live | attach to the victim; `bp kernel32!CreateRemoteThread`; `!address` the allocation |
| Sysmon + `Get-WinEvent` | Capture the telemetry each technique emits | EIDs 1, 7, 8, 10, 25 — the detection exercises |
| YARA | Static detection of the injector / shellcode patterns | `yara detect.yar inject.exe` |
| `pe-sieve` / Moneta (reference) | Scan a live process for injected/unbacked code | point at the victim after injecting; compare RWX vs. W^X |
| `CreateToolhelp32Snapshot` (API) | Enumerate processes/threads/modules for target selection | `TH32CS_SNAPPROCESS` / `...SNAPTHREAD` |
| `msfvenom` (reference only) | Compare your benign shellcode to a generated one | `msfvenom -p windows/x64/messagebox TEXT=hi -f c` — read it, don't ship it |

## Common pitfalls

- **Wrong access rights on `OpenProcess`.** Missing `PROCESS_VM_OPERATION` makes
  `VirtualAllocEx`/`VirtualProtectEx` fail with `ERROR_ACCESS_DENIED`; missing
  `PROCESS_CREATE_THREAD` makes `CreateRemoteThread` fail. Always check
  `GetLastError()` on each call — silent `NULL` returns are the norm.
- **Bitness mismatch.** A 32-bit injector cannot (easily) start a 64-bit thread in a
  64-bit target, and the `LoadLibraryA` address differs. Build the injector for the
  **same architecture as the target**; for cross-bitness you need WOW64-aware tricks.
- **Integrity / privilege.** You cannot write into a higher-integrity or `SYSTEM`
  process without `SeDebugPrivilege` (enable it explicitly with
  `AdjustTokenPrivileges`) and sufficient integrity. "Works as admin, fails as user"
  is almost always this.
- **RWX everywhere.** `PAGE_EXECUTE_READWRITE` in one allocation is the loudest
  memory signature there is. Use W^X (RW → write → RX) unless you have a reason not
  to, and know that even RX-but-unbacked is detectable.
- **64-bit `CreateRemoteThread` exit code truncation.** `GetExitCodeThread` returns a
  `DWORD`; `LoadLibraryA`'s 64-bit return is truncated. Don't use it as the module
  base — read the module list instead.
- **APC into a non-alertable thread.** `QueueUserAPC` silently does nothing until the
  thread hits an alertable wait. Use the early-bird (suspended process) pattern or
  pick a thread you know alerts (GUI message loops do).
- **Thread hijacking without restore.** Redirecting `RIP` and not restoring the
  original context crashes the target when the thread resumes its real work. Save the
  `CONTEXT`, run, restore — or exit the thread cleanly.
- **Hollowing base-address assumptions.** If the host image already occupies your
  PE's preferred `ImageBase`, you must apply base relocations after writing the
  sections, or the code references the wrong addresses and crashes.
- **Forgetting `FlushInstructionCache`.** After writing code into another process,
  call `FlushInstructionCache(h, addr, size)` before executing — stale I-cache on
  some CPUs otherwise runs old bytes.
- **Testing against system processes.** Don't. Inject only into the benign victim you
  started; a bad hollow or hijack of `explorer.exe`/`lsass.exe` destabilises the box
  and is exactly the noisy behaviour you're learning to detect, not produce.

## Detection and mitigation

This is the module's centre of gravity: the same API chains that make injection work
are what defenders key on. Study both sides.

### Behavioural / telemetry signatures (Sysmon and EDR)

- **The classic injection chain.** `OpenProcess` (with VM/thread rights) →
  `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread` is the textbook
  pattern. **Sysmon Event ID 8 (`CreateRemoteThread`)** fires on the remote thread,
  recording source and target process and the start address; **Event ID 10
  (`ProcessAccess`)** records the `OpenProcess` with its granted-access mask (a mask
  containing `PROCESS_VM_WRITE`/`PROCESS_CREATE_THREAD` from an unusual source is the
  signal). EDRs hook `ntdll!NtWriteVirtualMemory`, `NtAllocateVirtualMemory`,
  `NtCreateThreadEx`, `NtQueueApcThread`, and `NtMapViewOfSection` in user mode and
  correlate the sequence.
- **Kernel thread-creation callbacks.** `CreateRemoteThread` ultimately calls
  `NtCreateThreadEx`; the kernel's `PsSetCreateThreadNotifyRoutine` callback lets EDR
  see *every* thread creation with its start address, catching remote threads whose
  start address lies in private/unbacked memory — regardless of user-mode hook
  evasion.
- **APC and hijacking tells.** APC injection shows as `NtQueueApcThread` to a thread
  in another process (some EDR surfaces it; **Sysmon EID 25** covers process
  tampering/hollowing on newer builds). Thread hijacking shows as
  `SuspendThread` + `SetThreadContext` + `ResumeThread` against a remote thread — an
  uncommon sequence outside debuggers.
- **Process hollowing / image tampering.** The in-memory image not matching the
  on-disk file, a `CREATE_SUSPENDED` child followed by `NtUnmapViewOfSection` and a
  write at the image base, and the PEB `ImageBaseAddress` pointing at private memory
  are all detectable. **Sysmon EID 25 (ProcessTampering)** specifically flags image
  replacement/hollowing; EDRs compare mapped image to disk.
- **Anomalous process ancestry & module loads.** DLL injection emits **Sysmon EID 7
  (ImageLoad)** for the unusual DLL (bad path, unsigned, loaded into an odd host).
  Spawning `notepad.exe`/`cmd.exe` from an unexpected parent is **EID 1
  (ProcessCreate)** with a suspicious parent/child pair — which is why even the inert
  demos light up a monitored host.

### Memory-scan / static signatures

- **Private RWX regions.** `MEM_PRIVATE` pages with `PAGE_EXECUTE_READWRITE` are the
  top memory indicator; scanners (`pe-sieve`, Moneta, EDR periodic scans) enumerate
  them. W^X (RX) is quieter but still **unbacked executable memory** — executable
  pages not backed by an image file on disk — which is itself a high-fidelity flag,
  and the core indicator reflective loading produces.
- **Shellcode atoms in the payload.** The injected bytes carry the Module-01/OSED
  signatures: the `fs:[0x30]`/`gs:[0x60]` PEB-walk, the `ror`-based API-hash loop,
  stack-built API strings. YARA rules combine these (any one alone false-positives).
- **Injector static features.** An unsigned PE importing the exact quartet
  `VirtualAllocEx`/`WriteProcessMemory`/`CreateRemoteThread`/`OpenProcess` (or the
  `Nt*` equivalents) with a benign-looking surface is a reasonable static heuristic
  for a stage-0 injector.

### Platform mitigations that raise the cost

- **DEP (NX)** forbids executing data pages, forcing an RWX page or a
  `VirtualProtect`/`VirtualProtectEx` to RX — which is exactly the memory event EDR
  watches for.
- **ASLR** randomises module bases per boot; it is *why* shellcode must resolve APIs
  at runtime, keeping the signature-rich resolver in the payload. (Note the per-boot,
  per-session sharing of `kernel32`'s base is what makes remote `LoadLibraryA`
  injection work.)
- **CFG (Control Flow Guard)** validates indirect call targets, breaking some
  hijack-to-shellcode transitions where the redirected call target is not a valid CFG
  function.
- **CET shadow stacks** (hardware-enforced stack protection) detect the return-address
  tampering some hijacking/ROP stages rely on.
- **ACG (Arbitrary Code Guard)** forbids allocating or modifying executable memory in
  a protected process — directly blocking the RWX/RX allocation injection needs — and
  **CIG (Code Integrity Guard)** blocks loading unsigned DLLs, defeating the disk-DLL
  of technique 1. Both ship as per-process **Exploit Protection** opt-ins.
- **`PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES` ("BlockDLL")**
  and protected-process light (PPL) harden high-value hosts (`lsass.exe`) against
  injection outright — one reason modern tradecraft migrates to *user* processes, not
  system ones.

### Remediation workflow

For defenders: alert on the `OpenProcess`(VM/thread rights)→`VirtualAllocEx`→
`WriteProcessMemory`→remote-execute sequence (correlate Sysmon EIDs 10, 8, 25 and the
EDR `Nt*` hooks), on remote threads whose start address is in unbacked memory
(`PsSetCreateThreadNotifyRoutine`), and on private RWX / unbacked executable regions
found by periodic memory scans; enable Sysmon EIDs 1/7/8/10/25 to the SIEM; turn on
DEP + ASLR force-on, CFG, CET, and ACG/CIG via Exploit Protection for high-value
processes; protect `lsass` with PPL and run-asPPL/BlockDLL. For developers: compile
with `/DYNAMICBASE /GUARD:CF /CETCOMPAT`, never need RWX, and treat any
`WriteProcessMemory` into another process as a red flag outside debuggers.

## Key takeaways

1. Every injection technique is a permutation of four primitives — **handle, allocate,
   write, execute** — differing almost only in the *execute* step and in *what* is
   written. Learn the four and you can read, build, and detect any named variant.
2. The **handle is the capability**: the right `OpenProcess` access mask, at an
   integrity level and bitness you can reach, is the precondition for everything.
   Most "it failed" cases are rights, integrity, or bitness.
3. **DLL injection** (remote `LoadLibraryA`) is simplest but leaves a disk file and a
   module-load event; **shellcode injection** removes the disk artifact; **APC** and
   **thread hijacking** avoid `CreateRemoteThread`; **hollowing** and **reflective
   loading** disguise *what* is running and where it is backed.
4. **W^X beats RWX**: allocate RW, write, then flip to RX. RWX private memory is the
   single loudest indicator; even RX-but-unbacked is detectable.
5. **Migration is injection chosen for lifetime and plausibility** — the hard part is
   target selection (long-lived, right bitness/integrity, blends with your egress),
   not the API calls.
6. Keep demonstrators **inert and local** (MessageBox / notepad into a victim you
   started). The transferable OSEP skills are the API contracts and the W^X and
   context-restore discipline, not the payload.
7. Every offensive step maps to a defensive one: Sysmon EIDs 8/10/25, kernel
   thread-creation callbacks, unbacked-memory scans, and CFG/CET/ACG/CIG each counter
   a specific primitive.

## Further reading

- Microsoft Learn — API reference: `OpenProcess`, `VirtualAllocEx`,
  `WriteProcessMemory`, `VirtualProtectEx`, `CreateRemoteThread`, `QueueUserAPC`,
  `GetThreadContext`/`SetThreadContext`, `CreateProcess` (`CREATE_SUSPENDED`),
  `NtQueryInformationProcess`, `NtUnmapViewOfSection`.
- Microsoft Learn — *Process Environment Block (PEB)*, *PE Format*
  (`IMAGE_NT_HEADERS`, `IMAGE_SECTION_HEADER`, base relocations), and *Exploit
  protection reference* (DEP, ASLR, CFG, CET, ACG/CIG).
- Microsoft Sysmon documentation — Event IDs 1 (ProcessCreate), 7 (ImageLoad),
  8 (CreateRemoteThread), 10 (ProcessAccess), 25 (ProcessTampering).
- Stephen Fewer, *Reflective DLL Injection* (public reference implementation) — the
  canonical reflective loader.
- Hexacorn / Elastic / Red Canary public write-ups on process-injection detection and
  the "unbacked executable memory" indicator (`pe-sieve`, Moneta tooling).
- MITRE ATT&CK: **T1055** *Process Injection* and its sub-techniques — T1055.001
  (DLL Injection), T1055.002 (PE Injection), T1055.003 (Thread Execution Hijacking),
  T1055.004 (APC), T1055.012 (Process Hollowing); **T1620** *Reflective Code Loading*;
  **T1106** *Native API*.
