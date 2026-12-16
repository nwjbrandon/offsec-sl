# Lab: Process Injection and Migration

> PEN-300 · Module 04 · Level 300
>
> You will build a small injector in C and use it to run **benign, inert**
> payloads inside a **victim process you start yourself** — a `MessageBox` from a
> DLL, a `MessageBox` from shellcode, the same via an APC and via thread
> hijacking, then a process-hollowing demo and a tiny "migration" of a benign
> beacon between two victims. The final two exercises flip to defence: you detect
> the very techniques you wrote. Everything is local to a VM you own; no payload
> here is a shell, a stager, or malware, and the only targets are processes you
> launched.

## Goal

Implement the four injection primitives (`OpenProcess` → `VirtualAllocEx` →
`WriteProcessMemory` → execute) and five execute strategies (remote `LoadLibraryA`,
remote shellcode thread, APC, thread hijack, process hollowing), prove each by
popping a benign `MessageBox`/spawning `notepad.exe` in a target you own, use the
quieter **W^X** allocation and explain why, and then write the Sysmon queries and a
YARA rule that catch what you built.

## Requirements

- A Windows 10/11 **64-bit** VM you own. CPU virtualization enabled; ~4 GB RAM,
  ~60 GB disk. Build everything 64-bit so the injector and target bitness match
  (the realistic OSEP case).
- Free tooling inside the VM (pinned), installed by the `Vagrantfile` provisioner
  or by hand:
  - **Visual Studio 2022 Build Tools** with *Desktop development with C++* (the
    64-bit `cl.exe`).
  - **NASM 2.16.x** (`winget install NASM.NASM`) for the benign shellcode.
  - **Python 3.10+** (`winget install Python.Python.3.12`) for `extract.py`.
  - **YARA 4.x** (`winget install VirusTotal.YARA`) for the static-detection exercise.
  - **Sysmon** (Sysinternals) for the runtime-telemetry exercise, plus **Process
    Explorer / Process Hacker** for memory inspection.
  - *(Optional, reference only)* **msfvenom** on your host to compare your benign
    stub to `windows/x64/messagebox` — benign, but you still don't ship it.
- Lab files from this directory copied into `C:\lab`: `victim.c`, `benign_dll.c`,
  `inject_skeleton.c`, `msgbox_x64.asm`, `extract.py`, `build.bat`,
  `detect.yar.template` (and the `Vagrantfile` if you provision with Vagrant).

Everything stays inside the VM. Nothing touches the network. The only side effects
are MessageBoxes, a spawned `notepad.exe`, and a `C:\lab\beacon.log` file.

## Setup

### Option A - Vagrant (preferred, scripted)

1. Install Vagrant + VirtualBox on your host.
2. `vagrant box add gusztavvargadr/windows-11`, then `vagrant box list` and copy
   the exact version string into `BOX_VERSION` in the `Vagrantfile` (see the
   honesty note there — the evaluation box version rotates and expires).
3. From this directory: `vagrant up`. The provisioner installs the VS Build Tools,
   nasm, Python, YARA, Sysinternals, and Sysmon (with a config that logs EIDs
   1/7/8/10/25).
4. `vagrant rdp` (or the VirtualBox GUI) to log in.
5. Copy this module's lab files into `C:\lab`.

### Option B - manual free evaluation VM (if the box is unavailable)

1. Download a *Windows 11 Enterprise Evaluation* ISO from the Microsoft Evaluation
   Center (expires; note the activation deadline and rearm/rebuild when it lapses).
2. Snapshot the VM clean before you start.
3. In an **administrator** PowerShell, run the `winget install` lines from the
   `Vagrantfile` provisioner and install Sysmon with a config that includes
   `CreateRemoteThread`, `ProcessAccess`, and `ProcessTampering`. `mkdir C:\lab`.
4. Copy this module's lab files into `C:\lab`.

### Build

Open an **x64 Native Tools Command Prompt for VS 2022**, `cd C:\lab`, run:

```
C:\lab> build.bat            :: builds victim.exe, benign.dll, inject.exe
C:\lab> build.bat payload    :: also assembles msgbox_x64.asm -> msgbox.bin
```

`build.bat` builds your `inject_skeleton.c` if present, otherwise the reference
`..\answers\inject.c`. Start a target in its own window:

```
C:\lab> victim.exe --alertable
[victim] pid=4321  alertable=yes  extra_threads=0
[victim] main thread id=5678. Inject away; Ctrl-C to quit.
```

### Diagram

```
   Windows (64-bit) VM (you own it)              nothing leaves the VM
  +--------------------------------------------------------------------------+
  |  victim.exe  (PID 4321)  <--- you started this; it just idles/alerts     |
  |      ^                                                                   |
  |      |  OpenProcess(rights) -> VirtualAllocEx -> WriteProcessMemory ->   |
  |      |  [ CreateRemoteThread | QueueUserAPC | SetThreadContext ]         |
  |      |                                                                   |
  |  inject.exe  --- writes a BENIGN payload into victim:                    |
  |      - benign.dll   (DllMain pops MessageBox)        technique 1         |
  |      - msgbox.bin   (shellcode pops MessageBox)      techniques 2/3/4    |
  |                                                                          |
  |  hollowing --- CreateProcess(notepad, SUSPENDED) -> overwrite image ->   |
  |                run a benign PE (study + implement)   technique 5         |
  |                                                                          |
  |  Defence:  yara detect.yar inject.exe   +   Get-WinEvent (Sysmon 1/7/8/  |
  |            10/25)   +   Process Explorer (private RWX / unbacked memory)  |
  +--------------------------------------------------------------------------+
```

## Exercises

Do them in order; each builds on the last. Record your commands, the PIDs, the
granted-access masks, and the memory protections you chose — the point is an
injector whose every call you can justify. Compare with `answers/README.md` only
after finishing.

### Exercise 1 - Classic DLL injection (remote `LoadLibraryA`)

Complete `inject_dll()` in `inject_skeleton.c`: open the victim with the minimal
rights, write the full path to `benign.dll`, resolve `LoadLibraryA`, and start a
remote thread on it. Start `victim.exe` (no flag needed) and inject.

**Success condition:** a MessageBox pops titled `PEN-300 M04 benign_dll` whose text
names the **victim's PID** (not the injector's). You can state which `OpenProcess`
access rights you requested and why each is needed, and you can find `benign.dll`
in the victim's module list (Process Explorer ▸ victim ▸ DLLs).

### Exercise 2 - Remote shellcode injection, RWX vs. W^X

Assemble the benign MessageBox shellcode (`build.bat payload`, giving `msgbox.bin`;
see the honesty note in `msgbox_x64.asm` if hand-assembly misbehaves). Complete
`inject_shellcode()` **twice**: once allocating `PAGE_EXECUTE_READWRITE` in one
step, once using W^X (`PAGE_READWRITE` → write → `VirtualProtectEx` to
`PAGE_EXECUTE_READ`, then `FlushInstructionCache`). Inject each into a fresh victim.

**Success condition:** both pop the benign MessageBox inside the victim. Using
Process Explorer (or `pe-sieve` if you added it), you can point to the injected
region in each run and state its protection (`RWX` vs `RX`), and explain in one
sentence why the W^X version is quieter to a memory scanner.

### Exercise 3 - APC injection (early-bird / alertable)

Complete `inject_apc()`: write+protect the shellcode, enumerate the victim's
threads with `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)`, and `QueueUserAPC` the
payload onto them. Run the target as `victim.exe --alertable` so a thread actually
dispatches the APC.

**Success condition:** the MessageBox pops *without your injector calling
`CreateRemoteThread`* (confirm — no Sysmon EID 8 from your injector for this run).
Then run the target **without** `--alertable` and confirm the APC does **not** fire;
explain why in one line.

### Exercise 4 - Thread hijacking (`SetThreadContext`)

Complete `inject_hijack()`: pick a victim thread, `SuspendThread`,
`GetThreadContext`, redirect `Rip` to your shellcode, `SetThreadContext`,
`ResumeThread`. Use a victim started with `--threads 2` so you hijack a worker, not
the main thread.

**Success condition:** the MessageBox pops via the hijacked thread, again with no
remote-thread creation. Observe what happens to the victim after the box closes if
your shellcode does **not** restore the original context or exit the thread cleanly,
and describe the fix (save/restore `CONTEXT`, or a clean thread exit).

### Exercise 5 - Process hollowing (RunPE), traced

Hollowing is more involved than a single injector call, so this exercise is a
**guided trace** rather than a shipped tool. Following the six-step walkthrough in
`content.md` (and the annotated steps in `answers/README.md`), start `notepad.exe`
with `CreateProcess(..., CREATE_SUSPENDED, ...)` and, in WinDbg/Process Explorer,
observe each stage on the *suspended* process: read its PEB `ImageBaseAddress`, see
the mapped image that `NtUnmapViewOfSection` would free, and inspect the suspended
thread's `CONTEXT` (the `Rip`/entry you would patch). You may implement as much of
the write-back as you wish against a benign payload PE you compiled yourself; the
graded outcome is understanding, not a finished loader.

**Success condition:** you can demonstrate, on the live suspended `notepad.exe`, (a)
its PEB `ImageBaseAddress`, (b) the in-memory image mapped at that base, and (c) the
suspended thread's `CONTEXT` with the entry point you would overwrite — and you can
list the six hollowing steps in order (create-suspended → read PEB base →
unmap/alloc → write headers+sections → set entry in `CONTEXT` → resume) and name why
the on-disk/in-memory image mismatch is a reliable detection.

### Exercise 6 - Migration of a benign beacon (capstone)

Combine the skills with a benign beacon. Build the benign beacon DLL
(`answers/beacon_dll.c`: a `DllMain` that starts a thread appending a timestamped
line with its host PID to `C:\lab\beacon.log` every second — inert, no network).
DLL-inject it (technique 1) into `victim A`, confirm the log grows, then **migrate**:
DLL-inject the same beacon into a second `victim B`, verify `beacon.log` starts
logging `victim B`'s PID, and finally `taskkill` `victim A`.

**Success condition:** after killing `victim A`, `Get-Content C:\lab\beacon.log
-Wait` keeps growing with **`victim B`'s PID** — access survived the death of the
original host. You can explain which target-selection properties (lifetime,
bitness, integrity, plausibility) you would check before migrating in a real
engagement.

### Exercise 7 - Detect what you wrote: static (YARA)

Complete `detect.yar.template` so it flags `inject.exe` (the injection API
combination, and/or the in-memory PEB-walk/RWX atoms) but **not** a copy of
`C:\Windows\System32\notepad.exe`.

**Success condition:** `yara detect.yar.template inject.exe` matches; running it
against `notepad.exe` does **not** match. You can explain why importing
`VirtualAllocEx` alone is not damning and which *combination* raised your confidence.

### Exercise 8 - Detect what you wrote: runtime (Sysmon)

Re-run techniques 1–4 while collecting events. Using `Get-WinEvent` against
`Microsoft-Windows-Sysmon/Operational`, capture: the `CreateRemoteThread`
(**EID 8**) from Exercises 1–2, the `ProcessAccess`/`OpenProcess` with its
granted-access mask (**EID 10**) from all of them, the DLL load (**EID 7**) from
Exercise 1, and (if your build emits it) **EID 25** for the hollow in Exercise 5.

**Success condition:** you produce the event records and map each back to a specific
API call in your injector. You can name one technique (Exercise 3 or 4) that emits
**no EID 8** and still leaves telemetry (EID 10 `ProcessAccess`, or a remote-thread
callback at the kernel level), and one mitigation (ACG, CFG, or BlockDLL) that would
raise the cost of each technique you used.

## Teardown / reset

- Close all MessageBox and `notepad.exe` windows; `Ctrl-C` any `victim.exe`.
- Delete lab artifacts: `del C:\lab\msgbox.bin C:\lab\beacon.log C:\lab\*.obj`.
- Remove Sysmon if you installed it only for this module: `Sysmon64 -u`.
- Vagrant: `vagrant destroy -f` from this directory removes the VM.
- Manual VM: restore the clean snapshot from Setup.
- Nothing was installed on your host and nothing left the VM.
