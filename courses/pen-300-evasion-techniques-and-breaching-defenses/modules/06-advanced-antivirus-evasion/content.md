# Advanced Antivirus Evasion

Course: PEN-300, Module 06 · Level 300 · Builds directly on Module 05 (Introduction to Antivirus
Evasion), Module 04 (Process Injection and Migration) and Module 01 (OS and programming theory).
Assumes you can read C# and a little C/Win32, and that you already carry Module 05's two models in
your head: the **four detection mechanisms** (signature, heuristic, behavioural, cloud) and the **two
scan surfaces** (on-disk vs. in-memory).

Module 05 ended at a deliberate boundary. It taught *content* evasion — shaping the bytes so a
signature does not match — and it explicitly refused to cover **AMSI bypass/tampering**, in-memory
execution internals, and anything that neutralises an interface rather than hides from it. This module
crosses that boundary, but it crosses it **as a defender.** The modern reason basic AV evasion stopped
working is not a better signature database; it is *runtime instrumentation* — AMSI, ETW, user-mode API
hooks, kernel callbacks, and the memory scanner. "Advanced evasion" is, almost entirely, the project
of blinding that instrumentation. So the fastest way to understand advanced evasion is to understand
the instrumentation first, and the most useful thing you can produce from that understanding is a
**detection**.

That is how this module is organised. Every technique is presented at the depth needed to *recognise
it in telemetry* — what it must touch, what artefact it leaves, which event fires — and **not** as
working bypass code. There is no AMSI patch, no unhooking stub, no syscall shellcode loader in these
pages or in the lab. Where a technique's mechanism is genuinely dangerous to hand over, it is drawn
conceptually and the page pivots immediately to the thing a defender can see. The lab has you build
and fire **detections** against *benign, inert* demonstrators you write yourself on a Windows VM you
own. Success is a detection firing, never AV being evaded.

**Everything here runs against Microsoft Defender Antivirus on a local Windows virtual machine you
own, with benign artefacts you build yourself.** No real malware, no third-party or cloud scanner, no
uploads anywhere (VirusTotal included — see Module 05 for why that matters operationally).

## Learning objectives

By the end of this module you should be able to:

1. Explain, at the level of DLLs, functions and events, how the four runtime instrumentation
   surfaces — **AMSI**, **ETW**, **user-mode API hooks**, and the **memory scanner** — actually
   work, and state what each one can and cannot see.
2. Describe conceptually how the four headline advanced-evasion families operate — **AMSI
   tampering**, **in-memory / reflective execution**, **hooking and unhooking**, and **direct /
   indirect syscalls** — and for each one name the specific artefact it must leave behind.
3. For any of those techniques, derive the **detection** from the artefact: the ETW/AMSI event, the
   Sysmon event, the memory anomaly (RX private/unbacked regions, patched `ntdll`, RWX allocations),
   or the behavioural sequence that gives it away.
4. Build and fire those detections on your own VM against benign demonstrators — a tool that only
   *measures* whether AMSI is present, an inert RWX-memory demonstrator, a benign in-memory assembly
   loader — and confirm the telemetry fires with the correct event IDs and scanner verdicts.
5. Explain the hardening layer that raises the cost of these techniques — Tamper Protection, PPL for
   the AV/LSASS, Hypervisor-Protected Code Integrity (HVCI), hardware-enforced stack protection
   (Intel CET / shadow stacks), and application control — and reason about what each one actually
   stops versus merely raises the bar on.
6. Write all of the above as actionable, SIEM-ready detection guidance: a rule, the data source it
   needs, and its known false positives.

## Background

### Why "advanced" means "runtime", not "better bytes"

Module 05's static techniques (encode / encrypt / pack / obfuscate) fight mechanisms 1 and 2 only.
They are defeated by the thing Module 05 kept gesturing at: the engine does not have to judge your
bytes if it can watch your *behaviour* and inspect your *memory while you run*. Everything in this
module is a consequence of one fact:

> To run, a payload must eventually exist, decoded, in a process's address space, and it must call
> real operating-system APIs. Runtime instrumentation sits exactly on those two chokepoints — the
> *memory* and the *API boundary* — so advanced evasion is the attempt to get past, blind, or avoid
> that instrumentation. Each attempt leaves its own artefact.

The instrumentation lives in four places. Keep this map in your head; the rest of the module hangs
off it.

```
     USER MODE (your process)                          what sees you here
   ┌───────────────────────────────────────────┐
   │  managed/script host (PowerShell,.NET,VBA)  │  ── AMSI (amsi.dll): scans decoded buffers
   │        │ calls                               │  ── ETW (CLR/PowerShell providers): emits events
   │        ▼                                     │
   │  your code ─► Win32 API (kernel32,...)       │
   │        │                                     │
   │        ▼                                     │
   │  ntdll.dll  (Nt*/Zw* stubs)  ◄───────────────┼── EDR USER-MODE HOOKS live here: a jmp at the
   │        │  syscall instruction                │   top of each Nt* stub into the EDR's DLL
   │  ──────┼──────────────────────────────────── │
   │        ▼                        KERNEL MODE   │  ── kernel callbacks (PsSetCreateProcessNotify,
   │  system service dispatcher ─► kernel          │     ObRegisterCallbacks, minifilter) + ETW-Ti
   └───────────────────────────────────────────┘  ── MEMORY SCANNER walks VADs across all of this
```

- **AMSI** (`amsi.dll`) — the script/.NET content scanner from Module 05. Advanced tradecraft
  attacks the interface itself.
- **ETW** (Event Tracing for Windows) — a kernel/user telemetry bus. Security-relevant providers
  (the .NET CLR provider, `Microsoft-Windows-PowerShell`, `Microsoft-Windows-Threat-Intelligence`
  a.k.a. **ETW-Ti**) feed EDR. Advanced tradecraft tries to silence providers inside its own process.
- **User-mode API hooks** — most EDRs splice a jump into the start of sensitive `ntdll` functions so
  every call detours through the EDR for inspection *before* the real syscall. Advanced tradecraft
  removes those hooks (**unhooking**) or skips `ntdll` entirely (**direct syscalls**).
- **The memory scanner** — Defender and third-party scanners periodically (and on triggers) walk a
  process's memory regions looking for executable memory that does not belong to a file on disk, for
  patched system DLLs, and for signatures in RAM. This is the surface most advanced techniques
  *forget about* while beating the other three.

### AMSI internals (enough to detect tampering)

Module 05 treated AMSI as a black box that returns `CLEAN`/`DETECTED`. To understand tampering you
need one layer deeper. A host (PowerShell, `wscript`, the CLR, Office) loads `amsi.dll` into **its
own process**, calls `AmsiInitialize` to get a context, then calls `AmsiScanBuffer` /`AmsiScanString`
on each decoded buffer before executing it. The AV ships an **AMSI provider** (a COM server) that
`amsi.dll` loads and forwards the buffer to.

The security-critical property, and the reason bypasses exist at all: **`amsi.dll` runs in the
attacker-controllable process.** A payload that already has code execution in a PowerShell or .NET
process is running in the same address space as the very DLL that is supposed to scan it. That is an
inherently weak trust boundary — a point you will put in a report, because the defensive answer is
*never* "AMSI will save you", it is "AMSI tampering is loud; log it."

```
   AmsiScanBuffer flow (normal)                 AMSI tampering (conceptual — the three shapes)
   ───────────────────────────                  ───────────────────────────────────────────
   host ─► amsi.dll!AmsiScanBuffer               (a) patch the first bytes of AmsiScanBuffer
            │                                        so it returns AMSI_RESULT_CLEAN immediately
            ▼                                    (b) corrupt the AMSI context fields so init
     provider scans buffer ─► verdict                "fails" and scanning is skipped
            │                                    (c) force an init error / unload the provider
            ▼
     CLEAN / DETECTED (Event 1116 on detect)     ALL THREE must WRITE to amsi.dll's memory or
                                                  flip its pages to writable first — that is the
                                                  artefact you detect, not the bytes they write.
```

We will not write any of (a)/(b)/(c). The entire defensive value is in the last line: every form of
AMSI tampering has to make `amsi.dll`'s code or an AMSI structure **writable and then modify it**
inside the host process, and/or suppress the detection event. Those are observable.

### ETW, and why attackers try to blind it

ETW is the plumbing under most of Windows telemetry. A process can, for its *own* process, reduce the
events a provider emits — the classic example is patching `ntdll!EtwEventWrite` (or the CLR's ETW
callback) so .NET/PowerShell assembly-load and method events stop flowing. It cannot (without kernel
privilege) silence **ETW-Ti**, the kernel Threat-Intelligence provider that reports things like
remote thread creation and certain memory operations straight to EDR — which is *why* ETW-Ti exists
and why kernel-backed telemetry is the durable layer. For a defender the lesson mirrors AMSI: trust
the telemetry you cannot easily silence from user mode, and *alert on the silencing attempt itself*
(a user-mode write to `EtwEventWrite`, a sudden cessation of expected provider events from a live
process).

### User-mode API hooks and unhooking

To see API calls before they reach the kernel, most EDRs load a DLL into every process and overwrite
the first few bytes of sensitive `ntdll` stubs (e.g. `NtAllocateVirtualMemory`,
`NtProtectVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`) with a `jmp` into their own
inspection routine. Call the function and you detour through the EDR first.

```
   Clean ntdll!NtAllocateVirtualMemory         Hooked by EDR
   ───────────────────────────────            ───────────────
   4C 8B D1    mov r10, rcx                     E9 xx xx xx xx   jmp  edr.dll!inspect   ◄─ spliced
   B8 18 00..  mov eax, 18h   (syscall #)       ...                                        trampoline
   0F 05       syscall                          (EDR inspects args, then calls the real stub)
```

**Unhooking** is the evasion: before calling a sensitive API, the payload restores the original
`ntdll` bytes — typically by reading a *clean* copy of `ntdll` (from disk, from a suspended process,
or from the on-disk `\KnownDlls`) and copying the pristine `.text` over the hooked one in memory. The
point for us: unhooking **must make `ntdll`'s code pages writable and overwrite them**, and
afterwards the in-memory `ntdll` no longer matches the file on disk. Both are detectable — a memory
scanner that compares in-memory `.text` against the on-disk image finds the mismatch; ETW-Ti / the
EDR sees the `NtProtectVirtualMemory` on a system DLL's code.

### Direct and indirect syscalls

If hooks live in `ntdll`, another way past them is to not call `ntdll` at all. A **direct syscall**
payload puts the syscall number in `eax` and executes the `syscall` instruction from *its own* memory,
skipping the (hooked) `ntdll` stub entirely.

```
   Normal call path                 Direct syscall                 Indirect syscall
   ────────────────                 ──────────────                 ────────────────
   your code                        your code                      your code
     └─► ntdll stub (HOOKED) ─► kernel   └─► syscall executed       └─► jmp to the real
         (EDR sees it)                       from YOUR .text            syscall instr INSIDE
                                             (EDR hook skipped)         ntdll (so RIP looks
                                                                        legit) then kernel
```

The tells, which is all we need: with a direct syscall the `syscall` instruction executes from a
**non-`ntdll`** address — the return address / call stack points into private, unbacked, or
non-image memory instead of `ntdll.dll`. Kernel-mode telemetry (ETW-Ti, and EDRs that inspect the
call stack at the syscall boundary) can see that the originating RIP is not inside a legitimate
module. Syscall numbers are also version-specific and brittle, so hard-coded ones are themselves a
heuristic. **Indirect syscalls** were invented precisely to fix the "RIP not in `ntdll`" tell by
jumping to a real `syscall` gadget inside `ntdll`; the residual artefacts then move to the call-stack
shape and to the unbacked memory the payload still lives in. You detect the memory, not the opcode.

### In-memory / reflective execution

This is the umbrella the other three serve. Reflective loading, `VirtualAlloc`+copy+`CreateThread`,
.NET `Assembly.Load(byte[])`, module stomping, and thread-pool/APC execution all share one goal:
**get executable code running without a corresponding file on disk,** so the file scanner (Module 05)
has nothing to scan and the module list looks clean. The universal artefact — the one that survives
unhooking, direct syscalls, ETW blinding and AMSI tampering combined — is the **memory itself**:

- **Private, executable memory with no backing file** (`MEM_PRIVATE` + `PAGE_EXECUTE_*`). Legitimate
  code almost always executes from image-backed (`MEM_IMAGE`) pages. Executable private memory is the
  single highest-value memory heuristic.
- **RWX regions** (`PAGE_EXECUTE_READWRITE`). Benign software rarely needs memory that is writable
  *and* executable at once; loaders create it so they can write a payload and then run it.
- **Modified `ntdll`/`kernelbase` `.text`** (from unhooking) that no longer matches disk.
- **A thread whose start address is in unbacked memory**, or a call stack that unwinds into
  non-image regions.

This is why the memory scanner is the defender's trump card, and why open-source memory scanners
(Moneta, PE-sieve/Hollows-Hunter) are built around exactly these heuristics. The lab centres on them.

```
   The defender's funnel: every advanced technique narrows to the memory artefact
   ───────────────────────────────────────────────────────────────────────────
   AMSI tampering ─┐
   ETW blinding   ─┤   get code running          ┌─ private RX / unbacked executable memory
   unhooking      ─┼─► without being inspected ──►├─ RWX regions
   direct syscalls─┘   at the API boundary        ├─ ntdll .text != disk
                                                   └─ thread start / stack in non-image memory
                           ...but the code still has to LIVE somewhere ──────────┘ (scan for it)
```

## Technique walkthroughs

Each entry states **what** the technique is, **why it defeats a particular instrument**, the
**artefact** it cannot avoid, and the **detection** you build from that artefact. There is no working
offensive code here by design; the lab exercises build the *detections*.

### 1. AMSI tampering — concept and detection

**What (conceptually).** Instead of shaping content to avoid a signature (Module 05's content
evasion), neutralise the AMSI interface inside the host process so every buffer returns `CLEAN`: patch
`AmsiScanBuffer`, corrupt the context, or force an init failure (shapes a/b/c above).

**Why it defeats the instrument.** `amsi.dll` is in the payload's own address space, so a payload with
code execution can modify it. After tampering, AMSI reports clean regardless of content — so content
signatures become irrelevant.

**Artefact it cannot avoid.** The process must flip `amsi.dll` code (or an AMSI structure) to a
writable protection and write to it, *or* suppress/avoid the detection event. The write to a loaded
module's `.text`, the `NtProtectVirtualMemory` call changing `amsi.dll` to writable, and the resulting
in-memory `amsi.dll` not matching disk are all observable. A sudden stop in AMSI 1116/1117 events from
a process that is clearly running obfuscated script is itself a signal.

**Detection.**
- PowerShell **Script Block Logging (Event 4104)** records the *deobfuscated* script block — it
  captures classic AMSI-tamper one-liners (references to `AmsiUtils`, `amsiInitFailed`,
  `System.Management.Automation.AmsiUtils`, `[Ref].Assembly.GetType(...)`) even when AMSI itself was
  silenced, because 4104 is emitted by the engine, not the AMSI provider. This is the number-one
  detection and Defender itself now signatures many public AMSI-tamper strings.
- **Memory scan**: compare in-memory `amsi.dll` `.text` to the on-disk image; a mismatch in a
  non-system process is high-fidelity (PE-sieve flags patched modules).
- **Behavioural**: `NtProtectVirtualMemory` making a signed Microsoft DLL's code writable, reported
  via ETW-Ti / EDR.

### 2. ETW blinding — concept and detection

**What.** Patch `ntdll!EtwEventWrite` (or the CLR ETW callback) in-process so .NET/PowerShell telemetry
providers go quiet, hiding assembly loads and suspicious method calls.

**Why it defeats the instrument.** Many EDR analytics for in-memory .NET depend on CLR ETW events;
silence the writer and the analytic starves.

**Artefact.** Same family as AMSI tampering: an in-process write to `ntdll`'s `.text`, and an
anomalous *absence* of expected events from a live process. Crucially it **cannot** silence ETW-Ti
(kernel), so remote-thread and some memory events still flow.

**Detection.** Memory-compare `ntdll` `.text` to disk; alert on `NtProtectVirtualMemory` over `ntdll`
code; build an analytic on *expected-but-missing* provider events; rely on ETW-Ti-backed detections
for the operations the attacker was trying to hide.

### 3. Unhooking — concept and detection

**What.** Restore the original bytes of hooked `ntdll` stubs from a clean copy before calling
sensitive APIs, so the EDR's user-mode inspection never runs.

**Why it defeats the instrument.** The EDR only sees calls that pass through its spliced trampolines;
remove the trampolines and the calls look native.

**Artefact.** The in-memory `ntdll` `.text` is rewritten — immediately after unhooking it matches
*disk* (clean) but differs from the *EDR-hooked* baseline the EDR expects; and the act of restoring
requires making `ntdll` code writable. Reading a fresh `ntdll` from disk / a suspended process is
itself unusual.

**Detection.** The EDR notices its own hooks vanished (integrity check of its trampolines).
Independently: `NtProtectVirtualMemory`/`VirtualProtect` changing `ntdll` `.text` to writable;
mapping a second copy of `ntdll` (two `ntdll` images mapped in one process); PE-sieve/Hollows-Hunter
flagging the modified system module.

### 4. Direct / indirect syscalls — concept and detection

**What.** Execute the `syscall` instruction without routing through the (hooked) `ntdll` stub —
directly from the payload's own memory, or by jumping to a real `syscall` gadget inside `ntdll`
(indirect).

**Why it defeats the instrument.** User-mode hooks live in `ntdll`; if execution reaches the kernel
without touching the hooked stub, the EDR's user-mode inspection is skipped.

**Artefact.** For a *direct* syscall, the `syscall` originates from a non-image address — the return
address on the kernel transition points into private/unbacked memory, not `ntdll`. Hard-coded syscall
numbers are version-brittle. *Indirect* syscalls fix the RIP tell but the payload still lives in
unbacked memory and the call stack unwinds oddly.

**Detection.** This is primarily a **kernel/ETW-Ti** and call-stack problem, not a user-mode one —
which is the whole point: it argues *for* kernel-backed telemetry. EDRs that capture the call stack at
the ETW-Ti event (thread creation, allocation) can see the originating module is not `ntdll`. The
residual and most portable signal is again the **unbacked executable memory** the payload occupies —
scan for it (Technique 5).

### 5. In-memory execution and the memory-scan detection (the core of the lab)

**What.** Any technique that runs code from memory with no file on disk: reflective DLL loading,
`Assembly.Load(byte[])`, allocate-write-execute loaders, module stomping.

**Why it defeats the file surface.** Module 05's file scanner needs a file; there isn't one.

**Artefact — the one that survives everything else.** Executable memory that is *private/unbacked*
(not `MEM_IMAGE`), RWX regions, threads starting in such regions, patched system modules. These are
physical properties of "run code from RAM" and cannot be obfuscated away.

**Detection.** Periodic and triggered **memory scanning**:
- Enumerate every committed region per process; flag `MEM_PRIVATE` regions with any
  `PAGE_EXECUTE_*` protection, and flag `PAGE_EXECUTE_READWRITE` anywhere.
- Flag threads whose start address or whose stack unwinds into non-image memory.
- Compare loaded system modules' `.text` to their on-disk images.
- Defender does a version of this itself; Moneta and PE-sieve/Hollows-Hunter are the open, auditable
  tools you will run in the lab to see the heuristics explicitly.

### 6. Putting it together — the detection matrix

The capstone mirrors Module 05's build-then-detect matrix but inverts the subject: you run each
*benign demonstrator* and record **which detection fired, with which event ID/verdict, at which
surface** — AMSI (1116/1117), Script Block Logging (4104), Sysmon (Event 1 process create, 7 image
load, 8 remote thread, 10 process access, 25 process tampering), Defender operational events, and the
memory scanner's region report. The product is exactly what a real report hands the blue team: a
table that says *this control owns this technique*, with the false-positive note beside each.

## Tools reference

All built into Windows or freely licensed; run everything on your own VM. Pin the versions you test
with (record them in Exercise 1). Versions below are the ones this module was validated against in
late 2025 — newer point releases are fine, note what you used.

| Tool | Version | Purpose | One-line example |
|------|---------|---------|------------------|
| `Get-MpComputerStatus` | Defender platform 4.18.x | Read engine/feature state (reuse from Mod 05) | `Get-MpComputerStatus \| Select AMEngineVersion,BehaviorMonitorEnabled` |
| PowerShell | 5.1 and 7.4 | AMSI/ETW-instrumented host; the detection scripts | `powershell -ep bypass -f .\scripts\Get-SecurityTelemetryStatus.ps1` |
| Script Block Logging | built-in (GPO/registry) | Logs deobfuscated script to Event 4104 — top AMSI-tamper detection | see `Enable-DetectionLogging.ps1` |
| Sysmon | v15.15 (Sysinternals) | Process, image-load, remote-thread, process-access, **ProcessTampering (25)** telemetry | `sysmon -accepteula -i .\configs\sysmon-amsi-mem.xml` |
| `Get-WinEvent` | built-in | Read AMSI (1116/1117), PowerShell (4104), Sysmon, Defender logs | `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20` |
| PE-sieve / Hollows-Hunter | v0.3.x (hasherezade, open source) | Scan a process / all processes for implanted code, patched modules, unbacked exec memory | `pe-sieve64.exe /pid <pid>` |
| Moneta | v1.0 (Forrest Orr, open source) | Live memory IOC scanner: unbacked exec regions, modified headers, `ntdll` mismatch | `Moneta64.exe --scan --pid <pid>` |
| `csc.exe` | .NET Framework 4.8 / SDK 8.0 | Compile the benign C# demonstrators | `csc /out:AmsiProbe.exe .\src\AmsiProbe.cs` |
| `dumpbin` / `link` | VS Build Tools 2022 | Inspect section layout/entropy of your builds (optional) | `dumpbin /headers AmsiProbe.exe` |
| `Get-FileHash` | built-in | Prove on-disk bytes of a demonstrator (reuse from Mod 05) | `Get-FileHash .\x.exe -Algorithm SHA256` |

## Common pitfalls

- **Confusing content evasion with a bypass (again).** Module 05 drilled this; at the 300 level the
  consequence is a *detection* one: a content-evasion sample leaves no AMSI-tamper artefact, so a
  rule hunting for `amsi.dll` patches will miss it — you need the 4104 content rule *and* the memory
  rule. Know which technique produces which artefact or your detections have blind spots.
- **Testing a "detection" with the telemetry turned off.** If Script Block Logging, Sysmon or
  behaviour monitoring is not actually enabled, nothing is being detected. Exercise 1 makes you prove
  each source is live before trusting a `CLEAN` scan. Re-check after every reboot/snapshot restore.
- **Assuming a user-mode scan is authoritative.** A payload can unhook or use direct syscalls
  *precisely to beat user-mode tooling*. Pair user-mode memory scans with kernel-backed telemetry
  (ETW-Ti via the EDR/Defender, Sysmon's kernel driver) so a blinded user-mode layer is not your only
  eye.
- **RWX tunnel vision.** Mature loaders allocate RW, write, then flip to RX (never RWX) to dodge the
  crude RWX rule. Your memory heuristic must flag *private executable* memory generally, not only
  RWX, or you will miss the careful ones.
- **Treating a patched `ntdll` as always malicious.** Some legitimate security products, shims and
  instrumentation also modify `ntdll`. Your detection needs a baseline of *expected* modifiers on your
  image or it will drown in false positives — note the baseline in your write-up.
- **Hard-coding event IDs/signature names.** Definition and build updates change names and sometimes
  IDs. Record the versions (Exercise 1); report behaviour, not a brittle string.
- **Running demonstrators that actually execute injected bytes.** The lab's memory demonstrator is
  *inert* (it allocates and fills memory but never transfers execution to it) specifically so you get
  the memory artefact to detect without building a loader. Keep it that way; do not "improve" it into
  a runner.
- **Not snapshotting.** You will enable logging, install Sysmon, trigger Defender, and occasionally
  wedge the VM. Snapshot before setup and after.

## Key takeaways

- "Advanced" AV evasion is almost entirely about **blinding runtime instrumentation** — AMSI, ETW,
  user-mode hooks, the memory scanner — not about better bytes. Understand the instrument and the
  evasion becomes obvious; so does the detection.
- AMSI and ETW blinding and user-mode unhooking all run **inside the attacker's own process**, which
  is why they are possible — and why each must **write to a loaded module's code or an in-process
  structure**, leaving an observable artefact.
- Direct/indirect syscalls defeat *user-mode* hooks only; they argue *for* **kernel-backed
  telemetry** (ETW-Ti, a kernel driver) and leave call-stack and unbacked-memory tells.
- Every in-memory technique funnels to one durable artefact: **executable memory with no file
  backing** (and modified system-module `.text`). The **memory scanner** is the defender's trump
  card; Moneta and PE-sieve make its heuristics explicit and auditable.
- The best detection for in-process tampering is often a log the attacker *cannot* silence from where
  they sit — PowerShell **Event 4104** (deobfuscated script) and **ETW-Ti** (kernel) — plus a memory
  scan that judges what is actually resident.
- Report in terms of *artefact → data source → rule → false positives*, and point defenders at the
  layers that survive evasion (kernel telemetry, memory scanning, application control), not the ones
  that don't (static signatures alone).

## Further reading

Public references only.

- Microsoft, *Antimalware Scan Interface (AMSI)* — architecture and provider model:
  https://learn.microsoft.com/windows/win32/amsi/antimalware-scan-interface-portal
- Microsoft, *About Logging Windows* (PowerShell Script Block Logging, Event 4104):
  https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows
- Microsoft, *Event Tracing* (ETW) and *Threat Intelligence ETW* overview:
  https://learn.microsoft.com/windows/win32/etw/event-tracing-portal
- Microsoft, *Virtualization-based Security (VBS), HVCI and memory integrity*:
  https://learn.microsoft.com/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
- Microsoft / Intel, *Hardware-enforced Stack Protection (shadow stacks, Intel CET)*:
  https://techcommunity.microsoft.com/t5/windows-kernel-internals-blog/understanding-hardware-enforced-stack-protection/ba-p/1247815
- Microsoft, *Protect security settings with Tamper Protection* and *Protected Process Light (PPL)
  / Antimalware PPL*:
  https://learn.microsoft.com/microsoft-365/security/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection
- Microsoft Sysinternals, *Sysmon* (schema incl. Event 25 ProcessTampering):
  https://learn.microsoft.com/sysinternals/downloads/sysmon
- hasherezade, *PE-sieve / Hollows-Hunter* (open-source in-memory implant scanners):
  https://github.com/hasherezade/pe-sieve and https://github.com/hasherezade/hollows_hunter
- Forrest Orr, *Masking Malicious Memory Artifacts* / *Moneta* (memory IOC taxonomy, open source):
  https://github.com/forrest-orr/moneta
- MITRE ATT&CK: T1562.001 *Impair Defenses: Disable or Modify Tools*, T1562.006 *Indicator Blocking*
  (ETW), T1055 *Process Injection* (incl. .012 Hollowing, .002 PE Injection), T1027.007 *Dynamic API
  Resolution*, T1620 *Reflective Code Loading*, T1106 *Native API*. https://attack.mitre.org/

## Detection and mitigation

This is the heart of the module: for each advanced technique, the artefact, the data source, a
SIEM-ready rule, and the hardening that raises its cost. Everything here is derived from the
mechanisms above, and the lab fires each one against a benign demonstrator so you have seen it work
before you put it in a report.

### Detections, by artefact

| Technique | Artefact to detect | Data source | Rule (plain language) | Known false positives |
|-----------|--------------------|-------------|-----------------------|-----------------------|
| AMSI tampering | `amsi.dll` `.text` modified / `AmsiScanBuffer` patched in a non-AV process; tamper one-liners | Memory scan (PE-sieve/Moneta); **PowerShell 4104**; ETW-Ti | Alert on in-memory `amsi.dll` != disk in any non-Defender process; alert on 4104 containing `amsiInitFailed`/`AmsiUtils`/`[Ref].Assembly.GetType('...AmsiUtils')` | Security/instrumentation products that legitimately touch AMSI (baseline them) |
| ETW blinding | `ntdll!EtwEventWrite` patched; expected provider events stop | Memory scan; ETW-Ti; analytics on missing events | Alert on in-memory `ntdll` `.text` != disk; alert on a live .NET/PS process emitting zero CLR/PS ETW after assembly load | AV/EDR self-instrumentation; .NET profilers |
| Unhooking | `ntdll`/`kernelbase` `.text` changed to match disk but not EDR baseline; two `ntdll` images mapped; `NtProtectVirtualMemory` on `ntdll` code | EDR hook-integrity check; memory scan; ETW-Ti | Alert when EDR trampolines vanish; alert on a second mapped copy of `ntdll`; alert on RW→... protection change over a signed system DLL's `.text` | Legit shims/compat layers (baseline) |
| Direct/indirect syscalls | `syscall` from non-image RIP; call stack unwinds to unbacked memory; hard-coded syscall numbers | **ETW-Ti** (kernel), EDR call-stack capture | Alert on thread-create/alloc ETW-Ti events whose originating module is not `ntdll`/`win32u`; alert on call stacks with frames in private memory | JIT engines (CLR, JS) execute from private RX — baseline them |
| In-memory execution | Private/unbacked `PAGE_EXECUTE_*` memory; RWX; thread start in non-image memory | Memory scan (Moneta/PE-sieve); Sysmon 8/25; Defender | Flag any `MEM_PRIVATE` executable region and any RWX; Sysmon **Event 8** (CreateRemoteThread) and **Event 25** (ProcessTampering, catches hollowing/herpaderping); Sysmon **Event 10** on LSASS | JIT (CLR/.NET, V8), packers used by legitimate installers (baseline) |

### The durable controls (hardening)

Ordered roughly by how much evasion they survive:

- **Kernel-backed telemetry you cannot silence from user mode.** ETW-Ti, Defender's own kernel
  components, and Sysmon's driver see remote-thread creation, cross-process memory writes and process
  tampering regardless of user-mode AMSI/ETW/hook tampering. Make these your primary analytics source;
  treat user-mode signals as corroboration.
- **Memory scanning as a first-class control.** Because every in-memory technique funnels to unbacked
  executable memory and modified system modules, periodic + triggered memory scanning (Defender's,
  plus auditable tools like Moneta/PE-sieve in a hunt) catches what static and content rules cannot.
  Build the "private executable memory" and "`ntdll`/`amsi` `.text` != disk" hunts.
- **PowerShell Script Block Logging (4104) + Module/Transcription logging.** The 4104 log records the
  *deobfuscated* script block from the engine, not the AMSI provider, so it survives AMSI tampering
  and is the single best detection for script-based AMSI/ETW bypass attempts. Enable it everywhere.
- **Tamper Protection + Antimalware PPL.** Tamper Protection stops an attacker doing what *you* do in
  the lab (disabling real-time/behaviour/cloud via `Set-MpPreference`). Running the AV as a Protected
  Process Light prevents a same-privilege process from tampering with the scanner. Turn both on.
- **Hardware- and hypervisor-enforced integrity.** **HVCI / memory integrity** (VBS) blocks unsigned
  code in the kernel and hardens code-integrity decisions against a compromised kernel.
  **Hardware-enforced Stack Protection (Intel CET / shadow stacks)** maintains a protected shadow copy
  of return addresses so ROP/stack-pivot chains — common in the final execution step of in-memory
  loaders — trigger a control-protection fault. Neither stops a benign calc launcher, but both sharply
  raise the cost of the real execution primitives these techniques need. Enable where the hardware and
  driver ecosystem allow, and record which your VM supports (many nested-virtualisation lab VMs do
  not expose CET — be honest about that in your notes).
- **Application control (WDAC / AppLocker — Module 07).** The most decisive: if an unsigned loader
  cannot execute and PowerShell is in Constrained Language Mode, most of this module's techniques
  never get a process to run in. Advanced evasion assumes you already have code execution; application
  control attacks that assumption. This is the bridge into the next module.

### Honest limits of the lab

- **You are testing Defender, not a full EDR.** Real user-mode `ntdll` hooking and hook-integrity
  alerting are EDR features; on a bare Defender VM you observe hooks and memory artefacts with
  Sysmon + PE-sieve/Moneta and reason about how an EDR would alert. The memory artefacts and the
  4104/ETW-Ti signals are real and reproducible; the "EDR noticed its hooks vanished" detection is
  described, not reproduced.
- **ETW-Ti is largely opaque on a lab box** without an EDR consuming it; you will rely on Sysmon's
  kernel driver (Events 8, 10, 25) as the reproducible kernel-telemetry stand-in and note where a
  commercial EDR would add call-stack context.
- **CET / HVCI availability depends on your virtualisation stack.** Nested VBS is not always
  exposed. Report what your VM actually supports rather than assuming.
- **Nothing here is a bypass you can reuse.** The demonstrators measure and allocate; they do not
  inject, patch or run shellcode. That is deliberate: the deliverable is a detection, not a weapon.
