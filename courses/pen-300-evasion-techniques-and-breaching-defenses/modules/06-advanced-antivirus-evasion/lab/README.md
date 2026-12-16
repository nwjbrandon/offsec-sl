# Lab: Advanced Antivirus Evasion

Course: PEN-300, Module 06 · Builds on the Module 05 lab (Defender test VM, benign payloads).

This lab is **detection-first**. You do not evade anything here. You build and fire **detections** for
the advanced-evasion techniques from `content.md` against *benign, inert* demonstrators you compile
yourself, on a Windows VM you own. Every exercise's success condition is **a detection firing / a
telemetry artefact appearing** with the expected event IDs or scanner verdict — never AV being
bypassed. None of the provided code injects, patches, unhooks, or runs shellcode.

> Legal/ethical scope: a local VM you own, Microsoft Defender only, no third-party or cloud scanner,
> no uploads anywhere (no VirusTotal). See Module 05 for the rationale.

## Goal

Given the four runtime-instrumentation surfaces (AMSI, ETW, user-mode hooks, memory scanner), prove
you can: confirm the telemetry is live; measure AMSI presence as a baseline; produce and detect the
universal in-memory artefact (unbacked/RWX executable memory); read process-tree and injection
telemetry; and assemble a technique-to-detection matrix fit for a report.

## Requirements

Host: 8 GB RAM free, ~60 GB disk, virtualization enabled.

Guest VM (you own it):

- **Windows 11 23H2 or 24H2** (or Windows 10 22H2), fully updated, **Microsoft Defender Antivirus
  on** with real-time + behaviour monitoring enabled. Pin the versions in Exercise 1.
- **.NET Framework 4.8** (built in) + the C# compiler `csc.exe`, or **.NET SDK 8.0**.
- **Visual Studio Build Tools 2022** (optional, for `dumpbin`).
- **PowerShell 5.1** (built in); PowerShell 7.4 optional.
- **Sysmon v15.15** (Sysinternals) — install in Exercise 2 with the provided config.
- **PE-sieve / Hollows-Hunter v0.3.x** and **Moneta v1.0** — download the official release binaries
  to the VM. These are open-source *defensive* memory scanners.
- Snapshot the VM **before** you start and again after setup.

Provided files (this directory):

```
lab/
  README.md                         (this file)
  configs/sysmon-amsi-mem.xml        focused Sysmon config (events 1,7,8,10,25)
  scripts/Get-SecurityTelemetryStatus.ps1   confirm detection sources are live + record versions
  scripts/Enable-DetectionLogging.ps1        turn ON Script Block Logging + Defender monitoring
  scripts/Find-UnbackedMemory.ps1            BENIGN memory scanner: flags unbacked-exec / RWX regions
  scripts/Watch-DetectionEvents.ps1          pull recent AMSI/4104/Sysmon events
  scripts/Reset-Lab.ps1                      teardown
  src/AmsiProbe.cs                   BENIGN: measures whether AMSI is present/functioning
  src/RwxDemonstrator.cs             BENIGN + INERT: creates an RWX region to detect (never executes it)
```

## Environment diagram

```
   ┌─────────────────────── Windows VM you own (Defender ON) ───────────────────────┐
   │                                                                                  │
   │   DETECTION SOURCES (you enable these in Ex.1-2)                                  │
   │     - PowerShell Script Block Logging  -> Event 4104 (deobfuscated script)        │
   │     - Sysmon v15.15 (kernel driver)    -> Events 1,7,8,10,25                       │
   │     - Defender real-time + behaviour   -> AMSI 1116/1117, behaviour events          │
   │     - PE-sieve / Moneta (on-demand)    -> memory region verdicts                    │
   │                                                                                    │
   │   BENIGN DEMONSTRATORS (you build/run these; they produce artefacts, not evasion)   │
   │     - AmsiProbe.exe        measures AMSI presence (baseline)                         │
   │     - RwxDemonstrator.exe  inert RWX region  ─────────────► memory scanners detect   │
   │     - calc.exe via a launcher  ──────────────────────────► Sysmon proc-tree detects  │
   └──────────────────────────────────────────────────────────────────────────────────┘
      Everything stays on this VM. Nothing is uploaded. No payload is ever executed from memory.
```

## Setup

1. Snapshot the clean VM.
2. Open an **elevated** PowerShell in this `lab/` directory.
3. `./scripts/Enable-DetectionLogging.ps1` then open a **fresh** PowerShell (4104 applies to new
   sessions).
4. Install Sysmon: `sysmon -accepteula -i ./configs/sysmon-amsi-mem.xml`.
5. `./scripts/Get-SecurityTelemetryStatus.ps1` — confirm every source reads as ON and record all
   versions. Snapshot again ("lab-ready").

Reset at any time with `./scripts/Reset-Lab.ps1` or by restoring the clean snapshot.

## Exercises

Each exercise gives a scenario and a measurable success condition. No solutions here — see
`answers/`. Record, for every result, the Defender/engine/Sysmon versions and whether cloud
protection was on, exactly as in the Module 05 matrix discipline.

### Exercise 1 — Prove the telemetry is live (baseline)

**Scenario.** A detection you cannot trust is worse than none. Before measuring anything, establish
that each of the four sources is actually running and record the versions you will cite in your
report.

**Tasks.** Run `Get-SecurityTelemetryStatus.ps1`. Then generate one trivial event per source and find
it: run any one-liner in a fresh shell and locate its **Event 4104**; start `notepad.exe` and locate
its **Sysmon Event 1**; confirm Defender is active.

**Success condition.** A table in your notes showing, for each of the four sources, (a) it is enabled,
(b) one concrete event you produced and its ID, and (c) the version string. If any source is off, you
fix it before proceeding.

### Exercise 2 — Baseline AMSI presence with AmsiProbe

**Scenario.** AMSI tampering can only be *detected* relative to a known-good AMSI. Establish that
baseline.

**Tasks.** Compile `src/AmsiProbe.cs` (`csc /out:AmsiProbe.exe .\src\AmsiProbe.cs`) and run it. Note
the verdict for the benign string. Separately, confirm via Sysmon **Event 7** that `amsi.dll` loads
into an AMSI host (launch PowerShell and find the `amsi.dll` image-load).

**Success condition.** `AmsiProbe` reports **AMSI present** with an `AMSI_RESULT_CLEAN` verdict for
the benign string, and you have a Sysmon Event 7 showing `amsi.dll` loading into a host process. You
can now state what "AMSI is healthy" looks like.

### Exercise 3 — AMSI-tamper detection that survives the tamper (Event 4104)

**Scenario.** The strongest script-tamper detection does not depend on AMSI at all, because the engine
logs the deobfuscated script block itself. Demonstrate that `content.md`'s claim holds.

**Tasks.** In a fresh shell, run a **benign** PowerShell line that merely *references* the well-known
AMSI-tamper type/field names as **data** — e.g. assign the strings
`System.Management.Automation.AmsiUtils` and `amsiInitFailed` to variables and print them. **Do not
run any bypass.** Then use `Watch-DetectionEvents.ps1` (or Event Viewer) to find the resulting
**Event 4104** and read its captured script block.

**Success condition.** An **Event 4104** exists whose logged script-block text contains the tamper
token strings you referenced — proving 4104 records the content regardless of AMSI's state. (Defender
may itself flag the string; note whether AMSI 1116 also fired. Either outcome is a successful
detection — record which fired.)

### Exercise 4 — Detect the in-memory artefact (unbacked / RWX memory)

**Scenario.** Every in-memory-execution technique leaves executable memory with no file backing. Prove
you can find it without any payload.

**Tasks.** Compile and run `src/RwxDemonstrator.exe` (it allocates an inert RWX region and waits).
From a second shell, scan its PID three ways: `scripts/Find-UnbackedMemory.ps1 -ProcessId <pid>`,
`pe-sieve64.exe /pid <pid>`, and `Moneta64.exe --scan --pid <pid>`. Compare what each flags. Then run
your scanner against a *normal* process (e.g. `notepad.exe`) and against a *.NET/PowerShell* process,
and explain the difference.

**Success condition.** All three tools flag the RWX/unbacked region in the demonstrator. You can state
why the .NET/PowerShell process also shows private-RX hits (JIT) and how you would baseline those out
so the demonstrator stands out. A one-paragraph note distinguishing *malicious* unbacked memory from
*benign JIT* is required.

### Exercise 5 — Detect a modified system module (ntdll / amsi .text != disk)

**Scenario.** Unhooking and AMSI/ETW tampering all modify a loaded system DLL's code in memory. The
durable detection is: in-memory `.text` no longer matches the on-disk image. Learn to read that
verdict (you will not patch anything).

**Tasks.** Run `pe-sieve64.exe /pid <pid>` (and `Moneta64.exe`) against several normal processes and
read how each reports module integrity (clean / patched / mismatch). Identify, from the tool's output
and docs, exactly which field tells you `ntdll` or `amsi.dll` `.text` differs from disk. On your
baseline, note any *legitimately* modified modules (some security/instrumentation software patches
`ntdll`) so your rule would not misfire.

**Success condition.** You can point to the specific PE-sieve/Moneta output field that signals a
patched/modified system module, state the clean baseline for your VM (which processes, if any,
legitimately modify `ntdll`), and write the detection as "in-memory `ntdll`/`amsi` `.text` != disk in
a non-baselined process."

### Exercise 6 — Process-tree and injection telemetry (Sysmon)

**Scenario.** Delivery and execution shape is detectable even when bytes are hidden. Capture the
kernel telemetry for a benign process launch and reason about the injection events you would see.

**Tasks.** From PowerShell, launch `calc.exe` (benign) and find the **Sysmon Event 1** showing the
parent/child relationship (PowerShell → calc). Inspect the Event 1 fields the module cares about
(ParentImage, CommandLine, Hashes). Then, using the Sysmon schema docs, write (do not execute) the
query/rule logic you would use to alert on **Event 8** (CreateRemoteThread), **Event 10** (handle to
`lsass.exe`), and **Event 25** (ProcessTampering) — the injection/credential/hollowing shapes.

**Success condition.** A captured Event 1 with the correct parent/child, plus three written rules
(one each for Events 8, 10, 25) stating the trigger and at least one known false positive for each.

### Exercise 7 — Build the technique → detection matrix (capstone)

**Scenario.** Produce the report deliverable: a matrix that tells a blue team which control owns which
advanced technique.

**Tasks.** For each of the five techniques in `content.md` (AMSI tampering, ETW blinding, unhooking,
direct/indirect syscalls, in-memory execution), fill a row with: the **artefact**, the **data source**
you used or would use on this VM, the **detection rule** (from your Exercises 3–6 work), whether you
could **reproduce** it on a bare-Defender VM or only reason about it (be honest — e.g. EDR
hook-integrity and ETW-Ti call-stack detections are reasoned, not reproduced here), and a **known
false positive**. Conclude with the ranked hardening list (kernel telemetry, memory scanning, 4104,
Tamper Protection/PPL, HVCI/CET, application control) and one sentence on what each actually stops.

**Success condition.** A complete 5-row matrix plus hardening ranking, every row citing a concrete
artefact and data source, every non-reproducible row explicitly marked as reasoned. This matrix is the
module's capstone artefact and the thing you would hand a defender.

## Teardown

Run `./scripts/Reset-Lab.ps1` (removes Script Block Logging keys, uninstalls Sysmon, re-asserts
Defender defaults) and delete the compiled `.exe` demonstrators, or simply restore your clean
snapshot. Confirm with `Get-SecurityTelemetryStatus.ps1`.
