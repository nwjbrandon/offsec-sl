# Lab: Windows Persistence (detection)

Course: SOC-200, Module 06 · Level 200 (defensive / OSDA).

This lab is **build-then-detect**. You establish **benign** persistence and then hunt it, exactly as a
SOC analyst hunts the real thing. There are **two tracks**; do either or both:

- **Track A — your own Windows VM.** Run `lab/scripts/New-BenignPersistence.ps1` on a disposable
  Windows 10/11 VM **you own** to plant six harmless persistence entries (Run key→`calc.exe`, Startup
  shortcut→`notepad.exe`, a scheduled task→`notepad.exe`, a stopped service, a WMI subscription that
  writes a text marker, and an IFEO `Debugger` on a *fake* target). Then detect them with Sysmon, the
  native event logs, and `Hunt-Persistence.ps1`.
- **Track B — synthetic logs, no VM.** Work entirely from the small sample logs in `lab/samples/`
  (hand-generated for this course; not a capture from any real system). This track needs only a text
  editor. The sample data tells **one story**: the WS01 intrusion from Modules 01/04/05 planting
  persistence, with benign baseline entries mixed in to be told apart.

> Legal/ethical scope. Everything here runs on a machine you own, and every "payload" is harmless:
> `calc.exe`, `notepad.exe`, or a line of text. Nothing is downloaded or weaponised. The synthetic logs
> use RFC 5737 documentation IPs (`203.0.113.0/24`) and invented names. Never run the build script on a
> shared or production host.

## Goal

Prove you can: enumerate every autostart extensibility point (ASEP); tell a **new/anomalous** entry from
the benign baseline; read the **action a task/service/subscription actually runs** rather than its name;
**join a store-write to the process that made it** and up to the delivery/privesc root; and know which
telemetry source (Sysmon 12/13/14, 11, 19/20/21; Security 4698/4697; System 7045; TaskScheduler 106)
covers each store — and which store has a blind spot.

## Requirements

- **Track A:** a disposable **Windows 10/11 VM** you own, **local administrator** for exercises 4–6,
  **Sysmon v15.15** (Sysinternals) with the provided config, and **Autoruns/autorunsc v14.11**
  (Sysinternals). PowerShell 5.1+ (built in).
- **Track B:** any OS with a text editor/pager. No VM, no network.
- A copy of the **MITRE ATT&CK Enterprise matrix** (<https://attack.mitre.org/>, v16) open in a browser
  to look up technique IDs.

## Provided files

```
lab/
  README.md                      (this file)
  triage-worksheet.md            ASEP inventory template — your deliverable
  sysmon/
    sysmon-persistence.xml       small, commented Sysmon config: EID 1, 11, 12/13/14, 19/20/21
  scripts/
    New-BenignPersistence.ps1    Track A: plant six benign persistence entries (use -Tag)
    Remove-BenignPersistence.ps1 Track A: teardown (run when finished)
    Hunt-Persistence.ps1         read-only ASEP enumerator (a tiny scriptable Autoruns)
  samples/
    sysmon-persistence.log       Track B: synthetic Sysmon (12/13/14 reg, 11 file, 19/20/21 WMI, 1 proc)
    security-tasks-services.log  Track B: synthetic Security 4698/4697/4702, System 7045, TaskSched 106, WMI 5861
```

## Setup

**Track A (VM):**

```powershell
# 1. Snapshot the VM first so you can roll back.
# 2. Install Sysmon with the module config (elevated):
Sysmon64.exe -accepteula -i .\sysmon\sysmon-persistence.xml
# 3. Take a CLEAN baseline BEFORE planting anything:
autorunsc.exe -accepteula -a * -s -h -c -nobanner > baseline.csv
.\scripts\Hunt-Persistence.ps1 -Csv baseline-asep.csv
# 4. Plant the benign persistence (elevated for the full set):
.\scripts\New-BenignPersistence.ps1 -Tag SOC200M06
# 5. Log off and back on (triggers the logon items), then hunt.
```

**Track B (logs):** open the two files in `lab/samples/` in a pager/editor. That is the whole setup.

## Environment the data describes

```
   external                     CORP internal (10.10.10.0/24)
  203.0.113.37  (C2, RFC5737)      WS01 (10.10.10.21, user CORP\jsmith)
       ▲                             │  Office->PowerShell foothold (Mod 04)
       └── task/service/WMI ─────────┤  elevated to High via fodhelper (Mod 05)
           download cradles          └─▶ attacker plants persistence across 6 stores
```

## How to work an exercise

Use the triage loop from Module 01: **Observe → Enrich → Scope → Decide → Document**, and record every
timestamp in UTC. A success condition is met only when your answer names **both the ATT&CK technique ID
and the exact telemetry (EID + field/line)** that justifies it. Fill in `triage-worksheet.md` as you go;
it is your deliverable. Do not open `answers/` until the worksheet is complete.

### Exercise 1 — Verify your visibility (warm-up)

Before hunting, prove each store is actually being logged. For **Run keys, the Startup folder, scheduled
tasks, services, and WMI subscriptions**, name the **one** telemetry source (EID + channel, or the config
rule) that would reveal a new entry — and, for Track A, confirm it by reading `sysmon-persistence.xml`.

**Success condition:** five stores, each mapped to the correct EID/channel (e.g. WMI → Sysmon 19/20/21,
service install → System 7045 / Security 4697), with one sentence on what you would be **blind** to if
that source were off.

### Exercise 2 — Baseline diff (Track A) / spot the newcomers (Track B)

**Track A:** re-run `Hunt-Persistence.ps1 -Csv current-asep.csv` after planting, and diff `current-asep.csv`
against `baseline-asep.csv`. **Track B:** in `sysmon-persistence.log`, the benign baseline block is clearly
marked; everything else is the burst. Either way, list every autostart entry that is **new** relative to
the clean baseline.

**Success condition:** all six planted mechanisms (Track A) / all seven burst entries A–G (Track B)
identified as new, and the benign baseline entries correctly excluded.

### Exercise 3 — Read the action, not the name

The scheduled task `\MicrosoftEdgeUpdateTaskMachineCore` (in `security-tasks-services.log`, or your own
`\SOC200M06_NotepadTask`) has a Microsoft-looking name. State (a) the **command it actually runs** —
quote it from the 4698 task XML; (b) why the name is not evidence; (c) your verdict with the technique ID.
Do the same for the service `WindowsTelemetrySvc`.

**Success condition:** the real action quoted for both, the name dismissed as attacker-controlled, and a
correct persistence verdict with **T1053.005** (task) and **T1543.003** (service).

### Exercise 4 — Join the write to its writer

Take the Run value `OneDriveSync` (Sysmon EID 13 in `sysmon-persistence.log`). Identify the **writing
process** and walk its `ProcessGuid`/PID lineage **up** to a user-initiated or privesc root. Contrast it
with the benign `AdobeAcrobatUpdate` Run value in the same file.

**Success condition:** `OneDriveSync` traced to PID 7044 → `fodhelper.exe` → the High-integrity PowerShell
from the Module-04/05 chain, declared an incident; `AdobeAcrobatUpdate` traced to `msiexec.exe` and
declared benign — with a one-line statement of why the *writer* is what separates them.

### Exercise 5 — Find the silent store

Exactly one of the planted persistence mechanisms produces **no** `7045`/`4697` service event even though
it affects a service. Identify it, explain why the native service-install events miss it, and name the
telemetry that *does* catch it.

**Success condition:** the **Spooler `ImagePath` rewrite** (service **hijack**, T1543.003) identified; the
reason given (7045/4697 fire on *new* service creation, not modification); and **Sysmon EID 13** on
`...\Services\Spooler\ImagePath` named as the detection.

### Exercise 6 — Dissect the WMI subscription

Using `sysmon-persistence.log` (EIDs 19/20/21) and the `5861` back-stop in `security-tasks-services.log`,
name the three objects of the permanent subscription, state the **trigger** and the **payload**, and
explain in one sentence why this technique is stealthier than a Run key.

**Success condition:** filter `SysPerfFilter` (trigger: ~200–320 s after boot), consumer `SysPerfConsumer`
(`CommandLineEventConsumer` running encoded PowerShell), binding tying them (EID 21); technique **T1546.003**;
and the stealth point (nothing in Run keys / Task store / Services DB — only the WMI repository).

### Exercise 7 — Capstone: reconstruct the persistence campaign

Combine both sample files (Track B) or your VM's logs (Track A) into one chronological timeline of the
WS01 persistence burst. In `triage-worksheet.md`: list every mechanism with its technique ID and the
exact creating event, count the distinct mechanisms, name the stealthiest, and recommend the **single
control** that would have blocked or surfaced the most of them.

**Success condition:** a timeline containing all persistence mechanisms (Run, Startup, Task, new Service,
Service hijack, WMI, IFEO, COM) each with the correct T-ID and creating EID; a correct count; the WMI
subscription (or IFEO) named as stealthiest with justification; and a defensible single control (e.g.
removing local admin, WDAC/AppLocker signed-binary enforcement, or ASEP baselining) with reasoning.

## Teardown / reset

- **Track A:** `.\scripts\Remove-BenignPersistence.ps1 -Tag SOC200M06` (elevated), then revert the VM
  snapshot. Optionally remove Sysmon: `Sysmon64.exe -u`.
- **Track B:** nothing to tear down — restore your clean copy of `triage-worksheet.md` to retry.
