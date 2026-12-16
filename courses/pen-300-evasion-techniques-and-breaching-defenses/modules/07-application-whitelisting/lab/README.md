# Lab: Application Whitelisting

Course: PEN-300, Module 07 · Builds on the Module 06 lab discipline (own VM, benign demonstrators,
version-pinned, detection-first).

This lab is **policy-first and detection-oriented**. You do **not** build a weaponized bypass. You
stand up **AppLocker in Audit-only mode** on a Windows VM you own, run **benign** demonstrators, read
the **AppLocker audit log** to discover *which invocations your policy fails to stop*, and then
**harden the policy** until those invocations are blocked. Every exercise's success condition is an
**AppLocker audit event** (an 8002/8003/8004 and friends) or a **tightened rule that now blocks a
previously-allowed invocation** — never AV being evaded or a reusable chain.

> Legal/ethical scope: a local Windows VM you own. AppLocker **enforcement** requires Windows
> **Enterprise** or **Education** (an evaluation edition is fine). Every demonstrator is benign — it
> writes a marker file and prints a line. Nothing is uploaded anywhere.

## Goal

Given AppLocker's five rule collections, three conditions and three enforcement states, prove you can:
confirm the policy and logging are live; read the enforcement mode per collection; reproduce each of
the three bypass **classes** (trusted LOLBins, writable allowed paths, DLL/script rule gaps) with a
benign demonstrator and find the audit event that reveals it; and author a **hardened** policy that
closes each gap, confirming the previously-allowed invocation now blocks under Enforce.

## Requirements

Host: 8 GB RAM free, ~50 GB disk, virtualization (nested virt helps for the WDAC reasoning in Ex. 7).

Guest VM (you own it):

- **Windows 11 Enterprise 24H2** (or Windows 10/11 Enterprise/Education 22H2+), fully updated. On a
  non-Enterprise edition you can *author and audit* policy but **cannot enforce** (no 8004/8007 blocks)
  — the lab calls out where that matters.
- **.NET Framework 4.8** (built in) + the C# compiler `csc.exe` (ships under
  `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319`).
- **PowerShell 5.1** (built in); the **AppLocker** and **ConfigCI** (WDAC) modules are built in.
- **Sysmon v15.15** (Sysinternals, optional) for corroborating process-create telemetry.
- **WDAC Wizard 2.x** (optional, Microsoft Store / GitHub) for Exercise 7's WDAC reasoning.
- Snapshot the VM **before** you start and again after setup.

Provided files (this directory):

```
lab/
  README.md                                    (this file)
  configs/AppLocker-Audit-Default.xml           baseline policy: default rules, ALL collections AuditOnly
  configs/known-writable-under-allowed-paths.txt reference list for the writable-path exercise
  scripts/Get-AppLockerStatus.ps1               confirm edition, service, effective policy, logs + versions
  scripts/Enable-AppLockerAudit.ps1             apply the baseline audit policy and start AppIDSvc
  scripts/Invoke-LolbinCoverageCheck.ps1        BENIGN: predict allow/deny per LOLBin (no execution)
  scripts/Get-AppLockerAuditEvents.ps1          read 8002-8025 and label Allowed/Audited/Blocked
  scripts/Reset-Lab.ps1                         teardown
  src/BenignMarker.cs                           BENIGN + INERT unsigned exe (writes a marker, exits)
  src/BenignTask.proj                           BENIGN MSBuild inline task (demonstrates msbuild LOLBin)
```

## Environment diagram

```
   ┌──────────────── Windows Enterprise VM you own (AppLocker, Audit-only) ────────────────┐
   │                                                                                        │
   │   POLICY (you apply in Ex.1)                                                           │
   │     configs/AppLocker-Audit-Default.xml  -> 5 collections, all AuditOnly               │
   │     AppIDSvc evaluates every launch; blocks NOTHING yet, LOGS everything               │
   │                                                                                        │
   │   AUDIT LOGS (Microsoft-Windows-AppLocker/*)                                           │
   │     EXE and DLL    -> 8002 allow / 8003 audit / 8004 block                              │
   │     MSI and Script -> 8005 allow / 8006 audit / 8007 block                              │
   │                                                                                        │
   │   BENIGN DEMONSTRATORS (you run these; each reveals ONE bypass class)                   │
   │     LOLBins (rundll32/mshta/msbuild/...) ─► 8002 ALLOWED  = class 1 gap                 │
   │     BenignMarker.exe in C:\Windows\Temp  ─► 8002 ALLOWED  = class 2 gap                 │
   │     DLL loads with DLL collection off    ─► (no events)   = class 3 gap                 │
   │                                                                                        │
   │   HARDEN (Ex.6): deny rules + publisher rules + enable DLL/Script + Enforce             │
   │     same demonstrators ─► 8004 / 8007 BLOCKED  = gap closed                             │
   └────────────────────────────────────────────────────────────────────────────────────────┘
      Everything stays on this VM. Nothing is uploaded. No weaponized bypass is built.
```

## Setup

1. Snapshot the clean VM.
2. Open an **elevated** PowerShell in this `lab/` directory.
3. `./scripts/Get-AppLockerStatus.ps1` — note the Windows **edition** (can it enforce?), the service
   state and versions.
4. `./scripts/Enable-AppLockerAudit.ps1` — applies `configs/AppLocker-Audit-Default.xml` (Audit-only)
   and starts `AppIDSvc`. Nothing is blocked; everything is logged.
5. Re-run `./scripts/Get-AppLockerStatus.ps1`; confirm each collection reads **AuditOnly** with rules,
   and the two operational logs are enabled. Snapshot again ("lab-ready").

Reset at any time with `./scripts/Reset-Lab.ps1` or by restoring the clean snapshot.

## Exercises

Each exercise gives a scenario and a measurable success condition. No solutions here — see `answers/`.
Record, for every result, the Windows edition/build, whether the collection was in Audit or Enforce,
and the exact event IDs you observed.

### Exercise 1 — Stand up AppLocker and prove the policy + logging are live (baseline)

**Scenario.** A whitelisting policy you cannot read is one you cannot trust. Establish the baseline.

**Tasks.** Complete Setup. Then confirm, from `Get-AppLockerStatus.ps1`, the per-collection
**enforcement mode**, that `AppIDSvc` is **Running**, and that the two AppLocker logs exist and are
enabled. Produce one deliberate event: run any allowed program (e.g. `notepad.exe`) and find its
**8002** in the *EXE and DLL* log via `Get-AppLockerAuditEvents.ps1`.

**Success condition.** A short table in your notes: Windows edition (and whether it can enforce), each
collection's mode (all `AuditOnly`), `AppIDSvc` Running, and one concrete **8002** event you produced,
with its path and ID. If the edition cannot enforce, note it now — it changes which later successes you
can reproduce.

### Exercise 2 — Read the rule model: collections, conditions, states

**Scenario.** Before finding gaps you must know what the policy *does* and *does not* cover.

**Tasks.** From `Get-AppLockerPolicy -Effective -Xml`, identify for each collection: its enforcement
mode, each rule's **condition type** (publisher / path / hash) and the principal (SID) it applies to.
Note specifically that the Executable and Script collections trust **`%WINDIR%\*`** and
**`%PROGRAMFILES%\*`** by **path**, and that the **DLL** collection exists in the baseline **only** for
teaching (a true default policy omits it). Use `Get-AppLockerFileInformation -Path <file>` on one
binary to see the publisher/hash/path data a rule is built from.

**Success condition.** A written description of the five collections with, for each, its mode, its
condition types, and one sentence on what it leaves uncovered. You can state why a path rule over
`%WINDIR%` is weaker than a publisher rule.

### Exercise 3 — Bypass class 1: trusted LOLBins your policy allows

**Scenario.** Dozens of signed Microsoft binaries can proxy execution of your code. A default policy
allows them because they live in `System32`. Find which ones your policy fails to stop.

**Tasks.** Run `Invoke-LolbinCoverageCheck.ps1` — it predicts, via `Test-AppLockerPolicy`, which LOLBins
the effective policy **allows** (it executes none of them). Record the allowed list with each binary's
MITRE **T1218/T1127/T1216** ID. Then pick **one** benign demonstrator and run it by hand to produce a
real audit event: either run `src/BenignTask.proj` through `MSBuild.exe` (T1127.001), or compile
`src/BenignMarker.cs` and run it. Find the resulting **8002** with
`Get-AppLockerAuditEvents.ps1 -Match 'MSBuild|BenignMarker'`.

**Success condition.** A coverage table showing N LOLBins predicted **Allowed**, each tagged with its
ATT&CK ID, plus **one real 8002 event** from a benign LOLBin invocation you ran. You can state, in one
sentence, why the Executable collection logged *the LOLBin* but never saw the code it ran.

### Exercise 4 — Bypass class 2: an unsigned exe from a writable allowed path

**Scenario.** The default path rules trust all of `%WINDIR%`, but standard users can write to some
subfolders of it. Show that an unsigned binary runs from one.

**Tasks.** Using `configs/known-writable-under-allowed-paths.txt`, confirm (with `icacls` or the benign
write-test in that file) **one** directory under `%WINDIR%` you can write to as a standard user. Compile
`src/BenignMarker.cs` to `BenignMarker.exe`, copy it into that writable allowed folder, and run it from
there. Find its **8002** event and note the path. Then move it to a folder *not* under an allowed path
and observe the difference (**8003** audited — would be blocked).

**Success condition.** At least one **confirmed user-writable directory under `%WINDIR%`**, and a real
**8002 (allowed)** event for `BenignMarker.exe` running from inside it — proving the path rule trusted a
location a standard user controls. Bonus: the contrasting **8003** when run from a non-allowed path.

### Exercise 5 — Bypass class 3: the DLL (and script) rule-collection gap

**Scenario.** The DLL collection is off in a real default policy, so DLL loads are unrestricted; and the
Script collection does not cover every interpreter. Observe both gaps.

**Tasks.** First, remove the `Dll` `RuleCollection` from a copy of the baseline policy, re-apply it, and
run any program — confirm **no DLL (8002/8003) events** appear in the *EXE and DLL* log. Then re-apply
the full baseline (DLL collection present, AuditOnly), restart `AppIDSvc`, run a program again, and
confirm **DLL events now flow**. For the script gap, note which extensions the Script collection covers
(`.ps1 .bat .cmd .vbs .js`) and name two interpreters it does **not** (e.g. `mshta` running an `.hta`,
`regsvr32` fetching a `.sct` scriptlet) — you do not have to run these, just explain why they are out of
scope.

**Success condition.** Side-by-side evidence: **zero** DLL events with the collection absent, **DLL
events present** once it is enabled — demonstrating DLLs are unrestricted by default. Plus a one-line
statement of two interpreter paths the Script collection cannot see and why.

### Exercise 6 — Harden the policy and confirm the gaps close (Enforce)

**Scenario.** Turn your findings into a tighter policy and prove it stops what the baseline allowed.

**Tasks.** Author a hardened policy that: (a) adds explicit **Deny** rules for the LOLBins you flagged
in Exercise 3 that you do not need (Deny beats Allow); (b) addresses the writable-path gap from
Exercise 4 — either replace the Executable `%WINDIR%\*`/`%PROGRAMFILES%\*` path rules with **publisher**
rules, or add **Deny** path rules for the confirmed writable subfolders; (c) **enables** the DLL and
Script collections; and (d) sets the Executable (and Script) collections to **Enforce**. Apply it,
restart `AppIDSvc`, and **re-run the Exercise 3 and 4 demonstrators**.

**Success condition.** The previously-allowed invocations now produce **8004** (EXE) / **8007** (script)
**blocked** events: your denied LOLBin is blocked, and `BenignMarker.exe` no longer runs from the
writable folder. `Invoke-LolbinCoverageCheck.ps1` now predicts **Denied** for the LOLBins you blocked.
(On a non-Enterprise edition you cannot get the block; instead show `Test-AppLockerPolicy` flips to
**Denied** and say so explicitly.)

### Exercise 7 — Coverage matrix + WDAC comparison (capstone)

**Scenario.** Produce the report deliverable: which control owns which bypass class, and where WDAC
would do better than AppLocker.

**Tasks.** Build a matrix with one row per bypass class (trusted LOLBins, writable allowed paths, DLL
gap, script/interpreter gap, enforcement/delivery) giving: the **artefact**, the **audit event ID** you
observed (or would), the **hardening rule** you wrote in Exercise 6, whether you could **reproduce** the
block on this VM or only **reason** about it (be honest — non-Enterprise editions, and WDAC kernel
enforcement, are reasoned), and the **residual risk**. Then, using the **ConfigCI** module and/or the
WDAC Wizard, author a minimal **WDAC** policy in **audit** mode and state, for each bypass class,
whether WDAC closes it structurally (DLLs-on-by-default, signer-centric, admin-resistant when signed)
or still needs the **recommended block rules** (LOLBins). Note which WDAC guarantees your VM can
actually exercise (3076 audit events) versus only describe (signed-policy/HVCI).

**Success condition.** A complete 5-row matrix plus a short WDAC comparison, every row citing a concrete
artefact and event ID, every non-reproducible row explicitly marked **reasoned**, and a one-line verdict
per bypass class on whether AppLocker or WDAC is the right recommendation. This matrix is the module's
capstone artefact and the thing you would hand a defender.

## Teardown

Run `./scripts/Reset-Lab.ps1` (clears the local AppLocker policy to empty, returns `AppIDSvc` to its
default trigger-start state, removes benign marker files and the dropped demonstrator), then delete any
compiled `BenignMarker.exe`, or simply restore your clean snapshot. Confirm with
`Get-AppLockerStatus.ps1` (effective policy should be empty, nothing restricted).
