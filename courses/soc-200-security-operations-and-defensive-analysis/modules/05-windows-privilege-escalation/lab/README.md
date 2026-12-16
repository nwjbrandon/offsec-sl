# Lab: Windows Privilege Escalation — Detection

Course: SOC-200, Module 05 · Builds on Module 02's endpoint telemetry model (processes, tokens,
integrity levels, Security log, Sysmon) and the two foothold shapes from Modules 03–04.

This lab is **build-then-detect** and **defensive**. On **a Windows VM you own**, you turn on the right
auditing, generate *benign* telemetry that has the **same shape** as each escalation family in
`content.md`, then find and triage it. Where running a stand-in is awkward (LSASS access, a vulnerable
driver), you triage **synthetic sample logs** in `samples/` instead. Every exercise's success condition
is **an event you located or a detection you wrote and fired** — never a host you left escalated.

> **Legal / safety scope.** Everything runs on a **local Windows VM you built and own** (evaluation
> edition), snapshotted first, or against the `samples/` files. Nothing targets a machine, account or
> service you do not own; nothing is uploaded. The provided scripts are **defensive**: they enable
> auditing, read logs, or emit *benign* representative events (a never-started service with a spaced
> path, a `whoami` task, a planted-then-removed registry value, a labelled named pipe). **No working
> privilege-escalation exploit is shipped.**

## Goal

Prove you can: confirm the escalation telemetry is actually live on a host; generate benign telemetry of
each family and locate it; triage a mixed sample log to separate real escalation from benign
administration; and assemble a **technique → artefact → data source → detection → mitigation** matrix,
honestly marking which rows you **reproduced** on your VM and which are **[reasoned from samples]**.

## Requirements

Host / VM (pick what your machine can run):

- **A Windows 10/11 Enterprise *evaluation* VM** (or Windows Server 2019/2022 eval), 4 GB+ RAM, that you
  built yourself and can **snapshot**. The eval clock runs; do not redistribute the image. Record the
  exact build (`winver`).
- Local admin on that VM (needed to enable auditing and run the benign generator). **Snapshot before
  you start.**
- **No VM?** Every triage exercise (2 is the exception) can be completed against the `samples/` logs
  with any text editor / `grep` / `Select-String`. The success conditions are written so the sample
  path is first-class.

Software (pin these):

- **Sysmon v15.15** (Sysinternals) with the provided `configs/sysmon-privesc.xml` (schema 4.90).
- **PowerShell 5.1** (built in) and **auditpol.exe** (built in).
- Optional: **AccessChk** (Sysinternals, latest) for service/DACL triage; **Event Viewer** / `wevtutil`.

Provided files (this directory — **defensive only**):

```
lab/
  configs/
    sysmon-privesc.xml              # pinned Sysmon config tuned to the escalation events
  scripts/
    Enable-PrivescAuditing.ps1      # turn on the audit subcategories + 4688 cmdline (elevated)
    Get-PrivescTelemetryStatus.ps1  # READ-ONLY: is the telemetry live?
    Watch-PrivescEvents.ps1         # READ-ONLY: pull + decode the recent escalation events
    New-BenignPrivescTelemetry.ps1  # emit BENIGN events of each family (tagged LABSIM-PRIVESC)
    Reset-Lab.ps1                   # undo what the generator created
  samples/
    sysmon-privesc-sample.log       # synthetic Sysmon events (benign + escalation)
    security-system-privesc-sample.log  # synthetic Security/System events (correlates)
```

## Network / host diagram

```
   Your workstation (host OS)
        │  snapshot before starting
        ▼
  ┌───────────────────────────────────────────────┐
  │  Windows VM you own (eval)                      │
  │   Security log  +  System log  +  Sysmon        │
  │   scripts: enable -> status -> generate -> watch│
  └───────────────────────────────────────────────┘
        OR (no VM):  samples/*.log  ->  text triage
```

## Exercises

Ordered easy → hard. Each gives a scenario and a measurable success condition; no solutions here (see
`../answers/`).

### Exercise 1 — Prove the telemetry is live (VM)

Scenario: you cannot detect what was never recorded. Baseline, enable, re-check.

1. Run `.\scripts\Get-PrivescTelemetryStatus.ps1` (baseline).
2. Run `.\scripts\Enable-PrivescAuditing.ps1`, then install Sysmon with the provided config.
3. Run the status script again.

**Success:** a table showing — for each of {Process Creation / 4688 cmdline, Sensitive Privilege Use,
Security System Extension, Other Object Access, Sysmon service} — `ON`, plus your VM build string. You
can explain why `NOT-SET` means "no trace", not "safe".

### Exercise 2 — Generate and find benign telemetry (VM)

Scenario: you will create one benign event of each family and prove you can locate exactly what you made.

1. Run `.\scripts\New-BenignPrivescTelemetry.ps1` (add `-Elevate` to also produce the consented-elevation
   contrast case).
2. Triage with `.\scripts\Watch-PrivescEvents.ps1 -Minutes 15 -OnlyLabSim`.

**Success:** you locate, with their event IDs, the five artefacts the generator produced — the
unquoted-spaced **service** (7045/4697), the SYSTEM **scheduled task** (4698), the **UAC-hijack
registry** write (Sysmon 13), the **named pipe** (Sysmon 17/18), and (if `-Elevate`) the High-integrity
**child** (Sysmon 1) — and state for each the field that gives it away. Then run `Reset-Lab.ps1`.

### Exercise 3 — Service misconfiguration (samples or VM)

Scenario: triage the two `7045` service installs in `samples/security-system-privesc-sample.log`.

**Success:** you identify which service install is the escalation risk and name the exact field that
makes it so; you state the one-line mitigation; you explain what a follow-on **Sysmon 1** event would
have to show to confirm the hijack fired.

### Exercise 4 — Scheduled-task abuse (samples)

Scenario: two `4698` events in the Security sample — one benign, one abuse.

**Success:** you pick the abusive task and justify it from **three** fields of its `TaskContent` XML
(run-as principal, command/arguments, trigger), and name the benign one's disqualifying features. State
the mitigation.

### Exercise 5 — Token impersonation / "potato" (samples)

Scenario: reconstruct the `WIN2019-WEB01` escalation from the correlated samples.

**Success:** you lay out the event chain in order (web-shell `cmd` → Sysmon 17 → Sysmon 18 → the
SYSTEM-integrity child in Sysmon 1 **and** Security 4688 → LSASS access in Sysmon 10 → the 4672 privilege
grant), name the **account+integrity jump** as the decisive artefact, and identify the one privilege
(`SeImpersonatePrivilege`) whose presence made it possible. Distinguish the **benign** Defender LSASS
access from the malicious one by **source image and access mask**.

### Exercise 6 — UAC bypass (samples)

Scenario: `WIN10-WRK07` shows both a UAC bypass and a legitimate elevation.

**Success:** you identify the bypass from the paired **Sysmon 13** registry writes plus the
`fodhelper.exe → cmd.exe` High-integrity child, and you explain precisely how the **benign**
`consent.exe → cmd.exe` elevation differs (the consent event in the lineage). State the single
configuration change that removes the bypass's precondition.

### Exercise 7 — Write a detection and fire it (VM, or pseudo-rule against samples)

Scenario: turn one family's artefact into a reusable detection.

1. Write a detection for the **named-pipe + integrity-jump** potato pattern **or** the
   **UAC-hijack-key + auto-elevate-child** pattern: as a `Get-WinEvent` filter / Sysmon correlation on
   your VM, or as a pseudo-SIEM rule (fields + condition) evaluated against `samples/`.
2. Fire it: on the VM, re-run `New-BenignPrivescTelemetry.ps1` and confirm your rule matches the benign
   stand-in; against samples, confirm it flags the real event and **not** the benign contrast case.

**Success:** a written rule, a true-positive hit, and a stated reason it does **not** fire on the benign
contrast (consented elevation / Defender LSASS / OS task).

### Exercise 8 — Capstone: the escalation matrix

Scenario: combine everything into the deliverable a report would carry.

**Success:** a table with one row per family (service, task, token/potato, UAC bypass, BYOVD) and
columns **technique → MITRE ID → unavoidable artefact → data source/event ID → detection logic →
mitigation**, each row marked **[reproduced]** (Exercises 2–7 on your VM) or **[reasoned from samples]**
(e.g. BYOVD driver load, LSASS access). Map IDs to **T1068 / T1134 / T1548(.002) / T1543.003 /
T1053.005**.

## Teardown / reset

- On the VM: `.\scripts\Reset-Lab.ps1` removes the generated service, task, registry key and temp file.
  It intentionally does **not** clear the event logs (that telemetry is the exercise).
- Surest reset: **revert the VM snapshot** you took before Exercise 1.
- The `samples/` files are read-only inputs — nothing to clean up.
