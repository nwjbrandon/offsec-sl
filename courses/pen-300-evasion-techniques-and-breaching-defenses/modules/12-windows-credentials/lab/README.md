# Lab: Windows Credentials

Course: PEN-300, Module 12 · Builds on the Module 10 lab (a Windows VM you own with admin access) and
the Module 06 detection-first discipline (Sysmon, telemetry-before-trust).

This lab is **detection-first and protection-first.** You do not dump any credential store. You build
and fire **detections** (Sysmon EID 10 on `lsass.exe`, LSASS/registry access auditing) and apply and
**verify protections** (Credential Guard, LSASS `RunAsPPL`, Defender ASR, WDigest off) against a
*benign, inert* probe you run on a Windows VM you own. Every exercise's success condition is **a
detection firing or a protection blocking/logging the benign probe** — never a secret being
extracted. None of the provided code reads, copies or dumps credential memory or any hive.

> Legal/ethical scope: a local VM you own, Microsoft Defender only, no third-party or cloud scanner,
> no uploads anywhere. No real credential-dumping tool is used or required.

## Goal

Given the six credential stores from `content.md` (SAM, LSASS memory, LSA secrets, DCC2, DPAPI,
Kerberos tickets), prove you can: confirm the telemetry and protections are live; generate and detect
the headline LSASS-access artefact (Sysmon Event 10 and its `GrantedAccess` mask) without dumping
anything; verify `RunAsPPL` actually protects LSASS; reason about on-disk-hive and DPAPI detections;
and assemble a store→detection→protection matrix fit for a report.

## Requirements

Host: 8 GB RAM free, ~60 GB disk, virtualization enabled (nested VBS if you want to test Credential
Guard — see Exercise 6, and be honest if your stack cannot expose it).

Guest VM (you own it):

- **Windows 11 24H2** (or 23H2 / Windows 10 22H2), fully updated, **Microsoft Defender Antivirus
  on**. Pin the versions in Exercise 1.
- **PowerShell 5.1** (built in); PowerShell 7.4 optional.
- **.NET Framework 4.8** (built in) — the probe scripts compile C# inline via `Add-Type`.
- **Sysmon v15.15** (Sysinternals) — install in Exercise 2 with the provided config.
- **Process Explorer** (Sysinternals, latest) — optional, to eyeball LSASS protection.
- Local **admin / SeDebugPrivilege**. Credential Guard testing needs a VM whose firmware exposes VBS.
- Snapshot the VM **before** you start and again after setup.

Provided files (this directory):

```
lab/
  README.md                              (this file)
  configs/sysmon-cred-access.xml          focused Sysmon config (events 1,7,10,12/13,25)
  scripts/Get-CredentialTelemetryStatus.ps1   READ-ONLY: confirm sources + protections live, record versions
  scripts/Enable-CredentialProtections.ps1    elevated: turn ON auditing, WDigest off, ASR, RunAsPPL, (opt) CG
  scripts/Invoke-BenignLsassHandleProbe.ps1    BENIGN+INERT: opens an lsass handle to generate EID 10 (never reads memory)
  scripts/Get-LsassProtectionStatus.ps1        READ-ONLY: verify LSASS is actually PPL (PsProtectedSignerLsa)
  scripts/Watch-CredentialEvents.ps1           READ-ONLY: pull recent EID 10 / 1 / 13 / 4688 / 4663 / 4769
  scripts/Reset-Lab.ps1                        teardown
```

## Environment diagram

```
   ┌──────────────────────── Windows VM you own (Defender ON) ────────────────────────┐
   │                                                                                    │
   │  DETECTION SOURCES (you enable these in Ex.1-2)                                     │
   │    - Sysmon v15.15 (kernel driver)   -> EID 10 (lsass access), 1, 7, 12/13, 25      │
   │    - Audit policy (SACL/cmdline)     -> Security 4688, 4656/4663, 4769              │
   │    - Defender real-time + ASR        -> block-LSASS-theft rule                       │
   │                                                                                     │
   │  PROTECTIONS (you apply + verify in Ex.5-6)                                          │
   │    - RunAsPPL        -> LSASS as Protected Process Light (blocks the handle)         │
   │    - Credential Guard-> VBS-isolated LSA (makes a read useless)  [hardware permitting]│
   │    - WDigest off     -> no plaintext cached in LSASS                                  │
   │                                                                                      │
   │  BENIGN PROBE (you run it; it produces telemetry, never a secret)                     │
   │    - Invoke-BenignLsassHandleProbe.ps1  OpenProcess(lsass) ─► Sysmon EID 10 detects    │
   │         (default = benign 0x1000 mask; -RequestVmRead = 0x1010, blocked by PPL)        │
   └────────────────────────────────────────────────────────────────────────────────────┘
      Everything stays on this VM. Nothing is uploaded. No credential store is ever read or dumped.
```

## Setup

1. Snapshot the clean VM.
2. Open an **elevated** PowerShell in this `lab/` directory.
3. `./scripts/Get-CredentialTelemetryStatus.ps1` — record the starting state and versions.
4. Install Sysmon: `sysmon -accepteula -i ./configs/sysmon-cred-access.xml`.
5. `./scripts/Enable-CredentialProtections.ps1` (add `-CredentialGuard` to also configure CG), then
   **reboot** (RunAsPPL and Credential Guard only take effect after a reboot).
6. After reboot: `./scripts/Get-CredentialTelemetryStatus.ps1` and
   `./scripts/Get-LsassProtectionStatus.ps1` — confirm each source and protection reads as expected
   and record versions. Snapshot again ("lab-ready").

Reset at any time with `./scripts/Reset-Lab.ps1` (then reboot) or by restoring the clean snapshot.

## Exercises

Each exercise gives a scenario and a measurable success condition. No solutions here — see
`answers/`. Record, for every result, the Defender/engine/Sysmon versions and the protection state, as
in Module 06's matrix discipline.

### Exercise 1 — Prove the telemetry and protections are live (baseline)

**Scenario.** A detection you cannot trust is worse than none, and a protection you believe is on but
is not is worse still. Establish the real state before measuring anything.

**Tasks.** Run `Get-CredentialTelemetryStatus.ps1`. Produce one concrete event per source and find it:
launch `notepad.exe` and locate its **Sysmon Event 1**; confirm Defender real-time and the ASR rule
state; confirm whether `RunAsPPL`/Credential Guard are configured and whether they are *running*.

**Success condition.** A table in your notes showing, for each source and each protection, (a) its
ON/OFF/NOT-SET state, (b) one concrete event or status value you observed, and (c) the version string.
Any source you need that is off, you enable before proceeding.

### Exercise 2 — Map the six stores to their locations and privileges

**Scenario.** Before detecting theft you must be able to point at each store. This is a *reconnaissance
of your own defences*, not an attack.

**Tasks.** Without reading any secret, confirm the *existence and ACL* of each store on your VM: the
`SAM`/`SECURITY` hive files under `C:\Windows\System32\config\` (note you cannot read them as
Administrator — that is the point); the `HKLM\SAM`/`HKLM\SECURITY` keys (note SYSTEM-only); a user's
DPAPI `...\AppData\Roaming\Microsoft\Protect\<SID>\` directory; and that `lsass.exe` is running. For
each, record what privilege a read would need.

**Success condition.** A six-row table (SAM, LSASS, LSA secrets, DCC2, DPAPI, Kerberos tickets) with
*location*, *privilege required*, and *secret format* — matching `content.md`'s map, confirmed against
your own VM. No secret is read.

### Exercise 3 — Detect the LSASS-access artefact (Sysmon Event 10) with a benign probe

**Scenario.** Every LSASS-memory attack funnels to one artefact: a handle opened to `lsass.exe` with
memory-read rights. Prove you can detect it without any dumper.

**Tasks.** Run `Invoke-BenignLsassHandleProbe.ps1` (default, benign `0x1000` mask). Then run it with
`-RequestVmRead` (the `0x1010` "dumper" mask). After each, use `Watch-CredentialEvents.ps1` (or Event
Viewer) to find the resulting **Sysmon Event 10** and read its `SourceImage` and `GrantedAccess`
fields. Compare the two masks.

**Success condition.** Two Event 10 records attributable to the probe, one showing the benign mask and
one showing (or being *denied* — see Exercise 5) the memory-read mask. You can state which
`GrantedAccess` values (`0x1010`/`0x1410`/`0x1438`) are the high-signal ones and write the detection
as "`TargetImage` ends `\lsass.exe` AND memory-read mask AND non-baselined `SourceImage`." No LSASS
memory is read at any point.

### Exercise 4 — Baseline the legitimate LSASS openers

**Scenario.** The Event 10 rule drowns in noise unless you baseline who *legitimately* opens LSASS.

**Tasks.** With Sysmon running, collect Event 10 records over a few minutes of normal use (open Task
Manager, let Defender run, open Process Explorer). Build the list of legitimate `SourceImage` values
and the masks they use. Then contrast your probe's record against that baseline.

**Success condition.** A baseline table of legitimate LSASS openers (image + typical mask) for your
VM, and a one-paragraph note explaining why the discriminator is **`SourceImage` + memory-read mask**,
not the mere existence of a handle — citing at least two benign openers you observed.

### Exercise 5 — Apply and verify `RunAsPPL` (protection, not detection)

**Scenario.** The durable control for LSASS reads is to make the handle itself unobtainable. Verify it
really works.

**Tasks.** Ensure `Enable-CredentialProtections.ps1` has set `RunAsPPL` and that you **rebooted**.
Confirm LSASS is actually protected with `Get-LsassProtectionStatus.ps1` (expect
`PsProtectedSignerLsa-Light`) and/or Process Explorer. Re-run
`Invoke-BenignLsassHandleProbe.ps1 -RequestVmRead` and observe the result.

**Success condition.** `Get-LsassProtectionStatus.ps1` reports LSASS as PPL, and the `-RequestVmRead`
probe is **blocked / down-granted** (its `OpenProcess` for memory-read rights fails) — you have
verified the protection a real dumper would hit. Record whether any driver/feature broke after
enabling PPL.

### Exercise 6 — Credential Guard: verify running state, reason about coverage

**Scenario.** Credential Guard moves LSASS's derived secrets into VBS isolation — *if your hardware
supports it*. Determine what your VM actually provides and reason about the gap.

**Tasks.** If you passed `-CredentialGuard` to the enable script and rebooted, check
`Win32_DeviceGuard.SecurityServicesRunning` (via `Get-CredentialTelemetryStatus.ps1`) for Credential
Guard = running. Whether or not it starts, write the **coverage statement**: list exactly which of the
six stores Credential Guard protects and which it does **not** (SAM, LSA secrets, DCC2, DPAPI master
keys on disk).

**Success condition.** A recorded CG running-state (running / not-exposed-by-this-VM — be honest), and
a correct coverage statement naming the stores CG does and does not protect, with one sentence on why
the on-disk stores still need auditing + hygiene.

### Exercise 7 — Reason about on-disk-hive and DPAPI detections

**Scenario.** Not every store is reachable from the benign LSASS probe. Build the *detection logic*
for the on-disk stores you will not dump.

**Tasks.** Using the Sysmon schema and Security-log docs, write (do not execute any extraction) the
rule logic you would use to detect: SAM-hive theft (`reg save HKLM\SAM`/VSS shadow / `config\SAM`
read), LSA-secret access (`HKLM\SECURITY\Policy\Secrets`), DCC2 access (`HKLM\SECURITY\Cache`), and
DPAPI master-key access (`...\Protect\<SID>\`). For each, name the event ID and one known false
positive. Optionally generate the *benign* half of one (e.g. `reg save HKLM\SAM nul` fails without
SYSTEM — observe the Event 1/4688 command line regardless).

**Success condition.** Four written detection rules (SAM, LSA secrets, DCC2, DPAPI), each citing a
concrete data source/event ID, the trigger, and a known false positive. At least one corroborated by a
real Event 1/4688 command-line record you produced benignly.

### Exercise 8 — Build the store → detection → protection matrix (capstone)

**Scenario.** Produce the report deliverable: a matrix telling a blue team, for each credential store,
how its theft is seen and how its cost is raised.

**Tasks.** For each of the six stores in `content.md`, fill a row with: the **attack class** (ATT&CK
ID), the **unavoidable artefact**, the **data source** you used or would use on this VM, the
**detection rule** (from Exercises 3–7), the **protection** you applied/verified or would apply,
whether you could **reproduce** the detection/protection on this VM or only reason about it (be honest
— e.g. Credential Guard if your VM cannot expose VBS, EDR call-stack context), and a **known false
positive**. Conclude with the ranked hardening list (Credential Guard, `RunAsPPL`, ASR, auditing,
credential hygiene, WDigest/AES) and one sentence on what each actually stops.

**Success condition.** A complete 6-row matrix plus hardening ranking, every row citing a concrete
artefact and data source, every non-reproducible row explicitly marked as reasoned. This matrix is the
module's capstone artefact and the thing you would hand a defender.

## Teardown

Run `./scripts/Reset-Lab.ps1` (uninstalls Sysmon, disables the ASR rule, removes RunAsPPL/Credential
Guard config, re-asserts WDigest=0) and **reboot** to drop PPL/CG, or simply restore your clean
snapshot. Delete any compiled probe artefacts. Confirm with `Get-CredentialTelemetryStatus.ps1`.
