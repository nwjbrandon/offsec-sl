# Lab: Windows Client-Side Attacks (detection)

Course: SOC-200, Module 04 · Builds on Module 02 (enabling Windows/Sysmon logging, reading a process)
and Module 03 (reading an exploited host). Module 03 was the attacker hitting a *service*; here the
attacker hits a *user*, so the evidence moves into the **endpoint process tree** and you learn to read it.

This lab is **build-then-detect and defensive.** You generate **benign, representative** client-side
telemetry — a macro that launches `calc.exe`, a script host that pops Notepad, a shortcut that starts
PowerShell, a file tagged with Mark-of-the-Web — then do the SOC analyst's job: **reconstruct the
parent-child chain, triage it, and write/fire the detection.** Nothing here is a real attack; the only
"payloads" are `calc.exe` and `notepad.exe`.

> Legal/ethical scope: everything runs on **a Windows VM you own and can snapshot**, or against the
> **synthetic sample logs in `samples/`** (generated for this course — no VM required). No file here is a
> weaponised payload; no step touches a third-party system or the internet. The IPs/URLs in the sample
> logs (`203.0.113.x`, `198.51.100.x`, `192.0.2.x`, `*.test`) are RFC-5737 / RFC-6761 documentation
> values that route nowhere.

## Two ways to run this lab

- **Path A — synthetic logs (no VM, fully reproducible).** Everything except Exercises 2-3 can be done
  by pointing `Watch-ClientSideChains.ps1` at `samples/*.jsonl` on any box with **PowerShell 7.x**
  (Windows, Linux or macOS). Start here if you have no Windows VM.
- **Path B — your own Windows VM (live telemetry).** Generate the telemetry yourself and read it from the
  real event logs. Richer, and the only way to see Exercises 2-3 fire live.

### Requirements

- **Path A:** PowerShell 7.x on any OS. ~5 min. No admin.
- **Path B:** a Windows 10/11 VM **you own** (Microsoft Evaluation Center ISO is fine, ~180-day eval),
  2 vCPU / 4 GB RAM, able to snapshot. **Sysmon v15.15** (Sysinternals). **PowerShell 5.1** (built in).
  Microsoft Defender on. Microsoft Office is **optional** (only Exercise 2's live macro needs it; the
  macro shape is also in the sample logs).

> Honest reproducibility note. On a current, fully-patched Office, **internet macros are blocked by
> default** (March 2022+): a downloaded `.docm` shows a red security banner with *no* "Enable Content"
> button, so the live Office→shell chain (Exercise 2) **may not fire** without you deliberately lowering
> Trust Center settings on your own VM. That block is the point of §7 in `content.md` — so if it won't
> fire, that is a *correct* defensive outcome, and you use `samples/sysmon-clientside.jsonl` (which
> contains the macro chain) to practise the detection instead.

### Provided files (this directory)

```
lab/
  README.md                                 (this file)
  configs/
    sysmon-clientside.xml                   focused Sysmon config (EID 1,3,11,15,22)
  scripts/
    Get-ClientSideTelemetryStatus.ps1       READ-ONLY: is every source live? record versions
    Enable-ClientSideAuditing.ps1           ELEVATED: turn on 4688+cmdline, PS 4104
    New-BenignClientSideTelemetry.ps1       BENIGN generator (calc/notepad, MOTW file) - your VM
    Watch-ClientSideChains.ps1              READ-ONLY detections R1-R6 (live OR -SamplePath)
    Reset-Lab.ps1                           remove benign artefacts
  samples/                                  synthetic telemetry generated for this course
    sysmon-clientside.jsonl                 process/file/stream events: 5 chains + benign noise
    powershell-4104.jsonl                   decoded script blocks for the chains above
    security-4688.jsonl                     the same chains as Security 4688 (no ProcessGuid)
    BenignMacro.vba                          Document_Open -> Shell "calc.exe"  (telemetry gen)
    benign-dropper.vbs                       WScript.Shell.Run "notepad.exe"
    benign.hta                               mshta -> notepad.exe
```

## Environment diagram

```
  ┌──────── Windows VM you own (Path B) ─────────┐        ┌──── samples/ (Path A, no VM) ────┐
  │  user double-click  ──►  benign generator    │        │  sysmon-clientside.jsonl         │
  │     explorer / Word / wscript / mshta        │        │  powershell-4104.jsonl           │
  │             │ spawns (benign)                │        │  security-4688.jsonl             │
  │             ▼                                │        │                                  │
  │     calc.exe / notepad.exe   + MOTW file     │        │  5 malicious-shaped chains +     │
  │             │ logged by                      │        │  benign noise to triage against  │
  │             ▼                                │        └──────────────┬───────────────────┘
  │  Sysmon(1,3,11,15,22) · 4688 · PS 4104       │                       │
  └──────────────────────┬───────────────────────┘                       │
                          ▼                                               ▼
                 Watch-ClientSideChains.ps1  (rules R1-R6)  ◄─── same rules, both paths
```

## Setup

**Path A (synthetic):** nothing to install beyond PowerShell 7.x. Skip to Exercise 1 using
`-SamplePath .\samples\sysmon-clientside.jsonl`.

**Path B (your VM):**
1. Snapshot the VM clean.
2. Elevated PowerShell in this `lab/` dir: `sysmon -accepteula -i .\configs\sysmon-clientside.xml`.
3. `.\scripts\Enable-ClientSideAuditing.ps1`, then `.\scripts\Get-ClientSideTelemetryStatus.ps1` —
   confirm every source reads **ON** and record versions.
4. Snapshot again ("lab-ready"). Reset between runs with `.\scripts\Reset-Lab.ps1` or restore this snapshot.

## Exercises

Each exercise gives a scenario and a measurable success condition. **No solutions here — see `answers/`.**
For every result, record the exact event IDs and fields you matched on, as in Module 02's discipline.
Where an exercise says "(Path A/B)", it tells you which run mode it applies to.

### Exercise 1 — Triage the sample set: find every chain (Path A or B)

**Scenario.** A day's worth of endpoint telemetry has landed in `samples/sysmon-clientside.jsonl`. It
contains several client-side chains hidden among benign activity.

**Tasks.** Run `.\scripts\Watch-ClientSideChains.ps1 -SamplePath .\samples\sysmon-clientside.jsonl`. For
**each** detection it prints, write down: the rule (R1-R6), the full parent→child→grandchild chain
(reconstruct it yourself from `ProcessGuid`/`ParentProcessGuid`, do not just trust the tool), the user,
and the one field that proves it malicious.

**Success.** You have identified **five distinct attack chains** (macro, script-dropper, HTA, LNK/cradle,
and the download-context), named the vector for each, and listed the **three benign events** the tool
correctly did *not* alert on — and can say *why* each benign one is benign.

### Exercise 2 — Generate and detect the Office-macro shape (Path B; Path A fallback)

**Scenario.** You must prove you can produce and recognise the highest-fidelity client-side signature:
an Office app as the parent of an interpreter.

**Tasks (Path B).** On your VM, put `samples\BenignMacro.vba` into a `.docm` you create (steps in the
file header), open it, Enable Content → `calc.exe` launches. Then
`.\scripts\Watch-ClientSideChains.ps1 -Minutes 10`.
**If internet-macro blocking prevents it** (expected on patched Office — see the honesty note), record
*that* as your finding and switch to Path A: isolate the `WINWORD.EXE → cmd.exe → powershell.exe` chain
in the sample log instead.

**Success.** Either a live Sysmon EID 1 with `ParentImage=…WINWORD.EXE` and an interpreter `Image`, **or**
a written explanation of why the macro was blocked plus the identified chain from the sample. Name the
rule that fires (R1) and state its false-positive rate.

### Exercise 3 — Generate and detect LNK + Mark-of-the-Web (Path B)

**Scenario.** A shortcut disguised as a report, plus a file that came from the internet.

**Tasks.** Run `.\scripts\New-BenignClientSideTelemetry.ps1 -Scenario Lnk,Motw` (or `-Scenario All`).
Then hunt the last 10 minutes. Identify the `explorer.exe → powershell.exe` edge from the `.lnk`, and the
`Zone.Identifier` (ZoneId=3) stream on the Downloads file.

**Success.** You can show the LNK chain (R3) **and** the MOTW stream (R6, Sysmon EID 15), and explain in
one sentence why correlating the two (delivery → execution) raises the severity of either alone.

### Exercise 4 — Command line vs. intent: decode the dropper (Path A or B)

**Scenario.** Two of the chains hand off to `powershell.exe` with a base64 `-EncodedCommand`. The command
line proves *hiding*; it does not prove *intent*.

**Tasks.** For the `WINWORD → cmd → powershell -enc …` chain, (a) note what the Sysmon/4688 command line
alone tells you, then (b) open `samples/powershell-4104.jsonl` and find the matching script block
(join on `ProcessId`). State what the decoded script actually does. Repeat for the `wscript` dropper.
Then find the **benign** 4104 entries and explain why decoding them yields *no* alert.

**Success.** You can present, for each encoded chain, the command line (technique) **beside** the 4104
script block (intent = a `DownloadString`/`BitsTransfer` cradle), and you did not misclassify either
benign 4104 entry (the inventory script, the dev `Get-ChildItem`).

### Exercise 5 — Same attack, weaker telemetry: 4688 only (Path A)

**Scenario.** A second environment has **no Sysmon** — only Security 4688, and some hosts lack command
line capture.

**Tasks.** Using only `samples/security-4688.jsonl`, reconstruct the same chains. Note which fields you
*lose* versus Sysmon (`ProcessGuid`, `Hashes`, `OriginalFileName`) and how you now join parent↔child.
Identify which single benign 4688 event (parent `taskeng.exe`) must **not** alert, and why.

**Success.** A short written comparison: for each chain, the 4688 fields that still carry the detection,
the Sysmon fields you lost, and the join strategy you used without `ProcessGuid`.

### Exercise 6 — Write a detection and prove it (plus one ASR mapping) (Path A or B)

**Scenario.** Convert your findings into a reusable rule and a prevention recommendation.

**Tasks.** Pick one vector. Write its detection as a Sigma-style or KQL/EQL pseudo-rule (condition,
severity, and at least two realistic false positives and how you'd suppress them). Prove it by showing it
fires on the matching sample event and stays silent on the benign noise (you may extend
`Watch-ClientSideChains.ps1`). Then name the **ASR rule GUID** that would have *blocked* this vector and
state what Audit-mode event it emits.

**Success.** A written rule (condition + severity + FPs), a demonstration that it fires on the true
positive and not on the benign events, and the correct ASR GUID + Audit event for that vector.

### Exercise 7 (capstone) — Full triage report for the day's telemetry (Path A or B)

**Scenario.** Management wants a one-page analyst report on the `samples/` telemetry (or your Path B
captures).

**Tasks.** Produce: (1) a chain → vector → MITRE technique → rule → FP table for all five attack chains;
(2) the decoded intent of every encoded command (from 4104); (3) the delivery story (which MOTW file ties
to which user/chain); (4) a prioritised set of mitigations (parent-child analytics, specific ASR GUIDs,
macro hardening, MOTW/Protected View) mapped to the chains they stop; (5) an explicit list of the benign
events and why they were not escalated.

**Success.** The report accounts for **every** attack chain and **every** benign event in the data,
decodes all obfuscation, and each mitigation is tied to the specific chain it defeats — no false positives
escalated, no true positive missed.

## Teardown / reset

- Path A: nothing to undo (read-only).
- Path B: `.\scripts\Reset-Lab.ps1` to clear the benign `.lnk`/lure files and close calc/notepad, or
  restore the "lab-ready" snapshot to also revert Sysmon/auditing. The `samples/` files are reusable —
  leave them.
