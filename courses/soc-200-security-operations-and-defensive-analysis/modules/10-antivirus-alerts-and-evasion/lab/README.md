# Lab: Antivirus Alerts and Evasion

Course: SOC-200, Module 10

## Goal

Read antivirus telemetry like an analyst. You will **generate real, benign Microsoft Defender alerts** on a
VM you own (EICAR, the AMSI test sample, a reversible exclusion change), **read the resulting 1116/1117 and
tamper events**, run a **true-positive vs false-positive** triage, and then — from small synthetic sample
logs — **recognise the telemetry fingerprints of obfuscation, in-memory execution and AMSI/defense
tampering** without ever performing an evasion.

Success is always **correct alert triage / fingerprint identification**: a specific event, field value,
Threat Name, Path scheme or decoded string you can point to, not "it looks bad." Several exercises have an
exact answer (a verdict, a Detection Source, a count, a decoded flag) you can check yourself in `answers/`.

## Two ways to run this lab

**Track A — your own Windows VM (recommended).** A disposable Windows 10 22H2 / 11 23H2 / Server 2022 VM you
own, with Microsoft Defender active. You will trigger genuine Defender detections with **benign** test
artifacts and watch the real alerts appear. Nothing malicious runs; you attack nothing; nothing leaves the
VM. This exercises the part that cannot be faked from a file: *doing the safe test and reading the real
event*.

**Track B — synthetic samples (no Windows needed).** If you cannot run a Windows VM, every "read and triage
the alert" exercise is solvable against `samples/` using `scripts/parse-samples.py` on Linux/macOS/WSL
(Python 3, standard library only). The samples are in the exact Windows Event XML shape that
`Get-WinEvent`/`wevtutil` emit.

> **Honesty.** Track A reproduces the *benign* detections for real (EICAR file, AMSI test sample, a
> reversible exclusion toggle). It deliberately does **not** reproduce a real obfuscated payload, an
> in-memory/injection bypass, or an AMSI patch — those require offensive tooling this course will not ship.
> Those three **evasion-fingerprint** exercises (6, 7, 8) are therefore read from the synthetic samples on
> both tracks, and the text says so. The samples describe one scenario on host `WS01`; they are fabricated
> lab data (RFC1918 IPs, invented names, an obviously-fake flag) and contain **no** malware and **no** EICAR
> or AMSI signature strings. Do not treat them as real IOCs.

## Requirements

- **Track A:** a Windows VM you own; local admin; Defender real-time protection on; Sysmon optional (for
  Exercises 7–8). Enable PowerShell **Script Block logging** (Module 02) to get 4104.
- **Track B:** Python 3.8+ on any OS. No internet, no admin.
- **Pinned versions:** Sysmon **v15.15** (Sysinternals, schema 4.90, optional); PowerShell **5.1** (in-box);
  in-box Event Viewer / `wevtutil` / `Get-WinEvent` and the in-box **Defender** PowerShell module
  (`Get-MpThreatDetection`, `Get-MpComputerStatus`, `Get-MpPreference`, `Set-MpPreference`).
- **Do NOT** upload anything produced here to VirusTotal or any third-party/online scanner. Keep all
  analysis on the VM.

## Lab files

```
lab/
├── README.md                      (this file)
├── sysmon/
│   └── sysmon-avdetect.xml         small Sysmon v15.15 config: EID 1,7,8,10,12/13 for evasion fingerprints
├── samples/                        SYNTHETIC Windows Event XML (Track B; one WS01 scenario)
│   ├── defender.xml                Windows Defender/Operational: 2000,1116,1117,1118,5007,5001,5013
│   └── powershell.xml              PowerShell/Operational: 4104 (benign + the deobfuscated cradle)
└── scripts/
    ├── parse-samples.py            cross-platform reader for samples/ (Track B)
    ├── Invoke-BenignAvTest.ps1     benign detection generator for your VM (Track A): -Eicar -Amsi -TamperDemo
    └── Get-DefenderTelemetry.ps1   read-only Defender/AMSI telemetry reader (Track A)
```

### Scenario in the samples (Track B) / to recognise (Track A)

```
  08:02  signatures updated (benign baseline)                 Defender 2000
  09:15  EICAR test file on disk, quarantined                 Defender 1116 -> 1117   [benign true positive]
  10:41  internal admin tool (PsExec) flagged, Allowed        Defender 1116 -> 1117   [false positive in context]
  11:07  obfuscated PowerShell caught in memory by AMSI       Defender 1116 (src=AMSI) + PowerShell 4104
  11:09  remediation FAILED - no file to quarantine           Defender 1118          [in-memory fingerprint]
  11:12  exclusion added for C:\Users\Public                  Defender 5007          [tamper T1562.001]
  11:13  real-time protection disabled                        Defender 5001          [tamper]
  11:40  Tamper Protection blocked a config change            Defender 5013          [thwarted tamper]
```

## Setup

### Track A (Windows VM)

1. Snapshot the clean VM (so you can revert at teardown).
2. Copy this `lab/` folder onto the VM.
3. Confirm Defender is live: `Get-MpComputerStatus | Select RealTimeProtectionEnabled,IsTamperProtected`.
4. (For Exercises 7–8) Install **Sysmon v15.15** with `sysmon\sysmon-avdetect.xml`, and confirm PowerShell
   Script Block logging is on (Module 02).

### Track B (samples)

1. Open a terminal in `lab/scripts/`.
2. Sanity check: `python3 parse-samples.py ../samples/defender.xml` should list 10 events. Add `--full` for
   all fields, `--id <n>` to filter by Event ID, `--where "Field=Value"` to match a field substring.

---

## Exercises

Ordered easy → hard; the last combines everything. Each states a measurable success condition. No solutions
here — see `answers/`.

### Exercise 1 — Make a real detection and read it (Track A) / know a healthy detection (Track B)

**Track A.** Run `.\scripts\Invoke-BenignAvTest.ps1 -Eicar`, then `.\scripts\Get-DefenderTelemetry.ps1
-Minutes 15`. **Success:** show the **1116** and the **1117** for the EICAR file and give, from the 1116,
its **Threat Name**, **Detection Source** and **Path**, and from the 1117 the **Action** and **Status**.

**Track B.** In `samples/defender.xml`, find the EICAR detection pair. **Success:** the two Event IDs, the
Threat Name, the Detection Source and the 1117 Action/Status.

### Exercise 2 — Anatomy of a 1116: read the triage fields

Take the EICAR 1116 and name the **five** fields that drive triage (Threat Name, Severity, Category, Path,
Detection Source) with their values, and state in one sentence what the **Path scheme** (`file:`) tells you
about how the threat was found. **Success:** correct five fields + a correct one-line reading of the scheme.

### Exercise 3 — True positive or false positive? The PsExec hit

A detection fired on `PsExec64.exe` under `C:\Program Files\CorpIT\AdminToolkit\`. **Success:** give the
**Threat Name** (and its prefix), state your **verdict** (TP/FP) with **two** pieces of evidence from the
event that justify it, note what the **1117 Action** was and why that is significant, and name the **one**
extra check you would do before closing it as a false positive. One sentence: why is Severity *not* the
basis for this verdict?

### Exercise 4 — The AMSI detection: obfuscation caught in memory

One detection has `Detection Source = AMSI`. **Success:** give its Event ID and Threat Name, explain what
the **`amsi:` Path scheme** and the **Process Name** together tell you (file vs in-memory; which host), and
state in one sentence why AMSI can catch this even though the attacker's command line was base64-encoded.

### Exercise 5 — Recover the behaviour the obfuscation hid

The AMSI detection says *that* something was malicious; now find *what it did*. In `samples/powershell.xml`
find the **4104** that corresponds to the 11:07 AMSI hit. **Success:** (a) the Event ID, (b) the decoded
behaviour in one line (what the script actually does), (c) the **destination URL** it would contact, and
(d) the **flag** string embedded in the script. One sentence: why does 4104 show readable text when the
command line only showed base64?

### Exercise 6 — In-memory fingerprint: the remediation that failed

Right after the AMSI detection there is a **1118**. **Success:** state what 1118 means, quote the field that
explains *why* the action failed, and explain in one sentence how "a threat detected with a non-`file:`
Path and a failed remediation" is a fingerprint of **in-memory / fileless** execution (T1055/T1620). Name
the **one** Sysmon Event ID (from `sysmon-avdetect.xml`) you would pull to corroborate injection.

### Exercise 7 — Tamper fingerprint: find the attempt to blind Defender

Three events in the scenario are defense-tampering (T1562.001). **Success:** list their **Event IDs** and,
for each, one line on what it shows (the **5007** value, the **5001** feature, the **5013** blocked
setting). State which of the three is **highest-fidelity** and why, and explain in one sentence why a newly
**added exclusion** immediately before execution is a classic pre-attack move. (Track A: optionally
reproduce the 5007/5013 safely with `Invoke-BenignAvTest.ps1 -TamperDemo` and read it back.)

### Exercise 8 — Capstone: triage the whole scenario and write the verdicts

Combine both sample sources (Track B: pass `samples/*.xml` to `parse-samples.py`; Track A: use
`Get-DefenderTelemetry.ps1 -IncludePowerShell`) and produce a single chronological triage table. **Success:**
a table (time, source+Event ID, one-line meaning, **verdict**: benign-test / false-positive /
true-positive-evasion) covering all eight scenario events, followed by (a) which **three** events form one
evasion chain and what each stage is (obfuscation → in-memory → tamper), (b) which **MITRE** technique each
of those three maps to, and (c) an honest statement of what the telemetry does **and does not** prove about
whether the 11:07 AMSI hit and the 11:12 exclusion are the *same* operation. Report the flag from Exercise 5.

---

## Teardown / reset

**Track A.** Revert the VM to the clean snapshot. To undo in place: quarantined test files are already
removed by Defender (confirm with `Get-MpThreatDetection`); `Invoke-BenignAvTest.ps1 -TamperDemo` already
removed its exclusion (verify with `Get-MpPreference | Select ExclusionPath`); if you disabled real-time
protection manually, re-enable it (`Set-MpPreference -DisableRealtimeMonitoring $false`); remove Sysmon with
`Sysmon64.exe -u` if you installed it.

**Track B.** Nothing to tear down — the samples are read-only files. Delete the repo clone if you wish.
