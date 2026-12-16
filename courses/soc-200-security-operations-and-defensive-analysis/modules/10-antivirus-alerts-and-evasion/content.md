# Antivirus Alerts and Evasion

Course: SOC-200, Module 10 · Level 200 (OSDA) · Builds on Module 01 (attacker phases), Module 02 (Windows
endpoint telemetry — the Security log, Sysmon, PowerShell Script Block logging **4104**, `ProcessGuid`),
Module 04 (the Office → interpreter **process tree**), Module 05 (integrity levels) and Module 06
(the **baseline-and-diff** mindset and registry telemetry). Module 09 taught you to read the attacker's
*network* noise; this module reads the **endpoint antivirus** signal — the alert the AV engine itself
raises, and what the attacker does to stop it being raised.

This is a **defensive (OSDA) module.** OffSec's official description is written from the attacker's chair
("use advanced methods for evading antivirus… payload obfuscation and exploit customization"). Your job is
the mirror image: **read the antivirus alert, decide whether it is a true or false positive, and recognise
the *telemetry fingerprint* of an evasion attempt** — obfuscation, in-memory execution, AMSI tampering —
**from the logs the evasion leaves behind.** You will not write a single AV bypass. Evasion is explained
here only at the level needed to *detect* it: what the attacker is trying to do, and what that attempt
looks like in Microsoft Defender, AMSI and Sysmon telemetry.

> Scope and honesty. Nothing in this module is a working bypass, and no malware is shipped. The only things
> you ever execute are **benign industry-standard test artifacts**: the **EICAR** anti-malware test file
> (the safe, standardised string every AV vendor agrees to detect — see eicar.org) and Microsoft's
> published **AMSI test sample** string. To keep this repository cloneable on a machine running Defender,
> the literal EICAR and AMSI test strings are **never written into any file here** (Defender's real-time
> protection would quarantine the file on checkout); the Track-A generator reconstructs them from fragments
> at runtime, and the synthetic sample logs refer to the detection by *path and threat name*, never by
> signature. Two things genuinely cannot be reproduced on your own box without offensive tooling we refuse
> to ship — a real obfuscated payload and an in-memory / AMSI-patching bypass — so those are studied from
> small **synthetic sample logs** in `lab/samples/`, and the text says so each time.

## Learning objectives

By the end of this module you should be able to:

1. Describe where Microsoft Defender Antivirus writes its alerts (the
   **Microsoft-Windows-Windows Defender/Operational** log and the `Defender` PowerShell module), and read a
   detection end-to-end: **event ID 1116** (threat detected) and **1117** (action taken), plus the
   **1118/1119** remediation-failure and **1009/1011** quarantine events.
2. Parse the high-value fields of a 1116 — **Threat Name**, **Severity**, **Category**, **Path**,
   **Detection Source** (Real-Time Protection, **AMSI**, IOAV, Behavior Monitoring, On-Demand) and
   **Process Name** — and use them to run a **true-positive vs false-positive** triage with a repeatable
   decision flow.
3. Explain what the **Antimalware Scan Interface (AMSI)** scans (script content *after* it is deobfuscated,
   in memory), recognise an AMSI detection (a 1116 whose **Detection Source = AMSI** and whose `Path` uses
   the `amsi:` scheme), and join it to the deobfuscated script in **PowerShell 4104**.
4. Recognise the **telemetry fingerprints** of the three evasion families — **obfuscation** (T1027), **in-
   memory / fileless execution** (T1055/T1620) and **AMSI/defense tampering** (T1562.001) — *without*
   performing any of them, using Defender, PowerShell and Sysmon events plus the tell-tale **absence** of
   an expected event.
5. Read Defender's **tamper/configuration** telemetry: **5001** (real-time protection disabled), **5007**
   (configuration changed — e.g. an **exclusion** added), **5010/5012** (scanning disabled) and **5013**
   (Tamper Protection blocked a change), and explain why a new exclusion is a classic pre-attack signal.
6. Write SIEM-ready detection logic (field conditions / KQL-style pseudo-rules) for benign-test triage and
   for each evasion fingerprint, state each rule's realistic false positives, and map the module to **MITRE
   ATT&CK T1562 (Impair Defenses)** and **T1027 (Obfuscated Files or Information)** with the supporting
   mitigations: Tamper Protection, cloud-delivered protection, AMSI, ASR and exclusion governance.

## Background

### The antivirus engine is a sensor, not just a shield

Every SOC treats antivirus as a blocking control, but for an analyst it is first of all a **sensor**. When
Microsoft Defender decides a file, script or behaviour is malicious, it does three things at once:

- **acts** on it (quarantine / remove / block), and
- **writes an alert** to the local **Microsoft-Windows-Windows Defender/Operational** event log, and
- (if cloud-delivered protection is on) **reports** metadata to the Microsoft cloud and, in a managed
  estate, surfaces the alert in Defender for Endpoint / the SIEM.

The analyst's work begins at the alert. Two questions dominate the day: **is this real?** (true vs false
positive) and, when it is real, **what was the attacker trying to do — and did they try to stop the AV
seeing it?** Everything below serves those two questions.

### Where the telemetry lives

```
   SOURCE                                           WHAT IT GIVES YOU
   ────────────────────────────────────────────    ─────────────────────────────────────────────
   Microsoft-Windows-Windows Defender/Operational   1116 detect, 1117 action, 1118/1119 fail,
     (EVTX channel, on by default)                    5001/5007/5010/5012/5013 config & tamper,
                                                       1009/1011 quarantine, 2000/2001 signatures
   Defender PowerShell module                        Get-MpThreat / Get-MpThreatDetection (history),
                                                       Get-MpComputerStatus (RTP + Tamper state),
                                                       Get-MpPreference (exclusions, cloud settings)
   AMSI  (surfaces through Defender 1116)            script content after deobfuscation, in memory
     Detection Source = AMSI, Path = amsi:…           (PowerShell, WScript, VBA, .NET, JScript)
   PowerShell/Operational  4104 (Module 02)          the DEOBFUSCATED script the engine actually ran
   Sysmon/Operational (Module 02/06)                 process tree, image loads, no-file-on-disk,
                                                       registry writes to Defender/AMSI keys
   MpCmdRun.exe  /  C:\ProgramData\…\Support\MPLog    on-box scan & detection history, verbose engine log
```

> Prerequisite recap. The Defender channel is **on by default** — unlike Sysmon (Module 02) you do not have
> to install anything to get 1116/1117. AMSI does **not** have a convenient on-by-default event log of its
> own; its detections arrive **through Defender as a 1116 with `Detection Source = AMSI`**, and the human-
> readable script is in **PowerShell 4104** if Script Block logging is enabled (Module 02 §PowerShell). An
> estate that forwards the Security and Sysmon channels to the SIEM but **not** the Defender channel is
> blind to every AV alert on this page.

### Reading a Defender 1116 / 1117 pair

A single concrete detection is almost always a **1116 then a 1117**: *what was found*, then *what was done
about it*. The fields that carry the triage decision:

| Field | Why you read it |
|-------|-----------------|
| **Threat Name** | The verdict in words: `Virus:DOS/EICAR_Test_File`, `Trojan:PowerShell/…`, `VirTool:…`, `HackTool:…`, `PUA:…`, `Behavior:Win32/…`. The *prefix* alone (`Behavior:`, `HackTool:`, `PUA:`) steers the triage. |
| **Severity / Category** | Severe/High/Moderate/Low; Virus, Trojan, Tool, PUA, Behavior. Drives priority, not truth. |
| **Path** | *Where* it was found. `file:_C:\…` = a file on disk; `amsi:_…` = in-memory script content (AMSI); `containerfile:_…` = inside an archive; `process:_pid_…` = a running process (behaviour/in-memory). The **scheme** tells you the detection modality. |
| **Detection Source** | *How* it was caught: **Real-Time Protection** (file touched), **AMSI** (script scanned in memory), **IOAV** (download/attachment), **Behavior Monitoring**, **On-Demand** (a scan), **Network Protection**. |
| **Process Name** | The process in context — for AMSI this is the **script host** (`powershell.exe`, `wscript.exe`, `winword.exe`). |
| **Action / 1117** | Quarantine / Remove / Block / **Allow** (allowed! — e.g. an exclusion or user override) / No action. A 1116 with *no* successful 1117 is a lead, not a resolution. |

The 1117 (or 1118/1119) closes the loop. **1117** = action succeeded. **1118** = partially failed, **1119**
= critically failed — and a remediation that *could not* quarantine a file is itself a signal (there may be
no file to quarantine, i.e. in-memory execution — see the fingerprints below).

### True positive vs false positive — a repeatable flow

You cannot judge truth from Severity alone; a `Severe` EICAR hit is a harmless test, and a `Low`-looking
`Behavior:` hit can be a live intrusion. Use evidence, in this order:

1. **Read the Threat Name prefix.** `EICAR_Test_File` → a *test*, expected if someone ran the test; benign
   by definition. `PUA:` / `HackTool:` → often an *administrator's* tool (PsExec, Nmap, a password
   auditor) — frequently a **false positive in context**, confirm by owner/path/approval. `Trojan:` /
   `VirTool:` / `Behavior:` → treat as true until disproven.
2. **Read the Path and its scheme.** A signed binary in `C:\Program Files\<vendor>\` flagged as `Behavior:`
   is a likely FP; the *same* threat in `C:\Users\…\AppData\…\Temp\` or under `amsi:`/`process:` is a
   likely TP. (Module 06's "signed binary in a user-writable path" test applies here too.)
3. **Who/where did it come from?** Join **Process Name** up the tree (Module 04 `ProcessGuid`). A detection
   whose script host descends from `winword.exe` or `outlook.exe` is initial access; one whose parent is a
   known deployment agent is probably routine.
4. **Confirm identity, not name.** Pull the file's **hash** (`Get-MpThreatDetection`, Sysmon 1 `Hashes`)
   and compare against your known-good baseline / internal allowlist. Do **not** upload the sample to a
   public scanner — that leaks data and tips off the adversary; keep analysis on the box / in your sandbox.
5. **Verdict + action.** TP → contain and pivot (network, persistence, lateral). FP → suppress *narrowly*
   (by hash/path, never a blanket folder exclusion) and document why.

### Why AMSI exists, and what it changes for you

Signature AV scans *files*. Attackers answer with **fileless** execution — a PowerShell one-liner that
downloads and runs code in memory, never touching disk — so there is no file for real-time protection to
scan. **AMSI** closes that gap: it lets a scripting engine hand the **deobfuscated content it is about to
run** to the AV engine, in memory, *after* any base64/concatenation/compression has been undone. PowerShell,
VBScript/JScript (WSH), VBA macros, and .NET all call AMSI. So:

- An attacker can obfuscate the *command line* all they like; the moment PowerShell deobfuscates it to run
  it, AMSI sees the plaintext — hence AMSI detections carry `Detection Source = AMSI` and a `Path` of
  `amsi:_<provider>`, and the matching **4104** holds the readable script.
- This is exactly why attackers move from *obfuscation* to **AMSI tampering** — trying to blind the
  interface itself. That attempt is the third fingerprint below, and it is detectable.

## Technique walkthroughs

Each walkthrough gives the **benign way to make the alert appear** (what you safely run on your own VM, or
which synthetic sample to read), the **telemetry to read**, and the **anomaly / fingerprint** that drives
the verdict. The first two you can reproduce for real; the evasion fingerprints are read from samples,
because reproducing them for real needs offensive tooling this course will not ship.

### 1. A concrete file detection — the EICAR baseline (true positive, benign)

**What it is.** EICAR is a 68-byte ASCII string that every mainstream AV is contractually bound to detect
as malware, while being completely harmless (it is not a virus; it does nothing). It is the industry's
"smoke-detector test button." Writing it to disk triggers Defender's **Real-Time Protection** instantly.

**Benign generator.** `lab/scripts/Invoke-BenignAvTest.ps1 -Eicar` reconstructs the EICAR string from
fragments at runtime and writes it to `%USERPROFILE%\Downloads\eicar.com` on **your own VM**. Defender
quarantines it within a second. Nothing malicious happens; the file is the standard test artifact.

**Telemetry — Defender 1116 then 1117:**

```
EID=1116  Microsoft Defender Antivirus has detected malware or other potentially unwanted software
  Threat Name:      Virus:DOS/EICAR_Test_File
  Threat ID:        2147519003
  Severity Name:    Severe        Category Name: Virus
  Path:             file:_C:\Users\jsmith\Downloads\eicar.com
  Detection Origin: Local machine     Detection Type: Concrete
  Detection Source: Real-Time Protection
  Process Name:     C:\Windows\explorer.exe
  User:             WS01\jsmith

EID=1117  Microsoft Defender Antivirus has taken action to protect this machine from malware
  Threat Name:      Virus:DOS/EICAR_Test_File
  Path:             file:_C:\Users\jsmith\Downloads\eicar.com
  Action:           Quarantine         Status: Succeeded
```

**The triage.** This is a **true-positive detection of a benign test file**: the Threat Name is literally
`EICAR_Test_File`. Correct verdict = "AV working as designed; confirm who created the test file; no
incident." It teaches you the *shape* of a healthy file detection so the real ones read fast.

### 2. An AMSI detection — obfuscation defeated in memory (T1027 → caught)

**What a real one is.** An attacker runs an obfuscated PowerShell download cradle (base64 `-enc`, string
concatenation, char-code arrays). The command line is opaque, but when the engine deobfuscates it to
execute, **AMSI scans the plaintext** and Defender flags it.

**Benign stand-in.** `Invoke-BenignAvTest.ps1 -Amsi` reconstructs Microsoft's **published AMSI test
sample** string (a fixed, benign marker Microsoft ships specifically so you can prove AMSI is live — see
Microsoft's AMSI documentation) and passes it through the PowerShell AMSI path on your own VM. It is not a
payload; it is the AMSI equivalent of EICAR.

**Telemetry — Defender 1116 (AMSI source) + PowerShell 4104:**

```
EID=1116  (Defender)
  Threat Name:      <AMSI test / VirTool:PowerShell/…>
  Path:             amsi:_C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
  Detection Source: AMSI                 Detection Type: Concrete
  Process Name:     C:\…\WindowsPowerShell\v1.0\powershell.exe

EID=4104  (Microsoft-Windows-PowerShell/Operational — Script Block logging, Module 02)
  ScriptBlockText:  <the DEOBFUSCATED script the engine compiled — readable plaintext>
```

**The anomaly / what to read.** `Detection Source = AMSI` + `Path` beginning `amsi:` means **in-memory
script content**, not a file. The `Process Name` is the **script host** — pivot it up the tree (if its
grandparent is `winword.exe`, you have Module 04's delivery chain feeding a fileless stage). The
deobfuscated truth is in **4104**: AMSI tells you *that* it was malicious; 4104 tells you *what it did*.
This is the key lesson — **obfuscation hides the command line, not the behaviour; AMSI + 4104 recover the
behaviour.**

### 3. Fingerprint A — Obfuscation (T1027 / T1027.010), read from telemetry

**What the attacker is doing (conceptually).** Transforming a payload so static signatures and human eyes
miss it: base64/`-EncodedCommand`, gzip/Deflate+base64, string concatenation and reversal, char-code
arrays `[char]72+[char]73`, format-operator reordering, random casing, and tool-generated layers
(e.g. public obfuscators). **We do not produce any of this.** You only need to *recognise* it.

**The telemetry fingerprint — what obfuscation looks like in the logs:**

- **Command line (Security 4688 / Sysmon 1):** `powershell -nop -w hidden -enc <long base64>`;
  `-e`, `-ec`, `FromBase64String`, `IEX`/`Invoke-Expression`, `-Command` with `+`-concatenation,
  `[Convert]::`, `.Replace(`, backtick noise, `${}` splatting. High ratio of non-alphanumeric characters
  and unusually long single tokens = **high entropy** (a measurable signal).
- **The deobfuscated plaintext (PowerShell 4104):** the engine logs the script *after* it unwraps every
  layer — so no matter how many wrappers, 4104 shows the real cmdlets (`DownloadString`, `IEX`,
  `Reflection.Assembly`). **4104 is the single best anti-obfuscation sensor you have.**
- **The AV verdict (Defender 1116):** `VirTool:…`, `Trojan:PowerShell/…`, or an AMSI hit on the decoded
  content (fingerprint #2).

**The detection idea:** alert on *encoded/`-enc` interpreter command lines* **and**, independently, mine
**4104** for the decoded indicators — then correlate the two by `ProcessGuid`. Obfuscation changes the
wrapper; it cannot change what 4104 records after unwrapping. (Defeating 4104/AMSI is fingerprint C.)

### 4. Fingerprint B — In-memory / fileless execution (T1055 / T1620), read from telemetry

**What the attacker is doing (conceptually).** Avoiding disk entirely: reflectively loading a .NET assembly
or a DLL from memory, injecting into another process, or running a download cradle whose payload is only
ever a string in RAM. The goal is to deny Real-Time Protection a *file* to scan. **We do not perform any
injection or reflective loading.**

**The telemetry fingerprint — in-memory execution is defined by what you *don't* see as much as what you
do:**

- **A detection with no file to remediate:** a Defender 1116 whose `Path` is `process:_pid_…` or `amsi:…`
  (not `file:…`), and especially a **1118/1119** remediation failure — the engine found a threat but had no
  file to quarantine. That mismatch is the tell.
- **Execution with no preceding FileCreate:** a `powershell.exe`/`rundll32.exe` that does network + registry
  actions (Module 06) but Sysmon shows **no Event 11 (FileCreate)** for the code it ran — nothing was
  written to disk.
- **Injection primitives (Sysmon, if enabled):** **Event 8 (CreateRemoteThread)** and **Event 10
  (ProcessAccess)** into another process; **Event 7 (Image/ModuleLoad)** of `clr.dll`/`clrjit.dll` into a
  host that is not a .NET program, or of `System.Management.Automation.dll` into a non-PowerShell host
  (unmanaged PowerShell) — classic "living off the land" in-memory signals.
- **Behaviour Monitoring 1116:** `Detection Source = Behavior Monitoring`, `Behavior:Win32/…` — Defender's
  answer to fileless, catching the *action* when there is no file.

**The detection idea:** correlate **"threat detected but nothing on disk"** — a 1116/1118 with a non-`file:`
path, or script activity with network/registry effect but no matching FileCreate — and escalate on injection
primitives. In-memory evasion beats *file* scanning; it does **not** beat behaviour, AMSI, or the process
tree.

### 5. Fingerprint C — AMSI / defense tampering (T1562.001), read from telemetry

**What the attacker is doing (conceptually).** Because AMSI keeps catching the deobfuscated script
(fingerprints #2–3), attackers try to **blind the sensor**: force `amsi.dll` to fail to initialise, patch
its scan function in memory so it always returns "clean," unregister the AMSI provider, or simply **turn
Defender down** — disable real-time protection, add an **exclusion** for their working folder, or stop the
service. **We describe these only to detect them; no patch, no bypass code, appears anywhere in this
module.** What matters is that each attempt leaves, or *removes*, a specific artifact.

**The telemetry fingerprint:**

- **Defender configuration changed — EID 5007:** the single most important tamper event. It fires when any
  Defender setting changes and shows the **old and new value** — e.g. a new `ExclusionPath` /
  `ExclusionExtension` / `ExclusionProcess`, `DisableRealtimeMonitoring`, `MAPSReporting` (cloud) turned
  off, or `DisableScriptScanning` set. **A newly added exclusion just before execution is a textbook
  pre-attack move** (T1562.001).
- **Protection switched off — EID 5001** (real-time protection disabled), **5010/5012** (anti-malware /
  anti-virus scanning disabled), **5004** (RTP feature config changed).
- **Tamper Protection blocked it — EID 5013:** when Tamper Protection is on, the change is *refused* and
  logged — a 5013 is both a thwarted attack and a high-fidelity alert.
- **AMSI provider tampering (Sysmon 12/13, Module 06):** registry writes/deletes under
  `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{CLSID}` or the matching `CLSID\…\InprocServer32` — removing or
  redirecting the Defender AMSI provider. Treat any change there as hostile.
- **The silence fingerprint:** obviously-malicious script runs (you see it in 4104 or by its effects) **but
  the AMSI 1116 that *should* have fired is absent.** A payload executing where AMSI is suspiciously quiet
  is itself the signal — detection by the *missing* event.
- **Process-level:** PowerShell errors referencing `AmsiScanBuffer`/`amsi.dll`, or a host loading `amsi.dll`
  and then exhibiting the in-memory fingerprint, warrant a look.

**Benign reproduction (your own VM only).** `Invoke-BenignAvTest.ps1 -TamperDemo` **adds and then
immediately removes** a harmless Defender exclusion (`C:\SOC200-Lab-Benign`) with `Set-MpPreference`, purely
to make a **5007** pair appear so you can read the event. If Tamper Protection is on, the change is refused
and you get a **5013** instead — which is the point. It touches nothing else and restores state. (Patching
`amsi.dll` or disabling the provider is *not* reproduced — that is offensive tooling; study those from
`lab/samples/`.)

**The detection idea:** **5007/5001/5010/5012** are low-volume and high-value — alert on *any* that is not
your own change-management, especially a new exclusion or RTP-off immediately followed by a process launch
inside the excluded path. Enable **Tamper Protection** so the attempt becomes a blocked **5013** instead of
a successful blindspot.

## Tools reference

These are **reading / telemetry** tools — SOC tools. None of them attacks anything.

| Tool | Role | Key flags / fields | One-line example |
|------|------|--------------------|------------------|
| **Get-WinEvent** | query the Defender / PowerShell channels | `-FilterHashtable @{LogName=…;Id=…}` | `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116}` |
| **Get-MpThreatDetection** | Defender's on-box detection history (with paths, times) | `Resources`, `ProcessName`, `InitialDetectionTime` | `Get-MpThreatDetection \| Select InitialDetectionTime,ThreatID,Resources` |
| **Get-MpThreat** | threats the engine knows about on this host | `ThreatName`, `SeverityID`, `CategoryID` | `Get-MpThreat \| Select ThreatName,SeverityID` |
| **Get-MpComputerStatus** | live state: RTP, AMSI, Tamper Protection, engine/signature versions | `RealTimeProtectionEnabled`, `IsTamperProtected`, `AMServiceEnabled` | `Get-MpComputerStatus \| Select RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureVersion` |
| **Get-MpPreference** | configured exclusions & cloud settings (what 5007 changes) | `ExclusionPath/Extension/Process`, `MAPSReporting`, `SubmitSamplesConsent`, `DisableRealtimeMonitoring` | `Get-MpPreference \| Select ExclusionPath,MAPSReporting` |
| **MpCmdRun.exe** | on-box scans, restore from quarantine, trace | `-Scan -ScanType 3 -File <p>`, `-Restore -Name <t>`, `-GetFiles` | `"%ProgramData%\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" -Scan -ScanType 3 -File C:\path` |
| **MPLog** | verbose engine log (deep triage) | `…\Windows Defender\Support\MPLog-*.log` | `Select-String 'DETECTION' .\MPLog-*.log` |
| **Sysmon** v15.15 | process tree, image loads, injection, Defender/AMSI registry writes | EID **1** proc, **7** imageload, **8** remote thread, **10** procaccess, **12/13** registry | `Sysmon64.exe -accepteula -i .\sysmon\sysmon-avdetect.xml` |
| Course scripts | benign AV-test generator & Defender telemetry reader | see `lab/scripts/` | `.\scripts\Get-DefenderTelemetry.ps1 -Minutes 60` |

## Common pitfalls

- **Judging truth by Severity.** `Severe` EICAR is harmless; a quietly-scored `Behavior:` hit can be a live
  intrusion. Severity sets *priority*, never *verdict* — read the **Threat Name prefix**, **Path** and
  **source** instead.
- **Treating every PUA/HackTool hit as an incident.** Administrators legitimately run PsExec, Nmap and
  password auditors; these fire `PUA:`/`HackTool:` by design. Confirm *owner, path and approval* before
  calling it — it is one of the most common false positives.
- **Blanket-excluding to silence an FP.** A folder-wide exclusion to quiet one noisy app hands attackers a
  safe harbour and shows up as a **5007** you will wish you had alerted on. Suppress narrowly (by hash),
  never by broad path.
- **Forgetting the AMSI `Path` scheme.** `file:` vs `amsi:` vs `process:` vs `containerfile:` tells you the
  detection modality at a glance; miss it and you will hunt for a file that was never on disk.
- **Reading the command line but not 4104.** Obfuscation makes the command line unreadable *on purpose*;
  the deobfuscated truth is in Script Block logging (4104). No 4104 = you are reading the wrapper, not the
  payload.
- **Not noticing the missing event.** A malicious script that runs with **no** AMSI 1116, or a 1116 with
  **no** successful 1117, or execution with **no** FileCreate — the *absence* is the fingerprint of
  tampering / in-memory execution. Baselines (Module 06) make absence visible.
- **Forwarding every channel except Defender's.** Many estates ship Security + Sysmon to the SIEM but not
  `Microsoft-Windows-Windows Defender/Operational`. Verify the AV channel is collected, or you never see an
  AV alert centrally.
- **Uploading samples to public scanners.** It leaks internal data and tips off the adversary. Analyse on
  the box / in an approved sandbox; use the hash for intel, not the file.

## Detection and mitigation

### Defender telemetry — what to collect and alert on

The whole module depends on one channel being collected: **Microsoft-Windows-Windows Defender/Operational**
(plus **PowerShell/Operational** 4104 and **Sysmon/Operational** from Modules 02/06). Forward all three.
High-value events to surface in the SIEM:

```
  1116 / 1117      threat detected / action taken          (every detection; triage by Threat Name+Path+Source)
  1118 / 1119      remediation partially / critically failed (in-memory fingerprint — nothing to quarantine)
  5007             configuration changed                    (exclusions, cloud, scanning toggles — TAMPER)
  5001 / 5010 / 5012  RTP / scanning disabled               (TAMPER — defense down)
  5013             Tamper Protection blocked a change        (thwarted tamper — high fidelity)
  1009 / 1011      restored / deleted from quarantine        (someone brought a sample back)
  2001             signature update failed                   (sensor going stale)
  1121 / 1122      Attack Surface Reduction block / audit     (adjacent high-value control)
```

### Detection logic (field conditions — translate to your SIEM's KQL/EQL/Sigma)

```
D1  Concrete AV detection triage  (baseline)
    Defender EID 1116
    => route by ThreatName prefix:
       EICAR_Test_File                         -> benign test, confirm who ran it, close
       PUA:|HackTool:                          -> context FP-likely; verify owner/path/approval/hash
       Trojan:|VirTool:|Backdoor:|Behavior:    -> treat TP; pivot Process Name up tree (Module 04)
    enrich: Path scheme (file/amsi/process), Detection Source, hash (Get-MpThreatDetection)
    FP: admin tooling and test files. Judge by Threat Name + Path + owner, not Severity.

D2  Obfuscated interpreter execution  (T1027 / T1027.010)
    (Security 4688 OR Sysmon 1) AND Image in {powershell,pwsh,cmd,wscript,cscript,mshta,rundll32,regsvr32}.exe
    AND CommandLine matches (-enc|-e |-ec |EncodedCommand|FromBase64String|IEX|Invoke-Expression
                             |-join|[char]|\.Replace\(|gzipstream|deflatestream| `)
    CORRELATE by ProcessGuid with PowerShell 4104 decoded indicators (DownloadString|IEX|Reflection.Assembly)
    FP: some admin/installer scripts use -enc. Weight by parent (Office/script-host) and 4104 content.

D3  AMSI detection  (obfuscation caught in memory)
    Defender 1116 AND DetectionSource = AMSI AND Path startswith "amsi:"
    => escalate; join Process Name (script host) up the tree; read matching 4104 for behaviour.
    FP: very low; AMSI fires on genuinely scanned malicious content.

D4  In-memory / fileless  (T1055 / T1620)  — detect by mismatch
    Defender (1116 with Path startswith "process:" OR 1118 OR 1119)   [threat, no file to remediate]
    OR  (interpreter did network/registry actions  AND no Sysmon EID 11 FileCreate for executed code)
    OR  Sysmon EID 8 (CreateRemoteThread) / 10 (ProcessAccess) into another process
    OR  Sysmon EID 7 load of clr.dll/clrjit.dll into a non-.NET host, or S.M.Automation.dll into non-PS host
    FP: legitimate .NET apps load the CLR; scope EID 7 to unusual hosts. Behaviour + tree disambiguate.

D5  Defender / AMSI tampering  (T1562.001)  — HIGH fidelity
    Defender EID 5007 (new ExclusionPath/Extension/Process | DisableRealtimeMonitoring | MAPSReporting off
                       | DisableScriptScanning)   OR  5001 / 5010 / 5012   OR  5013 (blocked)
    OR  Sysmon EID 12/13 on  HKLM\SOFTWARE\Microsoft\AMSI\Providers\  (or its CLSID InprocServer32)
    ESCALATE if a process then launches from inside a just-added exclusion path.
    FP: your own change-management. Allowlist known admin changes; alert on everything else.

D6  The silence rule  (tamper by absence)
    Known-malicious script activity (4104 decoded IOC OR effect) WITH NO corresponding AMSI 1116
    => suspected AMSI bypass; corroborate with D4/D5 and the process tree.
    FP: content AMSI legitimately does not scan; use as a weighting signal, not a sole alert.

D7  Delivery -> evasion correlation  (chain to earlier modules)
    Any D2-D6 whose process (ProcessGuid up the tree) descends from a Module-04 chain
    (Office/script-host -> interpreter) or a Module-05 privesc => escalate to incident.
```

Triage flow for any AV alert: **(a)** read Threat Name + Path scheme + Detection Source; **(b)** benign test
/ admin tool / real threat? (D1); **(c)** if real, pivot **Process Name** up the tree (Module 04) to the
delivery root; **(d)** confirm identity by **hash**, not name (no public upload); **(e)** check for the
evasion fingerprints around it — obfuscation (4104), in-memory (no-file / injection), tamper (5007/5001 or
AMSI silence); **(f)** verdict + which control (Tamper Protection, cloud protection, ASR, exclusion
governance) would have blocked or surfaced it.

### AMSI

Enable PowerShell **Script Block logging (4104)** (Module 02) so AMSI detections have a readable twin, keep
**script scanning** on (`DisableScriptScanning = $false`), and monitor the **AMSI provider registry key** for
tampering (D5). Prefer modern PowerShell and Constrained Language Mode where feasible, and remember AMSI
covers PowerShell, WSH, VBA and .NET — the same `amsi:` detection modality applies to all of them.

### Tamper Protection

Turn **Tamper Protection** on across the estate. It converts a successful "disable Defender / add exclusion"
(a silent 5007/5001 blindspot) into a **refused change logged as 5013** — the attacker's evasion becomes your
high-fidelity alert. Manage it centrally (Intune / Defender portal) so local admins — and attackers who gain
local admin (Module 05) — cannot quietly weaken the sensor.

### Cloud-delivered protection

Keep **cloud-delivered protection (MAPS)** and **automatic sample submission** enabled (`MAPSReporting`,
`SubmitSamplesConsent`): cloud lookups catch new and obfuscated variants that local signatures miss, and
**block-at-first-sight** stops novel files before they run. Because attackers disable it as a tamper step,
`MAPSReporting` being turned off should appear as a **5007** alert (D5). Pair with **Attack Surface
Reduction** rules (block Office-child-process creation, obfuscated-script execution, credential theft) —
these produce **1121/1122** and pre-empt several fingerprints above at the source.

### MITRE ATT&CK mapping

- **T1562 Impair Defenses** — **.001 Disable or Modify Tools** (disable RTP, add exclusions, patch/unregister
  AMSI, stop the service): the tamper fingerprint (D5), caught by 5007/5001/5010/5012/5013 and AMSI-provider
  registry monitoring.
- **T1027 Obfuscated Files or Information** — **.010 Command Obfuscation**: the obfuscation fingerprint (D2),
  caught by encoded-command detection + the deobfuscated 4104; related **T1140 Deobfuscate/Decode Files or
  Information** (what AMSI/4104 effectively observe).
- **T1055 Process Injection** / **T1620 Reflective Code Loading**: the in-memory fingerprint (D4), caught by
  no-file detections, remediation failures and Sysmon injection/image-load telemetry.
- **T1059.001 Command and Scripting Interpreter: PowerShell**: the execution host common to all three.
- Related: **T1070 Indicator Removal**, **T1112 Modify Registry** (AMSI provider), **T1211 Exploitation for
  Defense Evasion**.

## Key takeaways

- Antivirus is a **sensor** first. The analyst's job is to read the alert (**Defender 1116/1117** in the
  *Windows Defender/Operational* channel), decide **true vs false positive**, and spot whether the attacker
  **tried to blind the sensor**.
- Truth comes from **Threat Name prefix + Path scheme + Detection Source + hash**, never from Severity.
  `EICAR_Test_File` = benign test; `PUA:`/`HackTool:` = context FP-likely; `Trojan:`/`VirTool:`/`Behavior:`
  = treat as true until disproven.
- **AMSI** scans script content *after* deobfuscation, so `Detection Source = AMSI` + `Path amsi:` + the
  matching **4104** recover the behaviour that obfuscation tried to hide. Obfuscation hides the wrapper, not
  the behaviour.
- The three evasion families each leave a **telemetry fingerprint** you detect without ever performing them:
  **obfuscation** (encoded command line + decoded 4104), **in-memory execution** (threat with no file to
  remediate / 1118-9 / injection primitives / no FileCreate), and **tampering** (5007 exclusion or RTP-off,
  5013 blocked, AMSI-provider registry writes, or the **absence** of an AMSI event that should have fired).
- **Tamper Protection + cloud-delivered protection + ASR + exclusion governance** turn most evasion attempts
  into either a blocked action or a high-fidelity alert. Forward the Defender channel to your SIEM, or none
  of this is visible centrally.

## Further reading

- MITRE ATT&CK: [T1562](https://attack.mitre.org/techniques/T1562/),
  [T1562/001 (Disable or Modify Tools)](https://attack.mitre.org/techniques/T1562/001/),
  [T1027](https://attack.mitre.org/techniques/T1027/),
  [T1027/010 (Command Obfuscation)](https://attack.mitre.org/techniques/T1027/010/),
  [T1140](https://attack.mitre.org/techniques/T1140/),
  [T1055](https://attack.mitre.org/techniques/T1055/),
  [T1620 (Reflective Code Loading)](https://attack.mitre.org/techniques/T1620/).
- Microsoft Learn: *Microsoft Defender Antivirus event IDs and error codes* (1116, 1117, 1118/1119, 5001,
  5007, 5010/5012, 5013, 1009/1011, 2000/2001); *Review Microsoft Defender Antivirus events*; the
  *Defender* PowerShell module (`Get-MpThreatDetection`, `Get-MpComputerStatus`, `Get-MpPreference`).
- Microsoft Learn: *Antimalware Scan Interface (AMSI)* overview and *How AMSI helps*; the published **AMSI
  test sample** string; *about_Logging_Windows* (Script Block logging 4104).
- Microsoft Learn: *Protect security settings with Tamper Protection*; *Use cloud-delivered protection /
  Block at first sight*; *Attack Surface Reduction (ASR) rules reference* (events 1121/1122).
- **EICAR** anti-malware test file — the standard description and the authoritative public source for the
  test string (eicar.org).
- MITRE **LOLBAS** project (living-off-the-land binaries abused as script hosts / loaders: `powershell`,
  `mshta`, `rundll32`, `regsvr32`, `wscript`).
