# Windows Endpoint Introduction

Course: SOC-200, Module 02 · Level 200 (OSDA) · Follows Module 01 (Attack Methodology Introduction) and
precedes Module 03 (Windows Server-Side Attacks).

Module 01 gave you the attacker's playbook — the phases of an intrusion (initial access, execution,
persistence, privilege escalation, lateral movement) and the vocabulary MITRE ATT&CK uses to name them.
This module turns that playbook around. Every one of those attacker actions leaves a mark on the Windows
endpoint it touches, and a SOC analyst lives or dies by whether that mark was **recorded**, whether the
analyst can **find** it, and whether the analyst can **read** it correctly. This is where defensive
analysis actually starts: not with a SIEM dashboard, but with the raw event an endpoint emits when a
process starts, a user logs on, or a script runs.

The official module description is framed offensively ("common vulnerabilities in Windows endpoints and
the attack vectors adversaries use to target them"), because SOC-200 teaches you the attack so you can
detect it. We keep that framing but we stand on the **defender's** side of it: for each attacker action
we ask *what telemetry does this generate, where does it land, and what does a clean baseline look like
so the malicious one stands out*. You are not here to run the attack — Module 01 and your own lab VM let
you generate the noise — you are here to **turn that noise into events and read them**.

A blunt truth that shapes everything below: **Windows does not record most of what you want by default.**
A fresh Windows 10/11 or Server install will happily let a process spawn a child, reach out to the
internet, and write a registry Run key without leaving a single usable log line. The analyst's first job
is therefore configuration — turning on command-line process auditing, deploying **Sysmon**, and enabling
**PowerShell Script Block logging** — and only then triage. We treat that configuration as a first-class
skill, because an un-instrumented endpoint is an invisible one.

**Honesty up front.** The hands-on work wants a Windows VM you own (Windows 10 22H2, Windows 11 23H2, or
Windows Server 2022 all behave identically for everything here). If you cannot run one — no spare licence,
an ARM Mac where a Windows VM is painful, a locked-down host — the lab ships **synthetic sample logs** in
the exact Windows Event XML shape that `Get-WinEvent` and `wevtutil` emit, plus a cross-platform parser,
so every "find and explain the event" exercise is solvable on Linux or macOS with nothing but Python. What
you **cannot** fully reproduce from samples is the act of *enabling* a setting and watching a real event
appear; where that matters we say so and the sample stands in for the result. All tool versions are
pinned: **Sysmon v15.15** (Sysinternals, schema 4.90), **PowerShell 5.1** (the in-box Windows engine),
and the in-box **Event Viewer / `wevtutil` / `Get-WinEvent`**.

## Learning objectives

By the end of this module you should be able to:

1. **Explain the Windows logging architecture** — the Event Log service, channels (Security, System,
   Application, and the "Applications and Services Logs" tree), event IDs, providers, and the difference
   between what Windows audits by default and what a defender must turn on.
2. **Enable endpoint telemetry** on a Windows host you own: Audit Process Creation with command-line
   capture (4688), Sysmon v15.15 with a documented configuration, and PowerShell Script Block logging
   (4104), and confirm each is working by generating a known benign event and locating it.
3. **Read logon telemetry** — distinguish logon events 4624/4625/4634/4647/4672 and, critically, the
   **logon type** (2 interactive, 3 network, 10 RemoteInteractive/RDP) to tell local use from remote and
   from lateral movement.
4. **Read process-execution telemetry** from two complementary sources — Security 4688 and Sysmon Event
   ID 1 — and reason about **parent/child process lineage** to spot an anomaly (e.g. Office spawning a
   shell).
5. **Read script, network, and persistence telemetry** — PowerShell 4104 script blocks (including decoding
   an encoded command), Sysmon network (ID 3) and DNS (ID 22) events, and file/registry artifacts (Sysmon
   11/13, registry Run keys) — and correlate them into a single timeline around one process.
6. **Baseline and tune** — state what "normal" looks like for each telemetry source so that a real
   detection stands out, and recommend a minimum logging posture for an endpoint fleet.

## Background

### The Windows Event Log, concretely

Windows logging is a service (`EventLog`, backing DLL `wevtsvc.dll`) that receives events from
**providers** and writes them into **channels**. A channel is a `.evtx` file on disk under
`C:\Windows\System32\winevt\Logs\`. The classics you already know are three channels:

- **Security** (`Security.evtx`) — authentication, authorization, auditing. Written by the Local Security
  Authority; only the auditing subsystem can write here, which is why it is trustworthy and also why it is
  the first thing an attacker tries to clear (event **1102**, "audit log was cleared").
- **System** — drivers, services (service install = **7045**), the Event Log service starting/stopping.
- **Application** — crashes, application-level messages.

Everything else modern lives under **Applications and Services Logs**, a tree of narrowly-scoped channels.
The three that matter to us:

- `Microsoft-Windows-Sysmon/Operational` — Sysmon's channel (only after you install Sysmon).
- `Microsoft-Windows-PowerShell/Operational` — Script Block (4104) and module (4103) logging.
- `Windows PowerShell` — the legacy engine channel (400/600 engine lifecycle).

Every event has an **Event ID** (a number unique *per provider*, not globally — Sysmon ID 1 and Security
4688 are unrelated), a **provider**, a **level**, a timestamp, and a payload called **EventData**: a set
of named fields. The named fields are the whole game. "Process 4688 fired" tells you nothing; the
`NewProcessName`, `ParentProcessName`, `CommandLine`, and `SubjectUserName` fields are the evidence.

```
 provider ──emits──▶ Event Log service ──writes──▶ channel (.evtx on disk)
 (Security-Auditing)                                    │
 (Sysmon)                                               ▼
 (PowerShell)                            Event Viewer / wevtutil / Get-WinEvent ──▶ forwarder ──▶ SIEM
                                                        │
                                                   analyst reads EventData fields
```

In an enterprise those channels are pulled off the endpoint by **Windows Event Forwarding (WEF)** or an
agent (Winlogbeat, the Elastic Agent, a Splunk UF) into a SIEM — which is exactly what Modules 15–16 build
with ELK. In this module we stay on the endpoint and read events at the source, because you cannot tune a
SIEM detection for an event you have never read raw.

### Default auditing is thin — the three switches you must flip

The single most important fact for a new analyst: a default Windows endpoint records almost none of the
rich detail you need. Three deliberate configuration steps change that, and they are the backbone of the
lab.

1. **Audit Process Creation + command line** (fills Security **4688**). Process creation auditing is off by
   default on client Windows; even when on, it records the process *name* but not the *command line* unless
   you also enable the policy **"Include command line in process creation events."** The command line is
   where the malice lives (`powershell -enc …`), so both halves are required.
2. **Sysmon** (System Monitor, Sysinternals). A free driver + service that logs far richer, higher-signal
   events than the in-box Security channel — process creation *with hashes and parent lineage* (ID 1),
   network connections (ID 3), image loads (ID 7), file creation (ID 11), registry changes (ID 12/13/14),
   and DNS queries (ID 22) — into its own channel. Sysmon is only as good as its **configuration XML**;
   the default config logs nearly nothing, so a tuned config is mandatory.
3. **PowerShell Script Block logging** (fills PowerShell **4104**). PowerShell is the attacker's favourite
   living-off-the-land tool. Script Block logging records the *actual script text executed* — after the
   engine has decoded and de-obfuscated it — which is how you read an encoded or compressed command that
   would be opaque on the process command line alone.

### Attacker action → endpoint telemetry (the map you are learning)

| Module-01 attacker action | Where it shows up on the endpoint |
|---|---|
| Brute force / password guess | Security **4625** (failed logon) bursts, then a **4624** success |
| Interactive / RDP / network logon | Security **4624** + **logon type** (2 / 10 / 3); **4672** if privileged |
| Running a tool or payload | Security **4688** and Sysmon **ID 1** (process create) + command line |
| Malicious document → shell | Parent/child anomaly in 4688 / Sysmon 1 (e.g. `winword.exe`→`powershell.exe`) |
| Encoded / obfuscated PowerShell | PowerShell **4104** script block (decoded text) |
| C2 beacon / download | Sysmon **ID 3** (network connect) + **ID 22** (DNS query) |
| Dropping a file / tool | Sysmon **ID 11** (file create) |
| Registry Run-key persistence | Sysmon **ID 12/13** (registry) + the key under `…\CurrentVersion\Run` |
| Clearing tracks | Security **1102** (log cleared); Sysmon **ID 255** service tamper |

Keep this table next to you. The rest of the module is just reading each row carefully.

## Technique walkthroughs

Each walkthrough is written as *generate → locate → interpret*: how to produce the telemetry benignly on
your own VM, where it lands, and how to read the fields. Commands assume an elevated PowerShell prompt on
the Windows host unless noted; the sample-log equivalents are called out so the lab is doable without a VM.

### 1. Turning the telemetry on, and proving it works

**Audit Process Creation + command line.** Via local Group Policy (`gpedit.msc`) or `auditpol`:

```powershell
# Enable process-creation auditing (Success)
auditpol /set /subcategory:"Process Creation" /success:enable /failure:disable

# Add the command line to 4688 events (this is the registry switch GPO sets)
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
    /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

Prove it: open a Command Prompt, run `whoami`, then query the newest 4688:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 1 |
    Format-List TimeCreated, Message
```

You should see `New Process Name: …\whoami.exe` and, crucially, a populated `Process Command Line`. If the
command line is blank, the registry switch above did not take — the classic "I enabled auditing but see
nothing useful" mistake.

**Sysmon v15.15.** Download Sysmon from Sysinternals (verify the signature), then install with a config:

```powershell
# From the folder containing Sysmon64.exe and the config
.\Sysmon64.exe -accepteula -i sysmon-soc200-min.xml   # install + driver
.\Sysmon64.exe -c sysmon-soc200-min.xml                # later: update config only
```

The lab ships `lab/sysmon/sysmon-soc200-min.xml`, a deliberately small, readable config (schema 4.90,
matching v15.x) that logs the event IDs this module teaches without drowning you. Confirm it:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 | Format-List *
```

**PowerShell Script Block logging.** Enable via registry (GPO writes the same values):

```powershell
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $p -Force | Out-Null
Set-ItemProperty $p -Name EnableScriptBlockLogging -Value 1
```

Prove it: run `Write-Output "hello soc200"` in a *new* PowerShell window, then read 4104 from
`Microsoft-Windows-PowerShell/Operational`. You will see the literal script text recorded.

> Sample-log path: you cannot "turn on" a setting against a flat file, so exercises 1 confirms the *shape*
> of a correctly-configured event against the provided samples instead of the act of enabling it.

### 2. Logon telemetry — who, from where, and how

Authentication is the richest default-on signal. The core event is **4624 — An account was successfully
logged on**; its failed sibling is **4625**. The single most useful field is **Logon Type**:

| Type | Meaning | Analyst reading |
|---|---|---|
| 2 | Interactive (keyboard, at the console) | A person physically / via console logged in |
| 3 | Network (SMB, file share, `WinRM`, auth to a service) | Remote resource access; the bread-and-butter of lateral movement |
| 4 | Batch (scheduled task) | Automated |
| 5 | Service | A service starting under an account |
| 7 | Unlock | Workstation unlocked |
| 10 | RemoteInteractive (RDP) | A remote desktop session |
| 11 | CachedInteractive | Logged on with cached creds (laptop off-domain) |

Other logon-family events: **4634** (logoff), **4647** (user-initiated logoff), **4648** (logon with
explicit credentials — `runas`, often a lateral-movement tell), and **4672** (**special privileges
assigned**, i.e. an administrator/privileged logon — fires alongside the 4624 for a privileged account).

Read a logon:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 5 |
  ForEach-Object {
    $x = [xml]$_.ToXml()
    [pscustomobject]@{
      Time    = $_.TimeCreated
      Account = ($x.Event.EventData.Data | Where-Object Name -eq 'TargetUserName').'#text'
      Type    = ($x.Event.EventData.Data | Where-Object Name -eq 'LogonType').'#text'
      SrcIp   = ($x.Event.EventData.Data | Where-Object Name -eq 'IpAddress').'#text'
      Proc    = ($x.Event.EventData.Data | Where-Object Name -eq 'ProcessName').'#text'
    }
  }
```

**The password-guessing pattern you must recognise:** a *burst* of 4625s for one account (or many accounts
= spray) in a short window, with **Status/SubStatus** codes telling you *why* it failed —
`0xC000006A` = bad password, `0xC0000064` = user does not exist, `0xC0000234` = account locked out —
followed by a **4624 success** for the same account from the same source. That success is the event your
whole investigation then pivots on: what did that session do next? Note that account-name fields filter on
noise too — logons by `SYSTEM`, `ANONYMOUS LOGON`, and machine accounts (`WS01$`) are overwhelmingly benign
and must be baselined out before the spray stands up.

### 3. Process-execution telemetry — 4688 and Sysmon ID 1

Two sources record "a process started," and a good analyst reads both because each has fields the other
lacks.

**Security 4688** (needs the two switches from §1). Key fields: `NewProcessName`, `NewProcessId` (**hex**,
e.g. `0x1a2c`), `ParentProcessName`, `ProcessId` (the parent, also hex), `CommandLine`, `SubjectUserName`,
and `TokenElevationType` (`%%1936` = full/elevated token, `%%1937` limited, `%%1938` default). 4688 gives
you the *immediate* parent only.

**Sysmon Event ID 1 — Process Create** is richer. On top of the above it gives: **`Hashes`** (MD5/SHA256
of the image — pivot to threat intel), **`ParentImage`** *and* **`ParentCommandLine`**, **`OriginalFileName`**
(the name baked into the PE, which survives a renamed binary — `powershell.exe` renamed to `svchost.exe`
still carries `PowerShell.EXE` here), **`IntegrityLevel`**, **`User`**, and **`ProcessGuid`** (a stable
unique ID that lets you *join* a process across every later Sysmon event it causes). PIDs here are
**decimal**; `0x1a2c` in 4688 is `6700` in Sysmon.

**Parent/child lineage is the core skill.** You learn what *normal* parentage looks like so an abnormal
one screams:

```
 Normal:   explorer.exe ──▶ chrome.exe
           services.exe ──▶ svchost.exe ──▶ (hosted service)
           explorer.exe ──▶ powershell.exe   (admin opened a prompt)

 Suspicious: winword.exe  ──▶ powershell.exe   (document ran a macro → shell)
             outlook.exe  ──▶ cmd.exe
             w3wp.exe      ──▶ cmd.exe          (web shell on a server)
             svchost.exe   ──▶ cmd.exe spawned from a non-services parent
```

`winword.exe → powershell.exe -enc …` is the canonical phishing-to-execution signature, and reading it off
a Sysmon ID 1 (parent image + child command line in one event) is faster than stitching two 4688s.

Query Sysmon process creates and show lineage:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' `
  -FilterXPath "*[System/EventID=1]" -MaxEvents 20 |
  ForEach-Object {
    $x=[xml]$_.ToXml(); $d={param($n)($x.Event.EventData.Data|?{$_.Name -eq $n}).'#text'}
    '{0}  {1}  <=  {2}' -f (& $d 'UtcTime'), (& $d 'Image'), (& $d 'ParentImage')
  }
```

### 4. Script telemetry — PowerShell 4104 and decoding

When the command line is `powershell.exe -nop -w hidden -enc SQBFAFgA…`, 4688 and Sysmon 1 show you only
the encoded blob. **Script Block logging (4104)** in `Microsoft-Windows-PowerShell/Operational` records the
**decoded** script the engine actually ran. One logical script may be split across several 4104 events
(fields `MessageNumber` / `MessageTotal`); very large or obfuscated scripts also trigger automatic logging
even if you never enabled it, because PowerShell flags suspicious content.

Reading it: pull the `ScriptBlockText` field. If the *command line* had `-EncodedCommand`, the value is
base64 of a **UTF-16LE** string — decode it to confirm what ran:

```powershell
$enc = 'VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAGgAZQBsAGwAbwAiAA=='
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($enc))
# -> Write-Output "hello"
```

(Note **Unicode/UTF-16LE**, not ASCII — a near-universal first mistake when decoding PowerShell.) The
module-04/10 tricks (compression with `IEX (New-Object IO.Compression…)`, string concatenation,
`Invoke-Obfuscation`) are *why* you read 4104 rather than the command line: the script block holds the text
after the engine unwrapped it.

### 5. Network, DNS, file, and registry telemetry (Sysmon)

- **ID 3 — Network connection.** Fields: `Image` (which process), `DestinationIp`, `DestinationPort`,
  `DestinationHostname`, `Initiated`. A `powershell.exe` or `rundll32.exe` making an outbound 443 to an
  external IP is the beacon you are hunting. Sysmon network logging is noisy, so configs usually scope it
  to high-risk images.
- **ID 22 — DNS query.** Fields: `Image`, `QueryName`, `QueryResults`. This catches C2 domains and
  DNS-tunnelling before a connection even completes, and it attributes the lookup to a **process** — which
  the DNS server's own logs cannot.
- **ID 11 — File create.** Fields: `Image`, `TargetFilename`. A shell writing a `.exe`/`.dll`/`.ps1` into
  `%APPDATA%`, `%TEMP%`, or `%PUBLIC%` is a classic drop.
- **ID 12/13/14 — Registry.** 12 = key create/delete, **13 = value set**, 14 = rename. Persistence shows
  here: a value written under `HKCU\…\CurrentVersion\Run` or `HKLM\…\Run`, or a Services key.

Because every Sysmon event carries the same **`ProcessGuid`**, you can take one suspicious process and
pull *its* network connections, *its* DNS queries, *its* file writes, and *its* registry edits in one
filter — that join is the point of Sysmon and the heart of the capstone exercise.

### 6. Correlating into a timeline

A single intrusion is a *sequence* across these sources. The analyst's deliverable is a timeline. Starting
from one anchor event (say the 4624 success after a 4625 burst, or a `winword.exe → powershell.exe`), you
walk outward by shared keys: same **account** (logon → process `SubjectUserName`), same **ProcessGuid**
(process → network/DNS/file/registry), same **host and time window**. The lab's capstone hands you a mixed
bag of events and asks for exactly this reconstruction.

## Tools reference

| Tool | Purpose | Key usage |
|---|---|---|
| **Event Viewer** (`eventvwr.msc`) | GUI browse/filter channels, "Filter Current Log", save selected events | First look; good for reading `Message` and the Details→XML view |
| **`wevtutil`** | CLI query/export/clear of channels | `wevtutil qe Security /c:5 /rd:true /f:xml` (last 5, XML); `wevtutil epl Security out.evtx` (export) |
| **`Get-WinEvent`** | PowerShell event query — the analyst's workhorse | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625}`; `.ToXml()` to get EventData fields; `-Path file.evtx` to read a saved log offline |
| **`Get-EventLog`** | Legacy cmdlet (classic logs only) | Avoid for new work; cannot read the Sysmon/PowerShell channels |
| **Sysmon v15.15** (`Sysmon64.exe`) | Install/configure the Sysmon driver + service | `-i config.xml` install, `-c config.xml` reconfigure, `-u` uninstall, `-c --` dump active config |
| **`auditpol`** | Query/set audit policy subcategories | `auditpol /get /category:*`; `/set /subcategory:"Process Creation" /success:enable` |
| **`SysmonView` / `EvtxECmd` (Zimmerman)** | Offline EVTX parsing & visualisation | Optional; `EvtxECmd.exe -f log.evtx --csv .` converts a channel to CSV for grep/Excel |
| **`jq` / Python** | Parse the SIEM-style JSON/XML samples off-Windows | Lab ships `parse-samples.py` so no Windows is strictly required |

## Common pitfalls

- **Enabling 4688 but not the command-line switch.** You get process names with blank command lines and
  conclude "auditing is useless." Set `ProcessCreationIncludeCmdLine_Enabled` too.
- **Confusing event-ID namespaces.** Sysmon ID 1 ≠ Security 4688 ≠ "1" anywhere else. Always pair an ID
  with its **provider/channel**.
- **Hex vs decimal PIDs.** Security 4688 PIDs are hex (`0x1a2c`); Sysmon PIDs are decimal (`6700`). To join
  the two sources, convert — or better, pivot on Sysmon's `ProcessGuid`.
- **Decoding `-enc` as ASCII.** PowerShell `-EncodedCommand` is base64 of **UTF-16LE**. Use
  `[Text.Encoding]::Unicode`, not `ASCII`, or you get garbled text.
- **Treating machine/`SYSTEM`/`ANONYMOUS LOGON` logons as findings.** They dominate 4624/4625 volume and
  are almost all benign; baseline them out first.
- **Reading only the `Message` string.** The friendly Message can lag or lack fields; the **EventData XML**
  is the source of truth. Learn `.ToXml()` early.
- **Trusting a default Sysmon config.** Out of the box Sysmon logs very little. Signal comes from the
  config; ours is intentionally minimal and commented so you can see *why* each rule is there.
- **Assuming the log is complete.** Channels are size-capped and wrap (oldest events overwritten). Check
  the channel's max size and retention before concluding "there's no event for that."

## Key takeaways

- Windows telemetry is only as good as its **configuration**: 4688+command line, Sysmon with a real
  config, and PowerShell Script Block logging are the three switches that make an endpoint analysable.
- **Logon type** turns a bare 4624 into intelligence: 2 vs 3 vs 10 separates a person at the keyboard from
  remote access from lateral movement.
- **Parent/child lineage** is the fastest process-level detection: learn normal parentage so
  `winword.exe → powershell.exe` jumps out.
- Read the **decoded script** (4104), not just the encoded command line, and remember it is UTF-16LE.
- Sysmon's **ProcessGuid** lets you join one process to all the network, DNS, file, and registry events it
  caused — the basis of every timeline.
- EventData **fields**, read from the XML, are the evidence; the ID and the Message are only signposts.

## Further reading

- MITRE ATT&CK: Data Source **DS0009 Process**, **DS0017 Command**, **DS0029 Network Traffic**; techniques
  **T1059.001** (PowerShell), **T1110** (Brute Force), **T1547.001** (Registry Run Keys), **T1021.001**
  (RDP), **T1070.001** (Clear Windows Event Logs).
- Microsoft, "Audit Process Creation" and "Command line process auditing" (docs.microsoft.com, Windows
  security auditing reference).
- Microsoft / Sysinternals, **Sysmon** documentation and schema (learn.microsoft.com/sysinternals/sysmon).
- SwiftOnSecurity and Olaf Hartong (`sysmon-modular`) public Sysmon configurations — study them as
  worked examples; do not treat any as drop-in truth.
- Microsoft, "About Logging Windows" / "PowerShell ♥ the Blue Team" (Script Block & module logging).
- Ultimate Windows Security, "Windows Security Log Event ID Encyclopedia" (public reference for event-ID
  field meanings and status/substatus codes).

## Detection and mitigation

This module's whole subject *is* detection, so this closing section is the one you will reuse on every
later module: the **minimum logging posture** an endpoint needs and the **baselines** that make a real
detection visible.

**Minimum endpoint logging posture (baseline this on every host you defend):**

1. **Audit policy.** Enable Success/Failure for *Logon*, *Logoff*, *Account Lockout*, *Special Logon*
   (4672), and *Process Creation* (4688) — and turn on `ProcessCreationIncludeCmdLine_Enabled`. Enable
   *Audit: Force audit policy subcategory settings* so legacy policy cannot silently override you.
2. **Sysmon** deployed fleet-wide with a *version-controlled* config (v15.15 here). Treat the config as
   code: review changes, document every exclusion (every `exclude` rule is a blind spot you are choosing).
3. **PowerShell** Script Block logging on everywhere; module logging where volume allows; consider
   transcription to a protected share for high-value hosts. Prefer PowerShell 5.1+/7 and Constrained
   Language Mode on locked-down endpoints.
4. **Log sizing and protection.** Raise channel max sizes (Security often needs hundreds of MB to avoid
   rapid wrap), and **forward** events off the endpoint (WEF or an agent) so clearing the local log
   (event 1102) does not destroy the evidence. Alert on **1102** itself.
5. **Integrity of the pipeline.** Monitor Sysmon service/driver state (tamper = ID 255, or the service
   stopping) and the audit configuration itself; an attacker who can turn logging off will.

**What to baseline, per source, before you hunt:**

- *Logons (4624/4625):* the normal rate and sources of machine-account, `SYSTEM`, and `ANONYMOUS LOGON`
  logons; which accounts legitimately get type 10 (RDP) and type 3 (service/share) access, and from where.
  A real finding is a deviation from this, not raw volume.
- *Process creation (4688 / Sysmon 1):* the set of normal parent→child relationships for your estate.
  Office→shell, `w3wp`/`sqlservr`→shell, `rundll32`/`regsvr32` with odd arguments, and LOLBins
  (`mshta`, `certutil`, `bitsadmin`) spawned from user processes are the deviations worth an alert.
- *Script blocks (4104):* normal admin scripting (SCCM, backup, inventory) so that `-enc`, download
  cradles (`Net.WebClient`, `IEX`), and AMSI-bypass strings stand out.
- *Network/DNS (Sysmon 3/22):* which processes *should* talk to the internet. `powershell.exe`,
  `rundll32.exe`, `mshta.exe`, or an Office app making external connections/queries is anomalous by
  default.
- *Files/registry (Sysmon 11/13):* normal writers of `%APPDATA%`/`%TEMP%` executables and normal owners of
  `Run`/`RunOnce` and service keys, so a new autorun written by a shell is immediately suspect.

**Mitigation, briefly** (you will go deep on these in later modules): patch and reduce the endpoint's
attack surface (disable or constrain macros, WSH, and unneeded LOLBins), apply least privilege so an
interactive user is not a local admin, and segment the network so a type-3 logon from an unexpected host is
both rarer and more detectable. For this module the mitigation that matters most is the simplest: **you
cannot detect, respond to, or mitigate what you never logged.** Instrument first.
