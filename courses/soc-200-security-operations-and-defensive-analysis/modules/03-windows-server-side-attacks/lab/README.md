# Lab: Windows Server-Side Attacks (detection)

Course: SOC-200, Module 03 · Builds on Module 02's log-reading discipline (Security/System/Sysmon
channels, logon events) and Module 01's kill chain. This is a **defensive, build-then-detect** lab: you
analyse the **telemetry** that four server-side attacks leave behind and produce correct detections and
triage verdicts. **No exploits are run.**

The lab ships a small set of **synthetic-but-realistic** log samples (`samples/`) carrying four attack
scenarios hidden in benign noise. You detect the scenarios, scope them, and write SIEM-ready rules. Every
exercise's success condition is **a correct identification from the logs** or **a detection that fires on
the sample** — never a stolen credential or a working exploit.

> **Legal/ethical scope.** Everything is analysis of data you own: the shipped samples, or telemetry you
> generate on your *own* local Windows VM. Sample IPs are RFC 5737 documentation ranges; hosts and
> services are fictional. No exploit code is provided or required.

## Goal

Given `content.md`'s logon-event table, failure-status codes, service-crash trail and the "services don't
spawn shells" rule, prove you can: confirm what telemetry you have; separate benign server noise from
attack signal; identify **which host, which account, which service, and the exact time the attacker first
succeeded** for each of four scenarios; and write detection logic (D1–D9) that fires on the sample with
stated false positives.

## Requirements

**Primary path (fully reproducible, no VM needed): analyse the shipped samples.** You need only:

- **Python 3.11** (to regenerate/vary the samples and for quick queries), and/or **`jq` 1.7**, and/or
  **PowerShell 5.1+** — any one is enough; a spreadsheet works for the CSVs too.
- Optionally **ELK 8.15** or **Splunk 9.x** to ingest the samples and write the detections as real saved
  searches (a preview of Modules 15–16). Not required.

**Optional "build-your-own" path (generate real telemetry): a Windows VM you own.**

- **Windows Server 2022** or **Windows 11** *Evaluation* (Microsoft Evaluation Center, free ~180-day
  eval), **Sysmon v15.15** (Sysinternals), PowerShell 5.1, Microsoft Defender on. Snapshot clean first.
- Use `scripts/Enable-ServerAuditing.ps1` and `scripts/Get-TelemetryStatus.ps1` to turn on and verify the
  audit sources. You can reproduce the *authentication* scenarios yourself (type wrong passwords against
  your own VM to make 4625s, then a correct one for the 4624). **The service-exploitation and web-shell
  scenarios are NOT reproducible without exploit code, which this lab does not provide** — use the shipped
  samples for those. See the honesty note below.

### Honest reproducibility note

The brute-force/spray telemetry is trivially reproducible on your own VM (wrong then right passwords). The
**web-shell** and **vulnerable-service** telemetry would require actually exploiting software, which is out
of scope for a defensive module and not shipped. Those scenarios are delivered as **synthetic samples**
that faithfully reproduce the *artefacts* (IIS entries, Sysmon parent/child chains, 7031/1000/7045 trails)
so your detection practice is realistic, while nothing weaponised changes hands. The samples are
**deterministic** — regenerate them any time with `python3 generate/Generate-Telemetry.py`.

## Provided files

```
lab/
  README.md                          (this file)
  generate/Generate-Telemetry.py     deterministic synthetic-telemetry generator (benign; no exploit)
  samples/security.csv               Security log: 4624/4625/4672/4776 (brute force + spray + benign)
  samples/system.csv                 System log: 7031/7036/7045/1000 (service crash + new service)
  samples/sysmon.jsonl               Sysmon: Event 1/3/11 (web-shell chain + rogue service child + noise)
  samples/iis-w3svc1.log             IIS W3C log for WIN-WEB01 (upload + web-shell requests + benign)
  scripts/Enable-ServerAuditing.ps1  OPTIONAL own-VM: enable logon + 4688 auditing (elevated)
  scripts/Get-TelemetryStatus.ps1    OPTIONAL own-VM: READ-ONLY confirm sources live + record versions
```

## Environment / scenario diagram

```
   ┌──────────── fictional CORP environment represented in the samples ─────────────┐
   │                                                                                 │
   │   WIN-SRV01  192.0.2.10   file/app server   RDP :3389  SMB :445                  │
   │      └─ Scenario B: SMB/NTLM password spray (09:05, failed)                      │
   │      └─ Scenario A: RDP brute force on Administrator (09:15) -> SUCCESS 09:19:52 │
   │      └─ Scenario D: AcmeSyncSvc crash+restart (10:30) -> rogue child -> 7045     │
   │                                                                                  │
   │   WIN-WEB01  192.0.2.20   public IIS app     HTTPS :443                           │
   │      └─ Scenario C: upload.aspx -> t3mp.aspx web shell (10:02) -> w3wp children   │
   │                                                                                  │
   │   attacker  203.0.113.66   (external)        analyst reads: Security/System/      │
   │   admin wks 198.51.100.25  (benign jsmith)                   Sysmon/IIS samples   │
   └──────────────────────────────────────────────────────────────────────────────────┘
      All addresses are RFC 5737 documentation IPs. Nothing is real or routable.
```

## Setup

1. From this `lab/` directory, confirm the samples are present: `ls samples/`. To regenerate (or make a
   variant to re-test yourself), run `python3 generate/Generate-Telemetry.py`.
2. Pick your tooling: load the CSVs in a spreadsheet or `Import-Csv`; query `sysmon.jsonl` with `jq`;
   `Select-String`/`grep` the IIS log. Optionally ingest all four into ELK/Splunk.
3. (Optional own-VM path only.) On a snapshotted VM you own, run `scripts/Enable-ServerAuditing.ps1` then
   `scripts/Get-TelemetryStatus.ps1`; install Sysmon v15.15.
4. Keep a lab notebook: for every finding record the **host, account, source IP, event IDs, exact
   timestamps (UTC)** and the **detection logic** you would write.

## Exercises

Ordered easy → hard; the last combines everything. Each gives a scenario and a measurable success
condition. No solutions here — see `answers/`.

### Exercise 1 — Know your telemetry (baseline)

**Scenario.** Before hunting, state what you are looking at. A detection you can't ground in a real field
is worthless.

**Tasks.** For each sample file, list the **channel**, the **event IDs / record types** present, and the
**fields** you will pivot on (e.g. for `security.csv`: `EventID, TimeCreated, TargetUserName, LogonType,
IpAddress, Status, SubStatus`). Count total records per file. (Own-VM path: run `Get-TelemetryStatus.ps1`
and record versions instead.)

**Success condition.** A one-page map: file → channel → event IDs present → pivot fields → record count.
You can state, without yet analysing, which file would carry a brute force, a web shell, and a service
crash.

### Exercise 2 — Brute force vs password spray

**Scenario.** `security.csv` holds two different credential attacks from one external IP. Tell them apart.

**Tasks.** In `security.csv`, aggregate `EventID=4625` by `IpAddress`, then by `TargetUserName`. Identify
(a) the **spray** — one source, many accounts, ~1 attempt each — and (b) the **brute force** — one source,
one account, many attempts. For each, report the **source IP**, the **accounts**, the **logon type**, the
**auth package**, the **failure SubStatus code and its meaning**, and the **time window**.

**Success condition.** A two-row finding (spray / brute force) with source IP `203.0.113.66`, the spray's
distinct-account count, the brute force's attempt count against `Administrator`, the logon types (3 vs 10),
and the SubStatus decoded. State which detection (D1 vs D2) catches each and why volume-based rules alone
miss the spray.

### Exercise 3 — Did the attacker get in? (the success event)

**Scenario.** Attempts are noise; the breach is a success *from the same source*. Find it.

**Tasks.** Search `security.csv` for a **4624** whose `IpAddress` matches a source that just produced a
wall of 4625 for the same account. Note its `LogonType`, the following **4672**, and the `LogonId`. Compare
to the benign `jsmith` logon (also preceded by failures) and explain why one is an incident and one is not.

**Success condition.** You report the exact **successful-breach event**: `Administrator`, `LogonType 10`,
from `203.0.113.66`, at **09:19:52**, LogonId `0x5C8E41`, with a 4672 at 09:19:53 — and you correctly
exclude the 08:40 `jsmith` success (internal source `198.51.100.25`, two typos) as benign. State detection
D3.

### Exercise 4 — The web shell (multi-source correlation)

**Scenario.** `WIN-WEB01` may have been compromised through its public web app. Prove it across three
sources.

**Tasks.** In `iis-w3svc1.log`, find the suspicious request pattern (unusual client IP, scripted
User-Agent, a `POST` upload then `GET`s with a `cmd`-style query). In `sysmon.jsonl`, find the **Event 11**
that created the dropped file and the **Event 1** chain under `w3wp.exe`, plus any **Event 3** egress.
Build the timeline.

**Success condition.** A correlated web-shell finding naming: the dropped file
`C:\inetpub\wwwroot\app\uploads\t3mp.aspx` (created 10:02:55 by `w3wp.exe`), the first execution
(`w3wp.exe → cmd.exe /c whoami` at 10:03:10) under identity `IIS APPPOOL\app`, the C2 egress
(`powershell.exe → 203.0.113.66:443` at 10:04:20), and the matching IIS lines. State detections D5/D6/D7.

### Exercise 5 — The exploited service

**Scenario.** `WIN-SRV01`'s `AcmeSyncSvc` behaved oddly around 10:30. Decide: ordinary bug or exploited?

**Tasks.** In `system.csv`, read the crash trail (7031, the Application Error 1000 and its exception code,
the 7036 restart) and any **7045**. In `sysmon.jsonl`, find the process the service binary spawned. Decide
whether this is a benign crash or exploitation, and justify with the correlation.

**Success condition.** A verdict of **exploited service**, justified by: 7031 at 10:30:01 + Application
Error 1000 `0xc0000005` + `acmesyncsvc.exe → cmd.exe` at 10:30:05 running `sc create SysUpdate ...` +
the **7045** install of `SysUpdate` (image `C:\Windows\Temp\su.exe`, LocalSystem) at 10:31:15 — all within
~75s. State detections D8/D5/D9 and contrast with the benign 08:05 Windows Update 7036.

### Exercise 6 — Baseline the benign noise

**Scenario.** Rules that don't account for legitimate server activity page the analyst at 3 a.m. for
nothing. Build the allowlist.

**Tasks.** Catalogue the **benign** events in the samples: the internal `jsmith` RDP (with typos) from
`198.51.100.25`, the `svc_sql` type-3 **Kerberos** logons from the known app host, the 08:05 Windows Update
7036, the normal browser IIS hits, the scheduled `gpupdate`. For each, state *why* it resembles an attack
and the **discriminator** that keeps your rule from firing on it.

**Success condition.** A baseline table of ≥4 benign events, each with the attack it could be confused with
and the discriminating field/condition (internal vs external IP, Kerberos vs NTLM, presence/absence of a
rogue child, deploy-pipeline vs `w3wp` file writes). At least two false positives from D1–D9 explained.

### Exercise 7 — Write and fire the detections

**Scenario.** Turn your findings into rules.

**Tasks.** For each of the four scenarios, write the detection as field/threshold pseudo-logic (or a real
ELK/Splunk query, or a `Get-WinEvent` filter / `jq` expression). Run it against the sample and show it
**matches the attack records and not the benign ones**. Record each rule's known false positive.

**Success condition.** Four working detections (brute-force-success, spray, web shell, service-exploit)
that each select the correct records from the samples and reject the benign look-alikes, with a stated
false positive apiece. Expressing even two of them as runnable `jq`/PowerShell/SPL earns full marks.

### Exercise 8 — Triage report (capstone)

**Scenario.** Produce the SOC deliverable: one incident timeline and triage write-up across all four
scenarios.

**Tasks.** Assemble a single UTC timeline (09:05 spray → 09:15 RDP brute → 09:19:52 breach → 10:02 web
shell → 10:30 service exploit → 10:31 new service), assign each event an **ATT&CK ID**, give each scenario
a **severity and verdict** (true positive / benign), name the **detection** that caught it and the
**mitigation** that would have prevented or constrained it, and state whether you **reproduced** the
telemetry (auth scenarios on a VM) or **analysed the shipped sample** (web shell, service exploit) — be
honest about which.

**Success condition.** A complete timeline + triage matrix (one row per scenario: time, host, account/IP,
ATT&CK ID, data source, detection D#, verdict, mitigation, reproduced-vs-sample). This matrix is the
module's capstone artefact and the thing you would hand an incident lead.

## Teardown

The primary path writes nothing outside `lab/samples/` — delete and regenerate with
`python3 generate/Generate-Telemetry.py` to reset. For the optional own-VM path, restore your clean VM
snapshot (fastest), or revert the `auditpol` subcategories set by `Enable-ServerAuditing.ps1` and uninstall
Sysmon with `sysmon64 -u`.
