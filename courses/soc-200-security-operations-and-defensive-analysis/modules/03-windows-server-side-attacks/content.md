# Windows Server-Side Attacks

Course: SOC-200, Module 03 · Level 200 (OSDA) · Builds on Module 01 (*Attack Methodology Introduction* —
the kill-chain frame of recon → initial access → execution → persistence) and Module 02 (*Windows
Endpoint Introduction* — where Windows keeps its logs, the Security/System/Application channels, logon
events and the Sysmon basics). Module 02 taught you **where the telemetry lives and how to read one
event**; this module is about the **server** side of the house: the Windows boxes that *listen* — a file
server exposing SMB, a Remote Desktop host, an IIS web application, a database, a line-of-business
service — and how an attacker reaching those listening ports looks in the logs you already know how to read.

**This is a defensive module.** You will not run exploits. Instead you work the other way around: you are
handed (or you generate on a VM you own) the **telemetry** that server-side exploitation leaves behind,
and your job is to *detect* it, *triage* it, and *scope* it. The lab ships small, synthetic-but-realistic
log samples — a Security log, a System log, a Sysmon stream, an IIS log — carrying four server-side attack
scenarios buried in benign noise. Success is a detection firing and a correct call: *which host, which
account, which service, when did the attacker first win.*

Server-side attacks matter to a SOC because the server never sleeps and never clicks. There is no user to
phish; the attacker talks straight to a listening service. That has one enormous upside for the defender:
**the attack must cross an authentication or a request surface that is logged by default** — a failed
logon, an HTTP request, a service that falls over. The attacker cannot avoid leaving the first artefact.
This module is about recognising that first artefact and pulling the thread.

> **Scope and ethics.** Everything here is detection practice on data you own: synthetic sample logs
> shipped with the lab, or telemetry you generate on your *own* local Windows VM. No exploit code is
> provided or required. The sample IPs are RFC 5737 documentation addresses (`192.0.2.0/24`,
> `198.51.100.0/24`, `203.0.113.0/24`) and the host/service names are fictional. Nothing targets a real
> system.

## Learning objectives

By the end of this module you should be able to:

1. Describe the four server-side initial-access classes a SOC sees most — **credential brute force / spray
   against exposed services (RDP, SMB)**, **exploitation of a public-facing web application**,
   **exploitation of a vulnerable network service**, and **abuse of a legitimate remote-exec/service
   surface** — and name the kill-chain stage each occupies.
2. Read the Windows **logon telemetry** that every authentication-based attack produces: event IDs
   **4624 / 4625 / 4634 / 4647 / 4648 / 4672 / 4776**, the **logon-type** taxonomy (2, 3, 7, 10), and the
   **failure status / substatus codes** (`0xC000006A`, `0xC0000064`, `0xC0000234`, `0xC0000072`,
   `0xC000006F`) that tell *bad password* from *no such user* from *locked out*.
3. Distinguish, from the telemetry alone, a **brute force** (many attempts, one account) from a **password
   spray** (one attempt, many accounts) from a **successful** compromise (failures *then* a 4624 from the
   same source), and state the correlation rule for each.
4. Recognise **service-exploitation telemetry**: the System-log crash/restart trail (**7031 / 7034 / 7036
   / 7040 / 1000**), a **new service install (7045 / 4697)**, and — the decisive signal — an **anomalous
   child process of a service** in Sysmon Event 1 (e.g. `w3wp.exe` or a service binary spawning `cmd.exe`
   / `powershell.exe`).
5. Detect a **web shell** end to end by correlating the **IIS/W3C request log**, a **Sysmon Event 11**
   file-create in the web root, and the **Sysmon Event 1** process chain under `w3wp.exe`.
6. Write SIEM-ready detection logic (expressed as field/threshold pseudo-queries) for each scenario, state
   its known false positives, triage an alert to a verdict, and map the module to **MITRE ATT&CK**:
   **T1110**, **T1190**, **T1210**, **T1505.003**, **T1543.003**, **T1569.002**, **T1021.001**, **T1133**.

## Background

### What "server-side" means, and why it is a gift to the defender

In Module 01's kill chain, **initial access** is the moment the attacker first gets code or a session on a
target. There are two broad routes. *Client-side* (Module 04) tricks a human on the inside into running
something — a phished document, a malicious link. *Server-side* skips the human: the attacker sends bytes
directly to a service that is already listening on a port, and either **guesses a credential it will
accept** or **sends input that makes it misbehave**.

```
                 ┌─────────────────── a Windows server you must defend ──────────────────┐
  attacker  ───▶ │  :3389 RDP      :445 SMB      :80/443 IIS      :1433 SQL   :<x> svc     │
   (bytes        │     │              │              │               │           │         │
   on a wire)    │     ▼              ▼              ▼               ▼           ▼         │
                 │  guess a        guess a       send crafted    guess/inject  send crafted│
                 │  password       password      HTTP request    SQL           input       │
                 │     │              │              │               │           │         │
                 │  4625 x N       4625 x N       IIS log entry   4625 / app    service    │
                 │  then 4624      then 4624      + w3wp child    log           crash +     │
                 │  (T1110/        (T1110/        (T1190/         (T1190)       child proc  │
                 │   T1021.001)     T1110.003)     T1505.003)                   (T1210)     │
                 └────────────────────────────────────────────────────────────────────────┘
          Every arrow crosses a surface that logs by default. That first log line is your detection.
```

The defender's advantage: a listening service is **instrumented**. Authentication is logged (Security
log). HTTP requests are logged (IIS). A service that crashes is logged (System log + Windows Error
Reporting). And with **Sysmon** (Module 02) you additionally see *every process a service spawns*. The
attacker's very first interaction produces a record. Your job is to not let it drown in the noise of a
server that legitimately authenticates, serves and restarts things all day.

### The logon event you must know cold

Module 02 introduced the Security log. For server-side detection, internalise this small table — it is the
backbone of three of the four scenarios.

| Event | Meaning | Key fields you read |
|-------|---------|---------------------|
| **4624** | Logon **succeeded** | `LogonType`, `TargetUserName`, `IpAddress`, `AuthenticationPackageName`, `LogonId` |
| **4625** | Logon **failed** | same, plus `Status` / `SubStatus` (why it failed) |
| **4634 / 4647** | Logoff / user-initiated logoff | `LogonId` (ties back to the 4624) |
| **4648** | Logon using **explicit credentials** (`runas`, remote exec) | `SubjectUserName` (who), `TargetUserName` (as whom), `TargetServerName` |
| **4672** | **Special privileges** assigned at logon (admin-equivalent) | `PrivilegeList`, `LogonId` |
| **4776** | NTLM credential **validation** (on the validating host/DC) | `TargetUserName`, `Status` |

**Logon types** tell you *how* the session was established — and therefore which exposed service the
attacker hit:

| Type | Name | Server-side meaning |
|------|------|---------------------|
| 2 | Interactive | at the console / KVM — rare for remote attacks |
| **3** | **Network** | SMB, authenticated RPC, a logon over the wire — **spray/brute over 445** lands here |
| 7 | Unlock | workstation unlocked |
| **10** | **RemoteInteractive** | **RDP** (and RDS) — **RDP brute force** lands here |

**Failure status codes** (the `SubStatus` field of a 4625, or the `Status` of a 4776) turn a wall of
failures into a story:

| Code | Meaning | What it tells the analyst |
|------|---------|---------------------------|
| `0xC000006A` | **Wrong password**, user exists | brute force / spray against **valid** accounts |
| `0xC0000064` | **User does not exist** | user-enumeration or a spray list that is guessing names |
| `0xC000006F` | Logon **outside permitted hours** | policy, usually benign-but-notable |
| `0xC0000072` | Account **disabled** | spraying a stale/disabled account — attacker working an old list |
| `0xC0000234` | Account **locked out** | brute force tripped the lockout policy — loud and useful |
| `0xC0000070` | Workstation **restriction** | logon allowed but not from here |

A screen full of `0xC000006A` for one account = someone knows the account is real and is guessing its
password. A spread of `0xC0000064` = someone is guessing *names*. Reading the code first saves you ten
minutes of pivoting.

### The service-crash trail

When an attacker exploits a **memory-corruption** bug in a network service, the service often **crashes**
on the way to (or instead of) code execution. Windows is chatty about that:

- **7031 / 7034** (Service Control Manager): "The *X* service terminated unexpectedly." 7034 is the plain
  unexpected stop; 7031 adds the recovery action ("restart in 5000 ms").
- **1000** (Application Error) / **1001** (Windows Error Reporting): the faulting process, faulting module
  and **exception code** — `0xc0000005` is an **access violation**, the classic memory-corruption
  footprint.
- **7036** (SCM): "entered the running state / stopped state" — the churn around a crash-and-restart.
- **7040 / 7045 / 4697**: start-type changed / **a new service was installed** — exploitation frequently
  ends by installing a service for execution or persistence.

A service crashing once is a bug. A service crashing with an **access-violation**, restarting, and then
its process **spawning `cmd.exe`** seconds later is an exploit. The System log gives you the crash; Sysmon
gives you the child process; **correlation in time** gives you the verdict.

### The one Sysmon rule that catches server-side RCE

Carry this from Module 02 and burn it in: **service processes do not normally launch shells.** `w3wp.exe`
(IIS worker), `sqlservr.exe`, `spoolsv.exe`, `services.exe` and your line-of-business service binaries
serve requests; they do not spawn `cmd.exe`, `powershell.exe`, `whoami.exe`, `net.exe`, `certutil.exe` or
`rundll32.exe`. When **Sysmon Event 1** shows one of those as a **child** of a service `ParentImage`, you
are almost certainly looking at successful server-side code execution — a web shell, a deserialization
exploit, a SQL `xp_cmdshell`. This single parent/child relationship is the highest-signal, lowest-effort
server-side detection you will build, and it is independent of whatever CVE was used.

## Technique walkthroughs

Each walkthrough describes **what the attack is**, **why it works**, **the telemetry it generates**, and
**the exact records you will find in the lab samples**. No exploit steps — only the evidence trail.

### 1. Credential brute force and spray against exposed services (T1110, T1021.001, T1133)

**What it is.** The attacker finds RDP (3389) or SMB (445) reachable and simply **guesses credentials** —
either many passwords against one account (**brute force**, T1110.001) or one common password against many
accounts (**password spray**, T1110.003). Spray is the quieter cousin: by trying each account only once or
twice it stays under lockout thresholds.

**Why it works.** Exposed management ports plus weak or reused passwords. RDP on the internet is a
perennial ransomware entry point (T1133, External Remote Services). No software bug is needed — the service
is working exactly as designed; the password was simply guessable.

**Telemetry it generates.**
- **Brute force (RDP):** a burst of **4625**, `LogonType 10`, same `TargetUserName`, same `IpAddress`,
  `SubStatus 0xC000006A` — then, if it works, a **4624 `LogonType 10`** from *the same IP* for *the same
  account*, immediately followed by **4672** (because that account is an admin). The transition from a
  wall of 4625 to a single 4624 **from the same source** is the signature of a *successful* brute force —
  the single most important correlation in this module.
- **Spray (SMB/NTLM):** **4625**, `LogonType 3`, `AuthenticationPackageName NTLM`, **different**
  `TargetUserName` each time, same `IpAddress`, one or two attempts apiece — plus a matching **4776** per
  attempt on the validating host. Low and slow; you catch it by **distinct-account count per source**, not
  by raw volume.

**In the lab sample (`samples/security.csv`).** You will find, from `203.0.113.66`:
- A spray at **09:05** — eight 4625 type-3 NTLM events across `alice, bob, carol, dave, eve, svc_sql,
  svc_backup, Administrator`, each paired with a 4776, all `0xC000006A`, **all failed**.
- A brute force at **09:15:02–09:19:21** — **38** 4625 type-10 events against `Administrator`.
- A **success** at **09:19:52** — a 4624 type-10 for `Administrator` from `203.0.113.66`, then a 4672 at
  09:19:53. *The attacker won here.* Contrast with the benign `jsmith` RDP at 08:40 (two typos, success
  from the internal `198.51.100.25`).

### 2. Exploitation of a public-facing web application → web shell (T1190, T1505.003)

**What it is.** The attacker abuses a flaw in a web app reachable on 80/443 — an unrestricted file upload,
a path traversal, a deserialization bug — to **drop a web shell**: a small script (`.aspx`, `.ashx`,
`.php`) the app server will execute on request, giving command execution as the web identity.

**Why it works.** The web server is *designed* to run server-side code from its web root; if the attacker
can write a file there and reach it over HTTP, the server runs it. T1190 (Exploit Public-Facing
Application) is one of the most common initial-access vectors on the internet.

**Telemetry it generates.** Three corroborating sources, and you want all three for a clean verdict:
1. **IIS/W3C log** — the drop and the use: a `POST` that uploads the shell, then `GET`s to the new file
   path, often with a `cmd`/`c`-style query string, from an unusual client IP and a scripted
   **User-Agent** (`python-requests`, `curl`, `Go-http-client`) returning **200**.
2. **Sysmon Event 11 (FileCreate)** — `w3wp.exe` writing a new `.aspx` into `C:\inetpub\wwwroot\...`. A web
   worker creating executable content in its own web root is abnormal.
3. **Sysmon Event 1 (ProcessCreate)** — the money shot: `w3wp.exe` → `cmd.exe` → `whoami.exe`, then
   `w3wp.exe` → `powershell.exe -enc ...`, and a **Sysmon Event 3** network connection from that
   PowerShell back to the attacker (C2).

**In the lab sample (`samples/iis-w3svc1.log` + `samples/sysmon.jsonl`).** On `WIN-WEB01`: a `POST
/app/upload.aspx` (200) at **10:02:54** from `203.0.113.66` / `python-requests/2.32`, then `GET
/app/uploads/t3mp.aspx?c=whoami` at **10:03:08**. Sysmon shows **Event 11** creating
`C:\inetpub\wwwroot\app\uploads\t3mp.aspx` by `w3wp.exe` at 10:02:55, then `w3wp.exe → cmd.exe /c whoami`
at 10:03:10 and `w3wp.exe → powershell.exe -nop -w hidden -enc ...` at 10:04:02, with an Event 3 to
`203.0.113.66:443` at 10:04:20. Note the identity: `IIS APPPOOL\app` — processes running as an app-pool
identity spawning shells is the tell.

### 3. Exploitation of a vulnerable network service (T1210, T1203, T1543.003, T1569.002)

**What it is.** A service listening on the network has a memory-corruption or logic bug; crafted input
yields code execution in the service's context (frequently `SYSTEM`). This is "Exploitation of Remote
Services" (T1210) when it is a reachable Windows service.

**Why it works.** The service parses attacker-controlled input with a bug (buffer overflow, use-after-free,
unsafe deserialization). Success often runs code **as the service account**; failed or partial attempts
**crash** the service.

**Telemetry it generates.**
- The **crash trail** (System log): **7031/7034** unexpected termination, an **Application Error 1000**
  with exception code `0xc0000005`, then **7036** as the service restarts.
- The **execution tell** (Sysmon Event 1): the **service binary itself** becomes the `ParentImage` of a
  shell or a tool — e.g. the service process spawning `cmd.exe` to install something.
- The **follow-on**: a **7045 / 4697** new-service install, often with an `Image Path` in
  `C:\Windows\Temp` or `\ProgramData`, auto-start, `LocalSystem`.

**In the lab sample (`samples/system.csv` + `samples/sysmon.jsonl`).** On `WIN-SRV01`: `AcmeSyncSvc`
terminates unexpectedly (**7031**) at **10:30:01**, an **Application Error 1000** names
`acmesyncsvc.exe` faulting in `ntdll.dll` with `0xc0000005`, and the service re-enters running (**7036**)
at 10:30:06. In the same window Sysmon shows `C:\Program Files\Acme\acmesyncsvc.exe → cmd.exe /c "sc
create SysUpdate binPath= C:\Windows\Temp\su.exe ..."` at 10:30:05 — and the System log records the
**7045** install of `SysUpdate` (image `C:\Windows\Temp\su.exe`, auto-start, `LocalSystem`) at 10:31:15.
Crash + access-violation + service-spawns-`cmd` + rogue new service = exploited service, in one minute.

### 4. Abuse of a legitimate remote-exec / service surface (T1021, T1569.002, T1047)

**What it is.** Once an attacker has *valid* admin credentials (e.g. from Scenario 1), they do not need an
exploit to run code on another server — they use the **built-in** remote surfaces: a remotely-created
**service** (`sc.exe \\host create`), a **scheduled task**, **WMI**, **WinRM/PowerShell Remoting**, or
PsExec-style admin-share + service. This is the bridge to Module 13 (Lateral Movement); here you only need
to recognise its *server-side arrival*.

**Why it works.** These are sanctioned administration channels; with valid credentials they are
indistinguishable from IT work except by **context** — who, from where, to where, at what hour.

**Telemetry it generates.** A **4624 type 3** on the target (+ **4672** if admin), a **4648** on the
*source* if explicit creds were used, and the channel's own artefact: **7045/4697** (service),
**4698** (scheduled task), **WMI-Activity** operational log, or **WinRM/PowerShell 4104**. You detect it
by **baseline deviation**, not by the event's mere existence.

**In the lab sample.** The **7045 `SysUpdate`** install and the `sc create` command line in Scenario 3
double as this surface's artefact: a service created from a shell, pointing at `C:\Windows\Temp`. The
benign counterpart is the `svc_sql` type-3 Kerberos logons at 09:30 from the known app host — same event
ID, completely different story.

## Tools reference

Detection/analysis tooling only — no attack tools. One-line example each.

| Tool | Version | Use | Example |
|------|---------|-----|---------|
| **Windows Event Viewer / `Get-WinEvent`** | PowerShell 5.1 | Read/filter Security & System logs | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} \| ? {$_.Properties[19].Value -eq '203.0.113.66'}` |
| **Sysmon** | **v15.15** (schema 4.90) | Process/file/network telemetry on your own VM | `sysmon64 -accepteula -i sysmonconfig.xml` |
| **`jq`** | 1.7 | Query the `sysmon.jsonl` sample | `jq 'select(.EventID==1 and (.ParentImage\|test("w3wp")))' sysmon.jsonl` |
| **Python 3** | 3.11 | Load/count the CSV & JSONL samples; run/extend the generator | `python3 generate/Generate-Telemetry.py` |
| **LogParser 2.2** / PowerShell | — | Parse IIS W3C logs | `Select-String '203.0.113.66' iis-w3svc1.log` |
| **ELK** / **Splunk** (optional) | ELK 8.15 / Splunk 9.x | Ingest the samples and write the detections as real saved searches (previews Modules 15–16) | `index=win EventID=4625 \| stats dc(TargetUserName) by IpAddress` |
| **DeepBlueCLI** (optional) | 3.x | Reference blue-team EVTX triage script to compare your logic against | `.\DeepBlue.ps1 .\Security.evtx` |

## Common pitfalls

- **Counting volume instead of pattern.** A spray is *low* volume per account. If your brute-force rule
  only fires on "N failures," you miss the spray entirely. Count **distinct accounts per source** for
  spray, **failures per account per source** for brute force.
- **Forgetting the success event.** Dozens of 4625 are an *attempt*. The incident is the **4624 from the
  same source after the failures**. A triage that reports "brute force observed" but misses the trailing
  4624 misses the breach.
- **Ignoring the status code.** `0xC000006A` (bad password) vs `0xC0000064` (no such user) vs `0xC0000234`
  (locked out) change your verdict and your next pivot. Read it first.
- **Field position traps.** In raw EVTX, `IpAddress`, `LogonType` and `SubStatus` live at fixed
  **indices** in the event's `EventData`, not friendly names — know your SIEM's field mapping or you will
  filter on the wrong column. (The lab CSV gives you named columns to spare you this once.)
- **Timezones.** Sysmon `UtcTime` is UTC; the Security log renders in local time in Event Viewer but stores
  UTC. Correlating across sources with mismatched offsets desynchronises your timeline — normalise to UTC.
- **Treating any service restart as malicious.** Services restart for patches and config changes all day
  (7036 churn is normal). The malicious shape is crash-with-`0xc0000005` **plus** a rogue child **plus**
  tight timing — not a lone 7036.
- **Trusting the User-Agent / source IP as identity.** Both are attacker-controlled. Use them to *cluster*
  activity, not to attribute it.

## Detection and mitigation

### Detection logic (SIEM pseudo-rules)

Expressed as field/threshold logic you can port to ELK (KQL/EQL), Splunk (SPL) or a `Get-WinEvent` filter.
Each pairs with its false positives.

| # | Detection | Logic (pseudo) | Known false positives |
|---|-----------|----------------|-----------------------|
| D1 | **RDP/SMB brute force** | `EventID=4625` grouped by `IpAddress`,`TargetUserName` where `count ≥ 10` in 5 min | Broken service account with a stale password; a user fat-fingering after a password change |
| D2 | **Password spray** | `EventID=4625` grouped by `IpAddress` where `distinct(TargetUserName) ≥ 5` in 10 min | Vulnerability scanners, a misconfigured app retrying many identities |
| D3 | **Successful brute force (the breach)** | `4624` where `IpAddress` ∈ (IPs with ≥10 prior `4625` for same `TargetUserName` in last 15 min) | Admin who genuinely mistyped several times then succeeded — triage the source IP |
| D4 | **Account lockout from one source** | `4625 SubStatus=0xC0000234` grouped by `IpAddress` | Legitimate lockout storms after a mass password-policy change |
| D5 | **Service spawns a shell** | `Sysmon EventID=1` where `ParentImage` ∈ {`w3wp.exe`,`sqlservr.exe`,`spoolsv.exe`,`services.exe`,LOB service} **and** `Image` ∈ {`cmd.exe`,`powershell.exe`,`whoami.exe`,`net.exe`,`certutil.exe`,`rundll32.exe`} | Rare legit maintenance scripts invoked by a service — baseline and allowlist them |
| D6 | **Web shell dropped** | `Sysmon EventID=11` where `Image=w3wp.exe` **and** `TargetFilename` matches `\inetpub\wwwroot\*.(aspx\|ashx\|asmx\|php)` | Legitimate deploys writing to the web root (should come from a deploy pipeline, not `w3wp`) |
| D7 | **Web exploitation request pattern** | IIS `sc-status=200` to a recently-created script path, scripted `User-Agent`, `cs-uri-query` containing `cmd`/`whoami`/`powershell` | Monitoring probes, legitimate API clients using non-browser agents |
| D8 | **Service crash → RCE** | `System 7031/7034` or `1000 exc=0xc0000005` **time-correlated (±60s)** with D5 on the same host | A genuine service bug crashing with no accompanying child process (D5 absent) |
| D9 | **Suspicious new service** | `7045/4697` where `ImagePath` under `\Temp`,`\ProgramData`,`\Users` **or** unsigned | Legit installers occasionally stage here — verify signature/path/parent |

The lab answer key shows each of these firing (or correctly *not* firing) against the samples.

### Relevant event IDs (reference)

- **Security:** 4624 (logon), 4625 (failed logon), 4634/4647 (logoff), 4648 (explicit creds), 4672
  (special privileges), 4776 (NTLM validation), 4697 (service installed — Security channel), 4698
  (scheduled task created), 5140/5145 (network share access/detailed).
- **System:** 7031/7034 (service terminated unexpectedly), 7036 (service state change), 7040 (start-type
  change), 7045 (new service installed), 1000 (Application Error), 1001 (Windows Error Reporting).
- **Sysmon:** 1 (process create — `ParentImage`/`CommandLine`), 3 (network connect), 11 (file create), 13
  (registry), 17/18 (named pipe).
- **IIS:** W3C fields `cs-method`, `cs-uri-stem`, `cs-uri-query`, `c-ip`, `cs(User-Agent)`, `sc-status`.

### Mitigation (ranked, defender-actionable)

1. **Shrink the attack surface.** Do not expose RDP/SMB/SQL/management services to untrusted networks —
   put them behind a VPN or a bastion; firewall 3389/445/1433 at the perimeter (cuts T1133/T1110 at the
   root).
2. **Kill guessable auth.** Enforce strong/long passwords, **account lockout** (makes D4 loud and slows
   brute force), **MFA** on RDP/remote access, and **Network Level Authentication** for RDP.
3. **Patch the listeners.** Vulnerable-service exploitation (T1210) dies with patching; prioritise
   internet-facing and network-reachable services and keep an asset/version inventory.
4. **Harden the web tier.** Least-privilege app-pool identities, deny write/execute in the web root,
   validate uploads, WAF in front of public apps — and alert on D5/D6 regardless (defence in depth).
5. **Service hardening.** Run services as low-privilege accounts, not `LocalSystem` where avoidable;
   monitor **7045/4697** for new services; restrict who can create services/tasks remotely.
6. **Turn the telemetry on and centralise it.** Enable **Audit Logon** (success+failure), **Audit Process
   Creation** with command line (4688), deploy **Sysmon** with a reviewed config, and ship Security/System/
   Sysmon/IIS to the SIEM (Modules 15–16). A detection you never collected the data for cannot fire.

### MITRE ATT&CK mapping

| Technique | ID | Primary data source in this module |
|-----------|----|------------------------------------|
| Brute Force | **T1110** (.001 guessing, .003 spray) | Security 4625/4624/4776 |
| External Remote Services | **T1133** | Security 4624 type 10 from external IP |
| Remote Services: RDP | **T1021.001** | Security 4624/4625 type 10 |
| Exploit Public-Facing Application | **T1190** | IIS log + Sysmon 1/11 |
| Server Software Component: Web Shell | **T1505.003** | Sysmon 11 + IIS + Sysmon 1 (`w3wp` child) |
| Exploitation of Remote Services | **T1210** | System 7031/1000 + Sysmon 1 |
| Exploitation for Client/Priv Execution | **T1203** | Application Error 1000 `0xc0000005` |
| Create or Modify System Process: Service | **T1543.003** | System 7045 / Security 4697 |
| System Services: Service Execution | **T1569.002** | 7045 + `sc create` command line |

## Key takeaways

- Server-side attacks talk to a **listening service**, so the attacker's first move always crosses an
  **authentication, request, or crash surface that logs by default** — that first record is your detection.
- **Read the logon trio in order:** the failure **status code** (what kind of failure), the **logon type**
  (which service), then the **4624 success from the same source** (did they win). Failures are an attempt;
  the trailing 4624 is the breach.
- **Brute force ≠ spray:** many attempts/one account vs one attempt/many accounts. Detect them with
  different aggregations.
- **Services do not spawn shells.** `w3wp.exe`/`sqlservr.exe`/service binaries → `cmd`/`powershell` in
  Sysmon Event 1 is the highest-signal, CVE-independent server-side RCE detection you have.
- **Correlate across sources.** A web-shell verdict is IIS + Sysmon 11 + Sysmon 1; a service-exploit
  verdict is System 7031/1000 + a rogue child in the same ±60s window. One source is a lead; three sources
  is a finding.
- **Baseline before you alert.** Servers authenticate, serve and restart all day; the malicious signal is
  context and correlation, not a lone event ID.

## Further reading

- MITRE ATT&CK: [T1110](https://attack.mitre.org/techniques/T1110/),
  [T1190](https://attack.mitre.org/techniques/T1190/),
  [T1210](https://attack.mitre.org/techniques/T1210/),
  [T1505.003](https://attack.mitre.org/techniques/T1505/003/),
  [T1543.003](https://attack.mitre.org/techniques/T1543/003/),
  [T1021.001](https://attack.mitre.org/techniques/T1021/001/).
- Microsoft, *Audit Logon* and the 4624/4625 event references (Windows security auditing docs).
- Microsoft, [Windows authentication / logon-type and status-code tables](https://learn.microsoft.com/windows-server/security/).
- Microsoft Sysinternals, [Sysmon documentation](https://learn.microsoft.com/sysinternals/downloads/sysmon)
  and the SwiftOnSecurity / Olaf Hartong `sysmon-modular` reference configs.
- Microsoft, [IIS logging (W3C fields) reference](https://learn.microsoft.com/iis/).
- NSA/CISA, *Detect and Prevent Web Shell Malware* (joint advisory).
- MITRE CAR and Sigma rule repositories — cross-check your D1–D9 logic against published analytics.
