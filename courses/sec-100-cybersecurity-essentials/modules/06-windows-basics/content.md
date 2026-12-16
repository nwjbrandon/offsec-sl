# Windows Basics

Course: SEC-100 (Cybersecurity Essentials) · Module 06 · Level 100 (OSCC-SEC)
Previous: Linux Basics · Next: Data Transformation Fundamentals

Microsoft Windows runs on the overwhelming majority of corporate desktops and a large share of
servers. If you work in security, most of the endpoints you defend, test, or investigate will be
Windows. This module builds the vocabulary and the hands-on habits you need before the later
offensive (Attacking Endpoints), defensive (SOC, incident response), and scripting (PowerShell)
modules. We stay introductory and define every term — but everything is tied to something you can
actually do.

> Scope note: Linux fundamentals are covered in Module 05, and PowerShell *scripting* (variables,
> loops, functions, pipelines) is covered in Module 09. Here we use only a handful of basic cmdlets
> to read system state. We will not write PowerShell scripts in this module.

## Learning objectives

By the end of this module you should be able to:

1. Describe the major pieces of Windows architecture — user mode vs kernel mode, processes and
   services, the registry, and the Windows API — and explain why each matters to a defender or attacker.
2. Explain how the NTFS filesystem, drive letters, and Alternate Data Streams (ADS) work, and locate
   data hidden in an ADS.
3. Distinguish local accounts from domain accounts, define users, groups, and SIDs, and give a
   one-paragraph description of Active Directory and a Windows domain.
4. Explain NTFS permissions / ACLs and User Account Control (UAC), and relate them to the principle
   of least privilege.
5. Use the built-in tools (Task Manager, Services, Event Viewer, Registry Editor) and the command
   line (`cmd` basics and the cmdlets `Get-Process`, `Get-Service`, `Get-ChildItem`) to inspect a
   system.
6. Read Windows Event Logs as a security data source and extract specific evidence (a logon, a new
   service, a created account) from an exported log.

## Background

### Why Windows literacy matters

Windows is where the users are. Phishing lands on a Windows laptop; a stolen password is used to RDP
into a Windows server; ransomware encrypts a Windows file share. Attackers invest heavily in Windows
tradecraft because that is where the value is, and defenders must understand the same platform to
spot them. A SOC analyst who cannot read a Windows event log, or a tester who cannot enumerate local
groups, is working blind on the most common operating system in the enterprise.

### User mode and kernel mode

Windows splits execution into two privilege levels enforced by the CPU:

```
          USER MODE (restricted)                     KERNEL MODE (full control)
 ┌─────────────────────────────────────┐    ┌────────────────────────────────────────┐
 │  Your apps: browser, Word, cmd,      │    │  Windows kernel (ntoskrnl.exe)           │
 │  powershell.exe, malware...          │    │  Device drivers                          │
 │                                      │    │  Memory manager, scheduler, I/O          │
 │  Each runs in its OWN address space  │    │  Hardware access                         │
 │  (cannot touch another's memory)     │    │                                          │
 └───────────────┬─────────────────────┘    └────────────────────┬─────────────────────┘
                 │   Windows API (user32, kernel32, advapi32...)  │
                 └──────────────► system call ("syscall") ────────┘
```

- **User mode** is where ordinary programs run. A crash here takes down one program, not the machine.
  Each process gets its own private virtual address space, so one program cannot read or corrupt
  another's memory directly.
- **Kernel mode** is where the operating system core and device drivers run. Code here can touch any
  memory and any hardware. A bug here is a Blue Screen (bugcheck) — or, if an attacker reaches it, a
  total compromise. This is why a malicious or vulnerable *driver* is so dangerous: it runs in kernel
  mode.

User-mode programs cannot do anything privileged (open a file, allocate memory, create a thread)
without asking the kernel through a **system call**. They almost never make raw syscalls themselves;
instead they call the **Windows API**.

### The Windows API (high level)

The Windows API is the documented set of functions the OS offers to programs, exposed through system
DLLs (dynamic-link libraries) such as `kernel32.dll` (processes, files), `advapi32.dll` (registry,
services, security), and `user32.dll` (windows, input). When a program calls `CreateFileW` to open a
file, the DLL eventually performs the syscall into the kernel. You do not need to program against the
API in this course, but you should recognise the names: security logs and malware reports constantly
mention API calls, and they are simply "the program asked Windows to do X."

### Processes, threads, and services

- A **process** is a running program: its own memory space, one or more threads, a security token
  (which user it runs as), and a numeric **PID** (process ID). `explorer.exe`, `chrome.exe`, and
  `powershell.exe` are processes.
- A **thread** is a unit of execution inside a process. One process can have many threads.
- A **service** is a process that runs in the background without a logged-in user, usually starting
  at boot — the Windows equivalent of a Linux daemon. Services are managed by the **Service Control
  Manager (SCM)** and often run as powerful accounts such as `LocalSystem`. Examples: the Print
  Spooler, Windows Update, a database engine. Because services are persistent and often highly
  privileged, attackers love to **install a new service** as a way to keep access across reboots —
  this is exactly what you will investigate in the lab.

### The registry

The **Windows Registry** is a hierarchical database of configuration settings for the OS, hardware,
services, and applications. Think of it as "one giant settings file" that is actually a tree of
**keys** (folders) and **values** (name/data pairs).

```
HKEY_LOCAL_MACHINE  (HKLM)   machine-wide settings (needs admin to change)
  └─ SOFTWARE\Microsoft\Windows\CurrentVersion\Run   programs started at every login
  └─ SYSTEM\CurrentControlSet\Services\<name>        one key per installed service
HKEY_CURRENT_USER   (HKCU)   the logged-in user's settings
  └─ SOFTWARE\Microsoft\Windows\CurrentVersion\Run   programs started for THIS user at login
HKEY_CLASSES_ROOT   (HKCR)   file-type associations
HKEY_USERS          (HKU)    all loaded user profiles
```

On disk the registry lives in **hives** — files such as `SYSTEM`, `SOFTWARE`, and `SAM` under
`C:\Windows\System32\config`, plus each user's `NTUSER.DAT`. The security relevance is huge: the
`...\CurrentVersion\Run` keys are the classic **autorun persistence** location (a value there runs
every time the user logs in), and service configuration lives in the registry too. Reading registry
"autoruns" is one of the first things an investigator does.

### The NTFS filesystem, drive letters, and ADS

Windows storage is organised by **drive letters** (`C:`, `D:`, ...) rather than a single root `/`.
`C:\` is almost always the system volume. Paths use backslashes: `C:\Users\jdoe\Downloads\file.txt`.
Key locations:

| Path | Contents |
|---|---|
| `C:\Windows\System32` | Core OS binaries and DLLs (despite "32", this is the 64-bit system dir) |
| `C:\Windows\Temp`, `%TEMP%` | Temporary files — a common place attackers drop tools |
| `C:\Users\<name>` | A user's profile (`Desktop`, `Downloads`, `AppData`) |
| `C:\Users\<name>\AppData` | Per-user application data; `Roaming` syncs in a domain |
| `C:\Program Files` | Installed 64-bit applications |

The modern filesystem is **NTFS** (New Technology File System). Beyond ordinary files it provides:

- **Permissions / ACLs** on every file and folder (next section).
- **Journaling** for crash resilience.
- **Alternate Data Streams (ADS):** a single file can carry extra, hidden named streams of data
  besides its main content. The syntax is `filename:streamname`. The main content is the unnamed
  `$DATA` stream; `invoice.pdf:payload.ps1` would be a second stream riding along inside
  `invoice.pdf`. A normal directory listing shows only the visible file and its visible size, so ADS
  is a classic hiding spot for malware. Windows itself uses an ADS called `Zone.Identifier` (the
  "Mark of the Web") to remember that a file came from the internet. You will find data hidden in an
  ADS in the lab.

### Users, groups, SIDs; local vs domain; Active Directory

Every security principal — a user, a group, a computer — is identified internally not by its name but
by a **Security Identifier (SID)**, a string like `S-1-5-21-1004336348-1177238915-682003330-1001`.
Names can be renamed; the SID is the stable identity that permissions actually reference. Some SIDs
are well-known and identical everywhere, e.g. `S-1-5-18` = LocalSystem, and a SID ending in `-500` is
the built-in Administrator; `-501` is Guest.

- **Users** log in and own a security token. **Groups** bundle permissions so you grant access to a
  group (e.g. `Administrators`, `Users`, `Remote Desktop Users`) rather than to individuals.
- **Local accounts** exist only on one machine, stored in that machine's **SAM** database. A local
  `jdoe` on WKSTN-07 is unrelated to a local `jdoe` on another box.
- **Domain accounts** live centrally in **Active Directory (AD)**, Microsoft's directory service. A
  **domain** is a group of computers and accounts under one central authority (a **Domain
  Controller**, DC). You log in once with a domain account (`CORP\jdoe`) and can use it on any
  machine joined to the domain. AD is the backbone of nearly every corporate network, which is why so
  much enterprise attack and defense — covered in later OffSec courses — revolves around it. For now,
  remember the distinction: *local = one machine's SAM; domain = central AD, usable everywhere in the
  domain.*

```
   LOCAL (standalone)                      DOMAIN (Active Directory)
   ┌───────────────┐                       ┌───────────────┐   ┌───────────────┐
   │  WKSTN-07     │                        │  WKSTN-07     │   │  SERVER-01    │
   │  SAM: jdoe,   │                        │ joined to ────┼───┤ joined to     │
   │  Administrator│                        │  corp.local   │   │  corp.local   │
   └───────────────┘                        └───────┬───────┘   └───────┬───────┘
   accounts valid only here                         └──────┬────────────┘
                                                      ┌─────┴──────┐
                                                      │  DC01       │  Active Directory:
                                                      │ corp.local  │  CORP\jdoe usable on both
                                                      └─────────────┘
```

### Permissions / ACLs and UAC

Every NTFS object has a **security descriptor** containing a **DACL** (Discretionary Access Control
List) — an ordered list of **ACEs** (Access Control Entries) that say "this SID is allowed/denied
these rights (read, write, execute, full control...)." When you try to open a file, the kernel walks
the DACL against your token's SIDs and decides. Misconfigured ACLs (e.g. a service binary that any
user can overwrite) are a common privilege-escalation path.

**User Account Control (UAC)** is the prompt you see ("Do you want to allow this app to make
changes?"). Even when you are an administrator, your programs run with a **filtered (standard-user)
token** by default. Performing an administrative action requires **elevation** — clicking through the
UAC prompt — which hands the program the **full administrator token**. UAC is a convenience and
speed-bump boundary that encourages running with least privilege day to day; it is not a hard security
boundary against local malware, and attackers use "UAC bypass" tricks. The security takeaway: *run as
a standard user, elevate only when needed.*

### Windows logging: the Event Log

Windows records events into structured logs you read with **Event Viewer** or the `Get-WinEvent`
cmdlet. The three classic logs plus modern channels:

| Log / channel | What it holds |
|---|---|
| **Security** | Audited security events: logons, privilege use, account changes, object access |
| **System** | OS and driver events: service starts/stops, crashes, driver loads |
| **Application** | Events from installed applications |
| Microsoft-Windows-* channels | Fine-grained per-component logs (PowerShell, Sysmon, etc.) |

Events are identified by a numeric **Event ID**. A few every analyst memorises:

| Event ID | Meaning | Why it matters |
|---|---|---|
| 4624 | An account **logged on** successfully | Who got in, from where, what logon type |
| 4625 | An account **failed to log on** | Many in a row = brute force / password spray |
| 4688 | A **new process** was created | Shows command lines — catches malicious commands |
| 4720 | A **user account was created** | New account = possible backdoor |
| 4732 | A member was **added to a local group** | e.g. added to Administrators = privilege grab |
| 7045 | A **new service was installed** | Classic persistence (System log, SCM) |
| 1102 | The **audit log was cleared** | Anti-forensics; attacker covering tracks |

**Logon types** on 4624/4625 tell you *how* someone connected: 2 = interactive (at the keyboard),
3 = network (e.g. SMB file share), 10 = RemoteInteractive (RDP). A successful Type 10 logon from an
unexpected IP, right after a burst of 4625 failures from the same IP, is a textbook remote intrusion
— and is exactly the story encoded in this module's lab data.

## Technique walkthroughs

These are the hands-on skills. The lab lets you practise the analysis parts on any OS using provided
sample artifacts; the live Windows commands are shown here (and in the optional lab path) so you know
what you would run on a real box.

### 1. Inspecting processes

**Why:** triage starts with "what is running?" Malware is a process; unusual parent/child
relationships (e.g. Word spawning `powershell.exe`) are red flags.

Live Windows — `cmd`:

```cmd
tasklist                        REM list all processes with PIDs
tasklist /svc                   REM show which services each process hosts
taskkill /PID 5188 /F           REM force-kill a process by PID
```

Live Windows — PowerShell (preferred; richer output):

```powershell
Get-Process                                   # all processes
Get-Process powershell                         # by name
Get-Process | Sort-Object CPU -Descending | Select-Object -First 5
```

GUI: **Task Manager** (`Ctrl+Shift+Esc`) → Details tab shows PID, user, and command line (enable the
column). The **Services** tab and the standalone **Services** console (`services.msc`) show services.

Expected output: a table of names and PIDs. You are looking for the odd one out — a system-sounding
name running from a user or `Temp` directory, or a short-lived process with a suspicious command line.

### 2. Inspecting services

**Why:** services run with high privilege and survive reboots, so they are a top persistence
mechanism. A service named to look legitimate ("WinDefendUpd") but pointing at `C:\Windows\Temp` is a
giveaway.

Live Windows:

```cmd
sc query                        REM running services
sc qc WinDefendUpd              REM full config incl. BINARY_PATH_NAME of one service
```

```powershell
Get-Service                                   # all services and their status
Get-Service | Where-Object Status -eq 'Running'
```

GUI: `services.msc`. In the registry, every service is a key under
`HKLM\SYSTEM\CurrentControlSet\Services\<name>` whose `ImagePath` value is the executable — this is
what you will inspect in the lab's registry export.

### 3. Reading the filesystem and finding ADS

**Why:** you need to list files (including hidden ones), read a directory recursively, and reveal
Alternate Data Streams where data can hide.

Live Windows — `cmd`:

```cmd
dir C:\Users\jdoe\Downloads            REM basic listing
dir /a                                 REM include hidden/system files
dir /r                                 REM SHOW Alternate Data Streams
dir /s /r C:\Users\jdoe                REM recurse subdirectories, with ADS
more < "invoice.pdf:payload.ps1"       REM read the contents of an ADS
```

```powershell
Get-ChildItem C:\Users\jdoe -Recurse -Force    # -Force includes hidden/system
Get-Item .\invoice.pdf -Stream *               # list a file's streams
Get-Content .\invoice.pdf -Stream payload.ps1  # read a named stream
```

`dir /r` prints extra lines like `118 invoice.pdf:payload.ps1:$DATA` beneath the file — the signature
of an ADS. In the lab you will spot one and read the marker hidden inside it.

### 4. Reading the registry

**Why:** autorun persistence and service config live here. "What runs at login?" is answered by the
`Run` keys.

Live Windows — `cmd`:

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\WinDefendUpd"
```

```powershell
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
```

GUI: **Registry Editor** (`regedit`). In the lab you analyse a `.reg` text export instead, which is
exactly what `reg export` or regedit's "Export" produces.

### 5. Reading the Event Log as evidence

**Why:** the event log is the single richest security data source on an endpoint. You must be able to
pull out a specific event and read its fields.

Live Windows — PowerShell:

```powershell
Get-WinEvent -LogName Security -MaxEvents 20
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}   # all failed logons
Get-WinEvent -FilterHashtable @{LogName='System';   Id=7045}   # new services
wevtutil qe Security /c:5 /f:text                              # cmd alternative
wevtutil epl Security C:\export\sec.evtx                       # export whole log
```

In the lab you do this analysis offline: a provided Python helper (`parse_events.py`) reads an
exported log in the same XML schema Windows uses, so the filtering logic — "find event 4624 for jdoe,
read its fields" — is identical to what `Get-WinEvent` does. Expected output of a 4624 lookup is the
account, the source IP, the logon type, and the Logon ID.

### 6. Correlating into a timeline

**Why:** individual events are noise; the story is in their order. Chaining *failed logons → a
success from the same IP → a suspicious process → a new service → a new admin account → the log being
cleared* turns scattered artifacts into an intrusion narrative with concrete IOCs (indicators of
compromise): the attacker IP, the backdoor account, the malicious service and binary path. Building
that timeline is the lab's capstone.

## Tools reference

| Tool | Where | Purpose | Example |
|---|---|---|---|
| Task Manager | `Ctrl+Shift+Esc` | Live processes, services, performance | Details tab → sort by CPU |
| `tasklist` / `taskkill` | cmd | List / kill processes | `tasklist /svc` |
| `Get-Process` | PowerShell | List processes (rich objects) | `Get-Process chrome` |
| Services console | `services.msc` | View/start/stop services | find a service, check its path |
| `sc` | cmd | Query/configure services | `sc qc Spooler` |
| `Get-Service` | PowerShell | List services and status | `Get-Service \| ? Status -eq Running` |
| Event Viewer | `eventvwr.msc` | Read event logs in a GUI | filter Security log by Event ID |
| `Get-WinEvent` | PowerShell | Query event logs | `-FilterHashtable @{LogName='Security';Id=4624}` |
| `wevtutil` | cmd | Query/export event logs | `wevtutil epl Security out.evtx` |
| Registry Editor | `regedit` | Browse/edit the registry | inspect `...\CurrentVersion\Run` |
| `reg` | cmd | Query/export registry from CLI | `reg query HKLM\...\Run` |
| `dir /r` | cmd | List files incl. ADS | `dir /r /s C:\Users\jdoe` |
| `Get-ChildItem` | PowerShell | List files (`-Force`, `-Stream`) | `gci -Recurse -Force` |
| `whoami /all` | cmd | Current user, groups, SIDs, privileges | `whoami /groups` |
| `systeminfo` | cmd | Host OS, build, hotfixes, domain | patch-level triage |

## Common pitfalls

- **Backslashes and quoting.** Windows paths use `\`, and paths with spaces need quotes:
  `"C:\Program Files\..."`. In PowerShell, `\` is literal but registry drives use `:` (`HKLM:\...`).
- **Plain `dir` hides ADS.** You must use `dir /r` (or `Get-Item -Stream *`) to see Alternate Data
  Streams. Their size is not counted in the normal file size, which is the whole point.
- **"System32" is 64-bit.** On 64-bit Windows, 64-bit binaries live in `System32` and 32-bit ones in
  `SysWOW64` — a famous source of confusion.
- **Running as admin all the time.** Disabling UAC or using an admin account for daily work removes a
  valuable safety layer. Elevate per-task instead.
- **Trusting the display name.** A service's friendly name or a process name proves nothing — malware
  calls itself `svchost` or "Windows Defender Update." Always check the backing *path* (`ImagePath` /
  process image) and its signature.
- **Logon Type confusion.** A 4624 by itself is not an alarm — Type 2 at the console is normal. It is
  the *type plus source plus surrounding events* (e.g. Type 10 from an external IP after many 4625s)
  that matters.
- **Local vs domain mix-up.** `WKSTN-07\jdoe` (local) and `CORP\jdoe` (domain) are different
  principals with different SIDs. Read the domain part of the name.

## Detection and mitigation

This is a foundational module, so the "defense" here is Windows security hygiene — the baseline that
makes an endpoint hard to abuse and easy to investigate.

- **Least privilege.** Daily-driver accounts should be standard users, not administrators. Grant
  rights to groups, review group membership, and watch Event ID 4732 (added to Administrators). Most
  malware that lands as a standard user cannot persist or spread without first escalating.
- **Keep UAC on, at its default or higher.** It enforces the split-token model so even admins run
  low-privilege by default; elevate deliberately, per task.
- **Patch.** The "common vulnerabilities exploited by attackers" in this module's description are
  overwhelmingly *unpatched* ones. Apply OS and application updates promptly; `systeminfo` shows your
  hotfix level.
- **Turn on and forward logging.** Enable Process Creation auditing (4688) with command lines, and
  consider **Sysmon** for richer telemetry. Forward logs off the host (to a SIEM) so that clearing the
  local log (1102) does not destroy the evidence.
- **Monitor the persistence hotspots.** Baseline the `Run` keys, scheduled tasks, and the service
  list; alert on new entries, services whose `ImagePath` is in `Temp`/user profiles, and unsigned
  binaries.
- **Restrict RDP and lateral movement.** Expose RDP only through a gateway/VPN, require strong
  authentication and lockout policies (to blunt the 4625 brute force), and segment the network.
- **Application control and EDR.** AppLocker / Windows Defender Application Control and an EDR agent
  catch much of the "drop a tool in Temp and run it" pattern you will study in later modules.

## Key takeaways

- Windows separates **user mode** (apps, restricted) from **kernel mode** (OS core and drivers, full
  power); user-mode code reaches the kernel through the **Windows API** and system calls.
- **Processes** are running programs with a PID and a token; **services** are background processes
  (often `LocalSystem`) managed by the SCM — a prime persistence target.
- The **registry** is the OS configuration database; `...\CurrentVersion\Run` keys and
  `...\Services\*` keys are where persistence and service config live.
- **NTFS** uses drive letters and backslash paths, protects objects with **ACLs/DACLs/ACEs**, and
  supports **Alternate Data Streams** that hide data from a normal listing.
- Identity is by **SID**; know the difference between **local accounts** (one machine's SAM) and
  **domain accounts** (central Active Directory). **UAC** keeps even admins low-privilege by default.
- The **Event Log** is the key endpoint data source: memorise 4624/4625 (logons), 4688 (process),
  4720/4732 (accounts/groups), 7045 (service), 1102 (log cleared), and the logon types (2/3/10).
- Security hygiene is least privilege, UAC on, patching, and comprehensive forwarded logging.

## Further reading

- Microsoft Learn — *Windows security* and *Windows components* documentation:
  https://learn.microsoft.com/windows/security/
- Microsoft Learn — *Audit Logon / Appendix L: Events to Monitor* (Event ID reference):
  https://learn.microsoft.com/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor
- Microsoft Learn — *Windows Registry information for advanced users*:
  https://learn.microsoft.com/troubleshoot/windows-server/performance/windows-registry-advanced-users
- Microsoft Learn — *How User Account Control works*:
  https://learn.microsoft.com/windows/security/application-security/application-control/user-account-control/how-it-works
- Microsoft Learn — *NTFS overview* and file streams:
  https://learn.microsoft.com/windows-server/storage/file-server/ntfs-overview
- Microsoft Learn — *Active Directory Domain Services overview*:
  https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview
- Sysinternals (Process Explorer, Autoruns, Sysmon): https://learn.microsoft.com/sysinternals/
- MITRE ATT&CK techniques referenced by the lab: T1110 (Brute Force), T1059.001 (PowerShell),
  T1543.003 (Create or Modify System Process: Windows Service), T1547.001 (Registry Run Keys),
  T1564.004 (Hide Artifacts: NTFS File Attributes / ADS), T1070.001 (Clear Windows Event Logs):
  https://attack.mitre.org/
- Free legal practice Windows VMs: Microsoft Edge/Windows developer evaluation VMs —
  https://developer.microsoft.com/windows/downloads/virtual-machines/
