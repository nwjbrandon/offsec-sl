# Windows Privilege Escalation — Detection

Course: SOC-200, Module 05 · Level 200 (OSDA) · Builds on Module 01 (attacker methodology — where
priv-esc sits in the kill chain, *after* a foothold and *before* lateral movement), Module 02 (the
Windows endpoint — processes, tokens, integrity levels, services, the Security and Sysmon logs),
Module 03 (server-side exploitation that drops you onto a host as a **service** account) and Module 04
(client-side attacks that drop you onto a host as a **standard user**). Those two foothold shapes —
"I am a low-privilege *user*" and "I am a *service* account with impersonation rights" — decide which
privilege-escalation path an attacker reaches for, so keep them in mind throughout.

**This is a defensive module.** SOC-200 trains you to *detect*, not to exploit. Privilege escalation
is a stage every serious intrusion must pass through, and unlike the initial exploit it is noisy: it
touches tokens, services, scheduled tasks, the registry and named pipes — all of which Windows and
Sysmon record. Your job is to recognise those records. So this module follows a **build-then-detect**
pattern: on **a Windows VM you own**, you generate *benign* telemetry that has the **same shape** as a
real escalation, then you find and triage it. Where running even a benign stand-in is awkward, you work
from **small synthetic sample logs** provided in the lab.

> **Scope and honesty.** Everything here runs on a **local Windows VM you own** (evaluation edition) or
> against the **synthetic sample logs** in `lab/samples/`. Nothing targets a machine, account, domain or
> service you do not own, and nothing is uploaded. We **do not ship working privilege-escalation
> exploits.** The lab's build step emits only *representative, benign* events — a throwaway service with
> a space in its path, a scheduled task that runs `whoami`, an elevation you consent to — tagged so you
> can find them. The escalation *techniques themselves* are described **conceptually**: enough to know
> what artefact each one cannot avoid leaving, which is all a detector needs.

## Learning objectives

By the end of this module you should be able to:

1. Place privilege escalation in the attacker methodology and distinguish the two foothold shapes that
   drive it — a **standard user token** versus a **service token that holds `SeImpersonatePrivilege`** —
   and name the technique families each one enables.
2. For each technique family — **service misconfiguration** (unquoted service path, weak service/binary
   permissions), **scheduled-task abuse**, **token manipulation / impersonation** ("potato"-style and
   `SeDebugPrivilege` abuse), and **UAC bypass** — state the single Windows mechanism it abuses and the
   **one artefact it cannot avoid** in the telemetry.
3. Read the Windows **Security log** and **Sysmon** events that record those artefacts: process creation
   with token-elevation and integrity level (4688 / Sysmon 1), special-privilege assignment (4672),
   service installation (7045 / 4697), scheduled-task creation (4698), process-access to LSASS
   (Sysmon 10), named-pipe create/connect (Sysmon 17/18) and registry writes to UAC-hijack keys
   (Sysmon 12/13).
4. Turn each artefact into a **triage question** — *is this integrity-level jump expected? is this
   parent→child chain normal? is this requester a real DC/service?* — and separate benign administration
   from an escalation using parent process, signing, integrity level and account context.
5. Build and fire at least one detection per family on your own VM (or against the sample logs), and
   assemble a **technique → artefact → data source → detection → mitigation** matrix, honestly marking
   which rows you **reproduced** and which are **[reasoned from samples]**.
6. Map every technique to its MITRE ATT&CK ID (**T1068**, **T1134**, **T1548**, plus **T1543.003** and
   **T1053.005**) and state the **least-privilege** control that would have prevented or exposed it.

## Background

### Where privilege escalation sits, and why it is loud

Module 01 framed the intrusion as a sequence: an attacker gets **initial access**, **executes** code,
then needs **privilege escalation** before they can do most of what they came for — dump credentials,
install a driver, tamper with defences, persist as SYSTEM. By the time they escalate they are already
*on the box*; the question is only *how high can they climb*.

The good news for a defender is that climbing is hard to do quietly. Initial exploitation can be a
single malformed packet. Escalation, by contrast, almost always means **asking Windows to do something
privileged on your behalf** — start a service, register a scheduled task, impersonate a token, launch
an auto-elevating binary — and Windows writes those requests down. The escalation succeeds *using
Windows features working as designed*, which is exactly why the feature's normal audit trail captures
it. Your advantage is knowing which trail to read.

### The two currencies: integrity levels and privileges

Two Windows concepts explain almost every detection in this module. Both were introduced in Module 02;
here is the detector's-eye summary.

**Integrity levels (ILs).** Every process carries a mandatory integrity level. From lowest to highest:

```
Untrusted  <  Low  <  Medium  <  High  <  System
                        |          |         |
            normal user process    |    service / kernel
                      admin, UAC-elevated process
```

A standard interactive user runs at **Medium**. An administrator who has clicked through UAC runs at
**High**. Core services and SYSTEM run at **System**. Privilege escalation is, almost by definition, a
process **moving up this ladder** — Medium → High (UAC bypass, service/task abuse) or any → System
(service running as `LocalSystem`, token theft). Sysmon records the IL of every process it sees
(Event 1, `IntegrityLevel` field), so *an unexpected integrity-level jump with a suspicious parent is
the single most reusable escalation signal you have.*

**Privileges (the `Se*` rights).** A token carries a list of privileges. Most are dull; a handful are
"escalation-grade" because holding one is nearly equivalent to being SYSTEM:

| Privilege | Why it matters | Who legitimately holds it |
|-----------|----------------|---------------------------|
| `SeImpersonatePrivilege` | Lets a process impersonate any token handed to it — the basis of "potato" attacks | Service accounts (`LOCAL SERVICE`, `NETWORK SERVICE`, IIS/SQL app pools) |
| `SeAssignPrimaryTokenPrivilege` | Assign a token to a new process (paired with the above) | Service accounts |
| `SeDebugPrivilege` | Open *any* process, including LSASS, for full access | Administrators, some debuggers |
| `SeTcbPrivilege` ("act as part of the OS") | Construct arbitrary tokens | SYSTEM only, normally |
| `SeBackupPrivilege` / `SeRestorePrivilege` | Read/write any file, bypassing DACLs (SAM/SYSTEM hives) | Backup operators |
| `SeLoadDriverPrivilege` | Load a kernel driver | Administrators |

When a logon receives one of these, Windows writes **Event 4672 ("Special privileges assigned to new
logon")** listing them. 4672 is extremely common for legitimate admin and service logons — so the
signal is never "4672 fired" but "**this account / this logon context** received an escalation-grade
privilege when it had no business doing so," or "a process known to hold `SeImpersonatePrivilege`
suddenly spawned a **System**-integrity child."

### The two foothold shapes

Which escalation an attacker reaches for is decided by *what they landed as* — the thread connecting
this module to Modules 03 and 04:

- **Standard user foothold** (typical of Module 04 client-side / phishing): a Medium-integrity user
  with no special privileges. Their routes up are **environmental**: a service with a weak binary DACL
  or unquoted path they can hijack, a writable scheduled-task action, a vulnerable driver, or a
  **UAC bypass** if the user is a *local admin* running non-elevated.
- **Service-account foothold** (typical of Module 03 server-side: a web shell on IIS, code execution via
  MSSQL): a process that is low-privileged in the usual sense but **holds `SeImpersonatePrivilege`.**
  That one privilege opens the **token-impersonation / "potato"** family, which coerces a SYSTEM token
  to authenticate to a pipe the attacker controls and impersonates it. This is why a *web-shell-to-SYSTEM*
  jump is so common and why `w3wp.exe` or `sqlservr.exe` spawning a System-integrity `cmd.exe` is a
  five-alarm fire.

Keep these two columns in mind: they turn a flat list of techniques into "which door was open for
*this* attacker."

### What generates the telemetry you will triage

```
                         ┌─────────────────────────────────────────────┐
  attacker action        │              Windows records it as           │
 ───────────────────────────────────────────────────────────────────────
 start/alter a service   │  System 7045 (install), 4697 (install, Sec), │
                         │  7040 (config change), Sysmon 1 (svc child)  │
 register a task         │  Security 4698 (task created), 4702 (updated)│
 impersonate a token     │  Security 4672/4673/4674, Sysmon 10 (LSASS   │
   ("potato", SeDebug)   │   access), Sysmon 17/18 (named pipe)         │
 UAC bypass              │  Sysmon 12/13 (HKCU hijack key write),        │
                         │  Sysmon 1 (auto-elevate binary → High child) │
 any IL jump             │  Sysmon 1 IntegrityLevel, 4688 token elev.   │
```

The rest of this module is one section per family: what it abuses, the artefact it cannot avoid, and how
you read it.

## Technique walkthroughs

Each walkthrough is written for the **detector**. The "how it works" is conceptual — just enough to know
what the attacker *must* touch — and the weight is on **what it looks like in telemetry** and **how you
triage it**. The lab's benign build script emits an event of each shape, tagged with the marker
`LABSIM-PRIVESC` so you can find your own handiwork.

### 1. Service misconfiguration — unquoted paths and weak permissions (T1543.003 / T1068)

**What it abuses (conceptually).** A Windows service has an *image path* and runs as some account
(often `LocalSystem`). Two classic misconfigurations let a standard user seize that account's
privileges:

- **Unquoted service path.** If a service's binary path contains spaces and is **not quoted** —
  `C:\Program Files\My App\svc.exe` — the Service Control Manager tries each whitespace-delimited prefix
  with `.exe` appended: `C:\Program.exe`, then `C:\Program Files\My.exe`, and so on. If the attacker can
  write `C:\Program.exe`, the SCM runs *their* binary as the service account on the next start.
- **Weak binary / service DACL.** If the service's *executable* is writable by a normal user, they
  overwrite it; if the *service configuration* is writable (`SERVICE_CHANGE_CONFIG`), they repoint
  `binPath` at their own binary with `sc config`.

Either way the payoff is **the service's binary runs as its account** — usually SYSTEM — at the next
start or reboot.

**The artefact it cannot avoid.** Installing or reconfiguring a service is a logged, privileged act, and
the hijacked binary *running* is a process-creation event with a telltale parent and integrity level:

- **System log Event 7045** — "A new service was installed" — with the `ImagePath`. A path with spaces
  and **no surrounding quotes** is the smoking gun for the unquoted-path variant.
- **Security Event 4697** — service installed (same fact, in the Security log; requires the "Security
  System Extension" audit subcategory).
- **System Event 7040** — service start-type or config changed (the `sc config` repoint variant).
- **Sysmon Event 1** — the service binary executing: `ParentImage` is `services.exe`, `User` is
  `NT AUTHORITY\SYSTEM`, `IntegrityLevel` is `System`. If that child is `cmd.exe`, `powershell.exe`, or
  lives in a user-writable path like `C:\` or `%TEMP%`, it is almost certainly an abuse.

**How you triage it.** Ask three questions: (a) *Is the `ImagePath` unquoted-with-spaces, or does it
point somewhere a normal user can write* (`C:\`, `\Users\`, `\Temp\`, `\ProgramData\`)? (b) *Was this
service installed by a human change window, or at an odd hour by an odd account?* (c) *What did
`services.exe` spawn next* — a real product binary, or an interpreter? A benign new service has a signed
binary in a protected directory, a quoted path, and a matching change ticket.

### 2. Scheduled-task abuse (T1053.005)

**What it abuses (conceptually).** A scheduled task couples a *trigger* (time, logon, event) with an
*action* (a program to run) and a *principal* (the account it runs as, often SYSTEM or another user). A
standard user can escalate if they can **create** a task that runs as a higher-privileged principal, or
**modify an existing task's action** to point at their own program. (Scheduled tasks are also a top
*persistence* mechanism — that is Module 06 — but here the lever is the privileged *run-as* account.)

**The artefact it cannot avoid.** Task creation and modification are audited, and the task file itself
is written to disk:

- **Security Event 4698** — "A scheduled task was created" — whose message contains the **full task
  XML**: the `Command`, `Arguments`, the `Trigger`, and the **`Principal`/`UserId`** it runs as. This
  single event usually tells you the whole story.
- **Security Events 4699 / 4700 / 4701 / 4702** — task deleted / enabled / disabled / updated. 4702 (a
  task's action changed) is the "repoint an existing task" variant.
- File artefact: a new file under `C:\Windows\System32\Tasks\`, visible as **Sysmon Event 11**
  (FileCreate), plus registry entries under the TaskCache key (Sysmon 12/13).
- When the task fires, **Sysmon Event 1** shows the action running with `ParentImage` =
  `svchost.exe`/`taskeng.exe` (the Task Scheduler), the configured principal, and its integrity level.

**How you triage it.** Read the 4698 XML. A task that runs **as SYSTEM or another user** with an action
pointing at `cmd.exe`, `powershell.exe -enc …`, a script in `%TEMP%`, or an LOLBin, created by a
non-admin or outside a change window, is the pattern. Compare to the host's baseline of known tasks:
vendor and OS tasks are stable and signed; a *brand-new* task invoking an interpreter is the outlier.

### 3. Token manipulation and impersonation — "potato"-style and SeDebug abuse (T1134)

**What it abuses (conceptually).** This family exploits Windows' impersonation model. Two sub-shapes:

- **Impersonation / "potato" (`SeImpersonatePrivilege`).** A service account holds
  `SeImpersonatePrivilege`. The attacker runs a tool that (a) **coerces a SYSTEM-level service to
  authenticate** to a resource the attacker controls — classically a **named pipe** — and (b) when that
  SYSTEM context connects, **impersonates its token** and spawns a new process with it. The result is a
  SYSTEM process launched from a service-account parent. The exact coercion trick varies by Windows
  build (the public "potato" family), but every variant shares two tells: a **named pipe** and an
  **integrity/account jump** in the child process.
- **`SeDebugPrivilege` abuse.** With `SeDebugPrivilege` an attacker can open *any* process — above all
  **LSASS** — for full access, to read credentials or steal/duplicate a token. The tell is a process
  opening `lsass.exe` with a powerful access mask.

**The artefact it cannot avoid.**

- **Sysmon Event 10 (ProcessAccess)** — the decisive LSASS signal. `TargetImage` is
  `C:\Windows\System32\lsass.exe` and `GrantedAccess` is a high mask such as **`0x1010`**,
  **`0x1410`**, or **`0x1fffff`** (full). The `SourceImage` and `CallTrace` tell you *who* opened LSASS
  and whether the call came from a legitimate module or from unbacked memory.
- **Sysmon Events 17 and 18 (Pipe Created / Pipe Connected)** — the named-pipe tell of the potato
  family. Watch for pipe names that are random/unusual or match known tool patterns, created by a
  low-privileged process and connected to by a SYSTEM service.
- **Security Event 4672** — the SYSTEM logon that results carries the escalation-grade privileges;
  **4673/4674** record privileged service calls and operations on privileged objects.
- **Sysmon Event 1 / Security 4688** — the payoff: a child process whose `IntegrityLevel` is `System`
  (or whose token elevation / `User` differs from the parent) spawned by `w3wp.exe`, `sqlservr.exe`,
  `svchost.exe` or another service parent that should never be launching an interactive shell.

**How you triage it.** For LSASS access (Event 10): is the `SourceImage` a legitimate security product
or debugger, or an unknown/interpreter process? Is the `GrantedAccess` consistent with that tool? For
the potato shape: correlate a **Sysmon 17/18 pipe event** with a **Sysmon 1 integrity/account jump**
from the *same* service process within a short window — that correlation is the detection. A normal
service never needs to impersonate a SYSTEM token to launch `cmd.exe`.

### 4. User Account Control (UAC) bypass (T1548.002)

**What it abuses (conceptually).** When a local administrator is logged on, they normally run with a
*filtered* (Medium-integrity) token; elevating to their full (High-integrity) admin token triggers a
UAC consent prompt. A **UAC bypass** reaches High integrity **without the prompt** by abusing a
Microsoft binary that **auto-elevates** (it is marked to elevate silently). The common trick: the
auto-elevating binary reads a **registry key under the current user's hive** (`HKCU`) to decide what to
run; because `HKCU` is user-writable, the attacker plants their command there, then launches the
auto-elevator, which runs the planted command **at High integrity** with no prompt. Well-known
auto-elevate binaries abused this way include `fodhelper.exe`, `eventvwr.exe`, `sdclt.exe` and
`computerdefaults.exe`, keyed off `HKCU` paths such as
`HKCU\Software\Classes\ms-settings\shell\open\command`.

**The artefact it cannot avoid.** The HKCU plant and the auto-elevated child are both recorded:

- **Sysmon Events 12 / 13 / 14 (Registry)** — the plant: a write under the hijack key, e.g.
  `HKCU\Software\Classes\ms-settings\shell\open\command` or `…\mscfile\shell\open\command`,
  `…\Folder\shell\open\command`, or the `DelegateExecute` value being set/cleared. These keys are rarely
  touched legitimately; a *write* to them is a strong signal.
- **Sysmon Event 1 / Security 4688** — the payoff chain: an auto-elevate binary (`fodhelper.exe`,
  `eventvwr.exe`, `sdclt.exe`, `computerdefaults.exe`) spawning `cmd.exe`/`powershell.exe` with
  `IntegrityLevel` = **High** and **no** `consent.exe` prompt in the lineage. The parent→child pair is
  the discriminator: `fodhelper.exe → powershell.exe` is almost never benign.
- Token elevation type in **4688** (`%%1937` full token) on the child, inconsistent with an interactive
  consent event.

**How you triage it.** Two questions: (a) *Was one of the known hijack registry keys written?* (b)
*Did a known auto-elevate binary spawn an interpreter at High integrity?* Either alone is suspicious;
**both within seconds, from the same user**, is a confirmed bypass. Baseline reality check: a user
legitimately elevating produces a `consent.exe` (UAC prompt) event in the chain — its *absence* before a
High-integrity child is the anomaly.

### 5. Exploitation for privilege escalation — vulnerable drivers and kernel flaws (T1068)

**What it abuses (conceptually).** Rather than a misconfiguration, the attacker exploits a **software
flaw** — a vulnerable or malicious kernel driver ("bring your own vulnerable driver", BYOVD) or an OS
privilege-escalation CVE — to execute code in the kernel or as SYSTEM. SOC-200 treats the exploit itself
as out of scope; what matters is that this path, too, leaves artefacts.

**The artefact it cannot avoid.** Loading a kernel driver is privileged and logged:

- **Security Event 4697 / System 7045** — a new **kernel-mode service** (`ServiceType` = kernel driver)
  installed, often with a driver in a user-writable or unusual path.
- **Sysmon Event 6 (Driver Loaded)** — the driver image load, with its signature status. An unsigned or
  known-vulnerable signed driver loaded outside patching is the tell.
- A sudden **integrity/privilege jump** (Sysmon 1 / 4672) in a process that had no elevation path, with
  no preceding service/task/UAC artefact, points at an in-memory exploit.

**How you triage it.** Driver loads are low-volume and heavily baselined; a *new* driver, especially
unsigned or matching a published BYOVD hash/name list, is worth an alert. This row is often the one you
mark **[reasoned from samples]** — you will triage a provided sample rather than load a vulnerable
driver yourself.

## Tools reference

Defensive tooling only. All of these **read** telemetry or **enable auditing**; none exploit anything.
Versions are pinned in the lab.

| Tool | Role | One-line example |
|------|------|------------------|
| **Sysmon v15.15** (Sysinternals) | The richest endpoint telemetry source: process, image-load, pipe, registry, driver events | `sysmon64.exe -accepteula -i .\configs\sysmon-privesc.xml` |
| **Windows Event Viewer / `wevtutil`** | Read the Security and System logs | `wevtutil qe Security /q:"*[System[(EventID=4698)]]" /f:text /c:5` |
| **`Get-WinEvent`** (PowerShell 5.1) | Query and filter events at scale | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4672,4698,4697}` |
| **`auditpol.exe`** | Read/set Security-log audit subcategories | `auditpol /get /category:*` |
| **`sc.exe qc`** | Inspect a service's binPath / account (read-only triage) | `sc qc <service>` |
| **`schtasks /query /xml`** | Dump a task's full XML for triage | `schtasks /query /tn <task> /xml` |
| **`accesschk.exe`** (Sysinternals) | Audit service and file DACLs for weak permissions | `accesschk.exe -uwcqv "Users" *` |
| **Provided lab scripts** | Enable auditing, check status, watch events, emit benign telemetry | see `lab/scripts/` |

The lab also provides a **pinned Sysmon config** (`lab/configs/sysmon-privesc.xml`) tuned to the events
in this module, and **synthetic sample logs** (`lab/samples/`) for triage without a VM.

## Common pitfalls

- **Treating 4672 as an alert on its own.** Every service and admin logon raises 4672. It is *context*
  (which account, which resulting child) that makes it interesting, never the bare event.
- **Alerting on every LSASS access (Sysmon 10).** AV/EDR, Windows Defender, and backup agents open LSASS
  constantly. Baseline the legitimate `SourceImage`s first; alert on the *unknown* opener and the *access
  mask*, not the fact of access.
- **Forgetting that the audit was never on.** 4688 **with command line**, 4697, and the service/privilege
  subcategories are **off by default**. If you never enabled them (lab Exercise 1), the escalation simply
  leaves no Security-log trace — `NOT-SET` is not `safe`.
- **Confusing integrity level with privilege.** A High-integrity process is not automatically SYSTEM, and
  a process can hold `SeImpersonatePrivilege` while running at Medium. Read both fields.
- **Reading an IL jump without the parent.** `services.exe → svc.exe` at System integrity is normal;
  `w3wp.exe → cmd.exe` at System integrity is an incident. The *parent* is half the signal.
- **Assuming UAC is a security boundary.** Microsoft does not treat UAC as a security boundary, so bypasses
  are not patched as vulnerabilities. Detect them; do not expect the OS to block them.
- **Unquoted paths that are actually safe.** An unquoted path is only exploitable if a user can write an
  intercepting location. Confirm the writable gap before escalating the finding.

## Detection and mitigation

This is the module's core deliverable: for each technique family, the data source, the event(s) that
carry the unavoidable artefact, the triage logic, and the least-privilege control that prevents or
exposes it. Build at least one of these on your own VM (or against `lab/samples/`) in the lab.

### Event-ID quick reference

**Security log** (enable the subcategories first — lab Exercise 1):

| Event ID | Meaning | Escalation relevance |
|----------|---------|----------------------|
| **4688** | Process created (enable *command-line* capture) | Token-elevation type + full command line of the spawned child |
| **4672** | Special privileges assigned to new logon | `SeImpersonate`/`SeDebug`/`SeTcb`/`SeLoadDriver` appearing for an account that should not have them |
| **4673 / 4674** | Privileged service called / operation on privileged object | Token and driver-load abuse |
| **4697** | Service installed (Security log) | Service-abuse and BYOVD driver service |
| **4698 / 4702** | Scheduled task created / updated | Task-abuse; XML carries command + run-as principal |
| **4703** | Token right adjusted | Privilege enable/disable around impersonation |
| **4624 / 4648** | Logon / explicit-credential logon | New-token context, elevated-token logon |

**System log:**

| Event ID | Meaning | Escalation relevance |
|----------|---------|----------------------|
| **7045** | New service installed | `ImagePath` unquoted-with-spaces or in a user-writable path; kernel-driver service |
| **7040** | Service start-type/config changed | `sc config` binPath repoint |

**Sysmon** (config in `lab/configs/sysmon-privesc.xml`):

| Event ID | Meaning | Escalation relevance |
|----------|---------|----------------------|
| **1** | Process create | `IntegrityLevel` jump, `ParentImage`→`Image` chain, `User`, command line, signature |
| **6** | Driver loaded | Unsigned / known-vulnerable driver (BYOVD) |
| **7** | Image loaded | Suspicious DLL load by an elevated/service process |
| **10** | Process access | **LSASS access** — `TargetImage`=lsass, `GrantedAccess` mask, `CallTrace` |
| **11** | File create | New binary in a service/task path; new file under `\System32\Tasks\` |
| **12 / 13 / 14** | Registry create-delete / set / rename | **UAC-hijack keys** (`ms-settings`, `mscfile`, `Folder`, `DelegateExecute`) |
| **17 / 18** | Named pipe created / connected | **Potato-style** impersonation; correlate with Sysmon 1 IL jump |

### Family-by-family detection and mitigation

1. **Service misconfiguration (T1543.003 / T1068).**
   *Detect:* 7045/4697 with an unquoted-spaced or user-writable `ImagePath`; `services.exe` spawning an
   interpreter or a binary from `C:\`, `\Users\`, `\Temp\` at System integrity (Sysmon 1); 7040 binPath
   repoints. *Mitigate:* **always quote service paths**; tighten binary and service DACLs (deny
   `SERVICE_CHANGE_CONFIG`/write to non-admins); run services under the least-privileged account
   possible, not `LocalSystem`; audit with `accesschk`.

2. **Scheduled-task abuse (T1053.005).**
   *Detect:* 4698/4702 whose XML runs **as SYSTEM/another user** with an interpreter or `%TEMP%` action,
   created by a non-admin or off-hours; new files under `\System32\Tasks\` (Sysmon 11). *Mitigate:*
   restrict who can create tasks that run as privileged principals; baseline and alert on new tasks;
   prefer per-user, least-privilege task principals.

3. **Token manipulation / impersonation (T1134).**
   *Detect:* LSASS access with a strong mask from an unexpected `SourceImage` (Sysmon 10); a named-pipe
   create/connect (Sysmon 17/18) correlated with a same-process **integrity/account jump** (Sysmon 1);
   4672 granting `SeImpersonate`/`SeDebug` in an odd context. *Mitigate:* **remove
   `SeImpersonatePrivilege`/`SeDebugPrivilege` from accounts that do not need them**; enable
   **LSASS protection** (RunAsPPL) and Credential Guard; keep service accounts least-privileged; EDR
   LSASS-access rules.

4. **UAC bypass (T1548.002).**
   *Detect:* registry writes to hijack keys (`ms-settings`/`mscfile`/`Folder`\shell\open\command,
   `DelegateExecute`) via Sysmon 12/13; an auto-elevate binary (`fodhelper`, `eventvwr`, `sdclt`,
   `computerdefaults`) spawning an interpreter at **High** integrity with **no** `consent.exe` in the
   lineage. *Mitigate:* set UAC to **"Always notify"**; **do not let daily-use accounts be local
   admins** (removes the bypass's precondition entirely); application allow-listing (WDAC/AppLocker) on
   the auto-elevate binaries' child processes.

5. **Exploitation / BYOVD (T1068).**
   *Detect:* new kernel-driver service (7045/4697, kernel `ServiceType`); Sysmon 6 driver load of an
   unsigned or known-vulnerable driver; an unexplained privilege jump with no service/task/UAC
   precursor. *Mitigate:* Microsoft **vulnerable-driver blocklist** / HVCI; patch promptly; alert on any
   new driver load.

### MITRE ATT&CK mapping

| Family | ATT&CK technique |
|--------|------------------|
| Exploitation for privilege escalation / BYOVD | **T1068** |
| Access token manipulation ("potato", SeDebug) | **T1134** (e.g. .001 token impersonation, .002 create-process-with-token) |
| Abuse elevation control mechanism — UAC bypass | **T1548** (.002 Bypass UAC) |
| Create/modify system process — Windows service | **T1543.003** |
| Scheduled task | **T1053.005** |

### Cross-cutting controls

Beyond the per-family mitigations, three controls blunt this whole stage: **least privilege** (standard
users are not local admins; service accounts hold only the privileges they need), **telemetry hygiene**
(4688-with-command-line, the service/privilege audit subcategories, and a tuned Sysmon config are *on*
and shipping to the SIEM), and **baselining** (you know your host's normal services, tasks, drivers and
LSASS-openers, so the *new* one stands out).

## Key takeaways

- Privilege escalation is a mandatory, **noisy** stage: it asks Windows to do privileged things, and
  Windows records them.
- Two currencies explain nearly every detection: **integrity level** (an unexpected upward jump) and
  **escalation-grade privileges** (`SeImpersonate`, `SeDebug`, `SeTcb`, `SeLoadDriver`).
- The attacker's route is set by their **foothold shape** — standard user (service/task/UAC/driver) vs.
  service account holding `SeImpersonatePrivilege` (potato-style token theft).
- Each family has an **artefact it cannot avoid**: 7045/4697 (service), 4698 (task), Sysmon 10 (LSASS)
  and 17/18 (pipe) (token), Sysmon 12/13 (UAC key) + a High-integrity child (UAC), Sysmon 6 (driver).
- The strongest single signal is a **parent→child integrity jump read with the parent in hand**; the
  parent is half the detection.
- **Audit that is off leaves no trace** — enable it first, then detect.

## Further reading

Public references only.

- MITRE ATT&CK: [T1068](https://attack.mitre.org/techniques/T1068/),
  [T1134](https://attack.mitre.org/techniques/T1134/),
  [T1548](https://attack.mitre.org/techniques/T1548/) and
  [T1548.002](https://attack.mitre.org/techniques/T1548/002/),
  [T1543.003](https://attack.mitre.org/techniques/T1543/003/),
  [T1053.005](https://attack.mitre.org/techniques/T1053/005/).
- Microsoft Learn: *Mandatory Integrity Control*, *Privilege Constants (Authorization)*,
  *How User Account Control works*, *Audit Policy recommendations*, and the
  *Vulnerable driver blocklist* / *Memory integrity (HVCI)* documentation.
- Microsoft Sysinternals: *Sysmon* schema and event reference; *AccessChk*.
- Microsoft security advisory guidance on UAC as **not a security boundary**.
- SwiftOnSecurity / Olaf Hartong public Sysmon configuration projects (as *reference baselines* for the
  events used here — adapt, do not copy wholesale).
