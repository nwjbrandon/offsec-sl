# Answers: Windows Privilege Escalation — Detection

Course: SOC-200, Module 05. Worked solutions for the build-then-detect lab. Exact field values,
integrity strings and access masks vary with Windows build and Sysmon version — the **shape** of each
result is what matters. VM steps run against **your own VM**; triage steps run against the synthetic
`../lab/samples/` logs, which are fabricated for teaching. Defensive scripts referenced live in
`../lab/scripts`; the Sysmon config in `../lab/configs`.

---

## Exercise 1 — Prove the telemetry is live

Run elevated on the VM:

```powershell
.\scripts\Get-PrivescTelemetryStatus.ps1    # baseline - most rows OFF on a fresh install
.\scripts\Enable-PrivescAuditing.ps1        # enable subcategories + 4688 cmdline
sysmon64.exe -accepteula -i .\configs\sysmon-privesc.xml
.\scripts\Get-PrivescTelemetryStatus.ps1    # confirm ON
```

**Expected / why.** On a default install, *Process Creation*, *Sensitive Privilege Use*, *Security
System Extension* and *Other Object Access* auditing are **off**, and **4688 does not include command
lines**. Without them, 4688/4672/4697/4698 either never fire or arrive gutted — the escalation leaves no
Security-log trace. After the enable step each row reads `ON`; Sysmon shows `Running`. Force one event
to prove the pipeline: `whoami /priv` (→ 4688 with cmdline), creating any service (→ 7045).

**Deliverable.** A table: each source → ON/OFF, one observed event ID, and the `winver` build string.
Key sentence: *`NOT-SET` is not `safe` — 4688-without-cmdline and missing 4697/4698 mean the artefact
simply will not be in the log.*

---

## Exercise 2 — Generate and find benign telemetry

```powershell
.\scripts\New-BenignPrivescTelemetry.ps1 -Elevate     # click Yes on the one UAC prompt
.\scripts\Watch-PrivescEvents.ps1 -Minutes 15 -OnlyLabSim
.\scripts\Reset-Lab.ps1
```

**Expected mapping** (all tagged `LABSIM-PRIVESC`):

| Artefact created | Event(s) | Tell-tale field |
|------------------|----------|-----------------|
| `labsim_privesc_svc`, never started | System **7045** + Security **4697** | `ImagePath` = `C:\Program Files\LabSim …\whoami.exe` — **unquoted, spaces** |
| `LabSim_Privesc_Task` | Security **4698** | `TaskContent` principal = **SYSTEM** (`S-1-5-18`) |
| `ms-settings` plant (planted then removed) | Sysmon **13** | `TargetObject` ends `\ms-settings\shell\open\command` and `\DelegateExecute` |
| `\\.\pipe\LabSim_…` | Sysmon **17** + **18** | labelled `PipeName`, created by a non-SYSTEM image |
| `-Elevate` whoami | Sysmon **1** | `IntegrityLevel=High`, **but** parent lineage contains `consent.exe` |

**Why it is benign.** The service is never started, so nothing runs as SYSTEM; the registry plant is
removed without launching `fodhelper`, so no bypass occurs; the elevation is a normal consented one. The
*events* match real escalations; the *actions* do not escalate anything.

---

## Exercise 3 — Service misconfiguration

Two `7045` events in `security-system-privesc-sample.log`:

- `AdobeUpdateSvc` → `C:\Program Files (x86)\Common Files\Adobe\svc\AdobeUpdate.exe` — **benign**:
  signed product, protected directory, no exploitable writable-prefix gap, created in a change window.
- `HelperSvc` → `C:\Program Files\Helper Tools\run agent.exe`, **LocalSystem** — **the risk**: the path
  is **unquoted and contains spaces**, so the SCM tries `C:\Program.exe`, then
  `C:\Program Files\Helper.exe`, then `C:\Program Files\Helper Tools\run.exe` before the real binary. If
  a standard user can write any of those intercepting paths, their binary runs as **LocalSystem**.

**Decisive field:** the unquoted-with-spaces `ImagePath` running as `LocalSystem`.
**Confirm it fired:** a later **Sysmon 1** with `ParentImage=services.exe`, `Image=C:\Program.exe` (or
another prefix), `User=NT AUTHORITY\SYSTEM`, `IntegrityLevel=System`.
**Mitigation:** **quote the service path** (`"C:\Program Files\Helper Tools\run agent.exe"`); tighten
the binary/dir DACLs; run the service as a least-privileged account, not LocalSystem.
Also note the `7040` Spooler start-type change — not itself escalation, but worth correlating to a ticket.

---

## Exercise 4 — Scheduled-task abuse

- `\LabUpdater` (created by `WIN10-WRK07\jdoe`) — **abuse**, from three XML fields: **(1) principal**
  `UserId=S-1-5-18` (**SYSTEM**) requested by a non-admin; **(2) action** `powershell.exe -nop -w hidden
  -enc SQBFAFgA…` (hidden, base64-encoded); **(3) trigger** `LogonTrigger` (runs at every logon). A
  normal user creating a SYSTEM task that launches encoded PowerShell is the escalation (and persistence)
  pattern.
- `\Microsoft\Windows\Defrag\ScheduledDefrag` — **benign**: created by **SYSTEM**, signed OS binary
  (`%windir%\system32\defrag.exe`), standard arguments, OS namespace.

**Mitigation:** restrict creation of tasks that run as privileged principals; baseline known tasks and
alert on new ones invoking interpreters; prefer least-privilege per-user principals. **MITRE T1053.005.**

---

## Exercise 5 — Token impersonation / "potato"

Reconstructed chain on `WIN2019-WEB01` (times align across both sample files):

```
09:41:55  Sysmon 1   w3wp.exe -> cmd.exe (whoami /priv)        web-shell enumerates privileges (Medium)
09:42:30  Sysmon 17  svc-helper.exe creates pipe \RpcProxy\ab71f3   attacker-controlled pipe
09:42:30  Sysmon 18  services.exe (SYSTEM) connects to that pipe    SYSTEM coerced to authenticate
09:42:31  Sysmon 1   svc-helper.exe -> cmd.exe  User=SYSTEM IL=System   *** PAYOFF: account+IL jump ***
09:42:31  Sec 4688   same event, TokenElevationType=%%1936 (full)      corroborates in Security log
09:42:31  Sec 4672   SeImpersonate/SeAssignPrimaryToken/SeTcb/SeDebug  escalation-grade privileges
09:43:10  Sysmon 10  svc-helper.exe -> lsass.exe GrantedAccess=0x1410  follow-on credential access
```

**Decisive artefact:** the **account + integrity jump** — a `Medium`, `IIS APPPOOL\DefaultAppPool`
parent (`svc-helper.exe`) producing a `System`-integrity, `NT AUTHORITY\SYSTEM` child. A web/service
process never legitimately needs to impersonate SYSTEM to launch `cmd.exe`.
**Enabler:** `SeImpersonatePrivilege` (held by the app-pool account) — visible in the 4672 list.
**Benign vs malicious LSASS (Sysmon 10):** the malicious one is `SourceImage=C:\Users\Public\svc-helper.exe`
(unsigned, user-writable path) with a **high mask `0x1410`** and an unbacked `CallTrace`; the benign one
is `MsMpEng.exe` (Defender) with a **low mask `0x1000`** from a signed module — baseline it out.
**Mitigation:** remove `SeImpersonatePrivilege`/`SeDebugPrivilege` from accounts that do not need them;
enable **RunAsPPL (LSASS protection)** and Credential Guard; EDR LSASS-access rules. **MITRE T1134.**

---

## Exercise 6 — UAC bypass

**Bypass** on `WIN10-WRK07`, two-step:

1. `11:20:07` — paired **Sysmon 13** writes by `…\Temp\update.exe`:
   `…\ms-settings\shell\open\command\(Default) = cmd.exe /c …run.ps1` and the `DelegateExecute` value
   cleared. This is the `fodhelper` HKCU plant.
2. `11:20:09` — **Sysmon 1**: `fodhelper.exe → cmd.exe`, `IntegrityLevel=High`, running the planted
   command, **with no `consent.exe` in the lineage** — High integrity reached without a prompt.

**Benign contrast:** `13:05:41` `consent.exe → cmd.exe` at High integrity, user `admin.helpdesk`,
paired with **Security 4624** `ElevatedToken=Yes LogonType=2`. The presence of **`consent.exe`** (the UAC
prompt) is exactly what the bypass avoids — its absence before a High child is the anomaly.

**Decisive artefacts:** the hijack-key write (Sysmon 13) **and** an auto-elevate binary
(`fodhelper`/`eventvwr`/`sdclt`/`computerdefaults`) spawning an interpreter at High with no consent.
**Mitigation that removes the precondition:** **do not run daily-use accounts as local administrators**
(a standard user cannot auto-elevate at all); also set UAC to *Always notify*, and WDAC/AppLocker on the
auto-elevators' children. **MITRE T1548.002.**

---

## Exercise 7 — Write a detection and fire it

**Option A — potato pattern (named pipe + integrity jump).** Pseudo-rule:

```
WHEN  Sysmon EventID in (17,18) with PipeName not in <known-good pipe baseline>
AND   within 5s on the same Computer a Sysmon EventID 1 where
         ParentImage in (w3wp.exe, sqlservr.exe, svchost.exe, services.exe, <svc parents>)
         AND IntegrityLevel in (High, System)
         AND (User != ParentUser  OR  Image in (cmd.exe, powershell.exe))
THEN  alert "service-account token impersonation (potato-style)"
```

On the VM, `New-BenignPrivescTelemetry.ps1` fires the pipe half (Sysmon 17/18 + the labelled pipe); the
`-Elevate` child gives you an integrity jump to test the correlation window. Against `samples/` it hits
the `09:42:30–31` `WIN2019-WEB01` sequence and **not** the benign Defender/OS events.

**Option B — UAC bypass.** Pseudo-rule:

```
WHEN  Sysmon EventID 13 TargetObject matches
         \(ms-settings|mscfile|Folder)\shell\open\command  OR  \DelegateExecute
AND   within 30s a Sysmon EventID 1 where
         ParentImage in (fodhelper.exe, eventvwr.exe, sdclt.exe, computerdefaults.exe)
         AND IntegrityLevel = High
         AND consent.exe NOT in the parent lineage
THEN  alert "UAC bypass via auto-elevate + HKCU hijack"
```

Against `samples/` it flags the `11:20` `WIN10-WRK07` pair and **not** the `13:05` consented elevation.

**Why it does not false-positive:** the benign contrast cases each break a required clause — the
consented elevation has `consent.exe` in the lineage; Defender LSASS access is a different event with a
low mask and signed source; OS tasks are created by SYSTEM with signed binaries.

---

## Exercise 8 — Capstone: the escalation matrix

Representative deliverable (your event IDs/fields may vary by build):

| Technique | MITRE | Unavoidable artefact | Data source / Event ID | Detection logic | Mitigation | Status |
|-----------|-------|----------------------|------------------------|-----------------|------------|--------|
| Service misconfig (unquoted / weak DACL) | T1543.003, T1068 | Service install + SYSTEM child from writable prefix | System 7045 / Sec 4697; Sysmon 1 | Unquoted-spaced or user-writable `ImagePath`; `services.exe`→interpreter at System IL | Quote paths; tighten DACLs; least-priv account | [reproduced] |
| Scheduled-task abuse | T1053.005 | Task runs as privileged principal | Sec 4698/4702; Sysmon 11 | Non-admin creates SYSTEM/other-user task invoking interpreter/encoded cmd | Restrict task principals; baseline tasks | [reproduced] |
| Token impersonation ("potato") | T1134 | Pipe + account/integrity jump | Sysmon 17/18 + 1; Sec 4688/4672 | Pipe event correlated with same-process SYSTEM/High child | Remove SeImpersonate/SeDebug; RunAsPPL; Cred Guard | [reproduced] / [reasoned] (LSASS) |
| UAC bypass | T1548.002 | HKCU hijack key + auto-elevate child | Sysmon 13 + 1 | Hijack-key write + auto-elevator→interpreter High, no consent.exe | Users not local admin; Always notify; WDAC | [reproduced] |
| Exploitation / BYOVD | T1068 | New/unsigned/vulnerable driver load | Sec 4697 / System 7045; Sysmon 6 | New kernel-driver service or known-vulnerable driver load | Driver blocklist / HVCI; patch | [reasoned from samples] |

Mark each row honestly by whether you produced it on your VM (2–7) or only reasoned it from a sample
(BYOVD driver load; the LSASS-access half of the potato chain).

---

## Self-check quiz

1. Name the two Windows "currencies" that explain nearly every escalation detection, and the single
   Sysmon field that surfaces one of them.
2. An attacker lands as an IIS app-pool account. Which privilege decides whether the "potato" family is
   even available to them, and which event lists it?
3. You see Sysmon Event 1: `services.exe → C:\Program.exe`, `User=SYSTEM`, `IntegrityLevel=System`. What
   escalation does this confirm, and what earlier event ID would show the misconfiguration?
4. Why is `Event 4672` a poor stand-alone alert, and what turns it into a good one?
5. Two processes open `lsass.exe` (Sysmon 10): `MsMpEng.exe` with mask `0x1000`, and
   `C:\Users\Public\svc-helper.exe` with mask `0x1410`. Which do you alert on and why?
6. Distinguish a UAC *bypass* from a legitimate elevation using one event in the process lineage.
7. For a scheduled-task abuse, name the three fields of the 4698 `TaskContent` XML you triage.
8. Give the MITRE ATT&CK IDs for: UAC bypass, access-token manipulation, Windows-service creation,
   scheduled task, and exploitation for privilege escalation.
9. Why does "the audit was off" matter more for escalation than for the initial exploit?
10. State the single least-privilege change that eliminates the *precondition* for the UAC-bypass family.

### Answers

1. **Integrity level** (an unexpected upward jump) and **escalation-grade privileges** (`SeImpersonate`,
   `SeDebug`, `SeTcb`, `SeLoadDriver`). The Sysmon **Event 1 `IntegrityLevel`** field surfaces the first.
2. **`SeImpersonatePrivilege`** — without it the potato impersonation cannot assign the stolen SYSTEM
   token. It appears in **Event 4672** ("special privileges assigned to new logon"), and app-pool /
   service accounts hold it by default.
3. A **service-misconfiguration / unquoted-path (or weak-DACL) escalation**: the SCM ran the attacker's
   `C:\Program.exe` as SYSTEM. The misconfiguration shows earlier as **System 7045 / Security 4697** with
   an unquoted-spaced `ImagePath`.
4. 4672 fires for **every** service and admin logon, so its mere presence is meaningless. It becomes a
   signal only with **context**: an account or logon that should not receive `SeImpersonate`/`SeDebug`,
   or a 4672 immediately followed by a SYSTEM-integrity child from a service parent.
5. Alert on **`svc-helper.exe`**: it is unsigned, lives in a user-writable path (`\Users\Public`), and
   requests a **high access mask (`0x1410`)**. `MsMpEng.exe` is **Defender**, signed, with a benign low
   mask (`0x1000`) — baseline it out. The discriminator is **source image + access mask**, not the fact
   of LSASS access.
6. A legitimate elevation has **`consent.exe`** (the UAC prompt) in the child's parent lineage; a bypass
   reaches High integrity via an auto-elevate binary (`fodhelper.exe`, etc.) **with no `consent.exe`** —
   its absence before a High child is the tell.
7. The **run-as principal** (`UserId`/`RunLevel` — e.g. `S-1-5-18` = SYSTEM), the **action**
   (`Command`/`Arguments` — interpreter? encoded? `%TEMP%`?), and the **trigger** (logon/time/event).
8. UAC bypass = **T1548.002**; access-token manipulation = **T1134**; Windows-service creation =
   **T1543.003**; scheduled task = **T1053.005**; exploitation for privilege escalation = **T1068**.
9. The initial exploit can be a single packet, but escalation **asks Windows to do privileged things**
   (install a service, register a task, impersonate a token) that are only recorded **if the matching
   audit subcategory / Sysmon rule is enabled**. If it was off, the noisiest, most detectable stage
   leaves no trace — so enabling it (Exercise 1) is the precondition for every other detection.
10. **Do not let daily-use accounts be local administrators.** A standard user has no full admin token to
    auto-elevate to, so the UAC-bypass family has nothing to bypass.
