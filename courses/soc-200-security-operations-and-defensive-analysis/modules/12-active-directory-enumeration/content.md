# Active Directory Enumeration

Course: SOC-200, Module 12 · Level 200 (OSDA) · Builds on Module 02 (Windows Endpoint Introduction —
the **Security** log, logon event types, Sysmon), Module 04 (Windows Client-Side Attacks — the
parent-child **process tree** rebuilt from `ProcessGuid`/`ParentProcessGuid`), Module 06 (Windows
Persistence — the attacker now has a durable foothold on a domain-joined box) and Module 09 (Network
Detections — reading connection fan-out and the "one source, many destinations" shape). Modules 04–06
got the attacker **executing and surviving** on a single workstation. Before they can move laterally
(Module 13) they have to answer one question: *where is everything, and who can reach it?* **This module
is about how that reconnaissance of Active Directory looks in telemetry, and how a SOC analyst catches it.**

This is a **defensive (OSDA) module.** You are not writing a collector or running an attack toolkit
against anyone's domain. You **generate benign, representative enumeration telemetry** — ordinary,
authorised `net`, `dsquery`, `nltest` and PowerShell `Get-AD*` queries run **against a lab domain you
own** — and read what the domain controller and the member hosts record. Or you work from the **small
synthetic sample logs in `lab/samples/`** (hand-generated for this course, no domain required). Then you
do the analyst's real job: **recognise the shape of directory reconnaissance in event 4662, in LDAP query
telemetry, in the 4624/4648 logon fan-out and in 5145 named-pipe access, separate it from the large
benign baseline of normal directory traffic, and write the detection that fires when a host starts
mapping the domain.** Every tool is described conceptually; the lab ships telemetry and indicators, never
turnkey tooling.

> Scope and honesty. **Active Directory is a domain service — it cannot be reproduced in a single
> container.** Detecting this activity *properly* needs a domain controller with **Directory Service
> Access auditing** turned on and **SACLs** placed on the objects you want to watch. Two tracks handle
> that: **Track A** uses a small **learner-owned AD VM** (a one-DC lab, or the freely licensed
> vulnerable-by-design **GOAD** build) where you enable the auditing yourself and run only built-in,
> read-only enumeration; **Track B** uses the synthetic sample logs and needs no domain at all. Where a
> signal only exists on a real DC (4662 on a SACL'd object, 1644 expensive-search logging), the text says
> so and the sample logs stand in. Nothing here enumerates a domain you do not own.

## Learning objectives

By the end of this module you should be able to:

1. Explain **why** an attacker enumerates Active Directory before moving (find privileged accounts, find
   where they are logged on, find reachable services and trust relationships) and name the four questions
   recon answers: *who are the admins, where are they, what can I reach, and who trusts whom.*
2. Describe — conceptually — the principal enumeration channels and the wire protocol each uses:
   **LDAP** queries to the DC (users/groups/computers/SPNs/ACLs/GPOs), **SAMR/LSARPC** over SMB named
   pipes (group membership, account enumeration), **SrvSvc session/share enumeration**
   (`NetSessionEnum`, `NetWkstaUserEnum`, `NetShareEnum`), and **graph collection** of the
   BloodHound/SharpHound kind that fires all of these in a short burst.
3. Read each channel from telemetry: **Security 4662/4661** (directory-service object access on the DC),
   **expensive/inefficient LDAP search logging (1644)** and the **LDAP-Client ETW** on the source host,
   **Security 4624 type 3 / 4648** logon fan-out, **5145/5140** named-pipe and share access (`\srvsvc`,
   `\samr`, `\lsarpc`), and **4688/Sysmon 1** for the discovery binaries (`net`, `nltest`, `dsquery`,
   `setspn`, PowerShell AD cmdlets).
4. Separate **recon** from the large benign baseline of normal directory traffic (logon scripts, GPO
   processing, Azure AD Connect / directory-sync accounts, management and inventory tooling) using the
   **rate, breadth and source** of the queries rather than their mere presence.
5. Build and use **honey objects** — a decoy user/computer with a SACL so that *any* read of it raises a
   high-fidelity 4662 — and write SIEM-ready detection logic for LDAP recon, SAMR/session fan-out, SPN
   scanning and SharpHound-style collection, each with its realistic false positives.
6. Map the module to **MITRE ATT&CK T1087** (Account Discovery), **T1069** (Permission Groups Discovery),
   **T1482** (Domain Trust Discovery) and **T1046** (Network Service Discovery), with the related
   **T1018/T1033/T1135/T1049**, and state the mitigations: DS-access auditing, honeytokens, and
   hardening of remote SAM/session enumeration.

## Background

### Why recon, and why it is detectable

A foothold on one workstation (Modules 04–06) tells the attacker almost nothing about the *domain*. Active
Directory is a shared database that every domain-joined machine can query; by design, an ordinary
authenticated user can read most of it. So the attacker's first move after landing is to **ask the domain
questions** — and those questions are the whole point of this module, because *asking is an action that
leaves a record*. Recon answers four questions:

- **Who are the privileged accounts?** (Domain Admins, Enterprise Admins, built-in Administrators, service
  accounts with high rights) — so there is a target worth stealing.
- **Where are they logged on?** (which workstation/server currently has a Domain Admin session) — so the
  attacker knows *which* box to move to.
- **What can I reach?** (computers, services, SPNs, open shares) — the map of the attack surface.
- **Who trusts whom?** (domain and forest trusts, ACL-based control relationships) — the paths between
  "where I am" and "where the crown jewels are."

The attacker's problem — and the defender's opportunity — is that Active Directory only answers a question
it is *asked over the wire*, and the directory service and the member servers **log the asking**. The read
is the artifact, exactly as the write was in Module 06.

```
   QUESTION the attacker asks        WIRE PROTOCOL / API            WHERE IT IS RECORDED        ATT&CK
   ───────────────────────────       ──────────────────────────     ───────────────────────     ──────────────
   who are the users/admins   ─────▶ LDAP search to DC (389/636)    DC: 4662 (+ 1644 expensive) T1087.002 / T1069.002
   who are the admins (RPC)   ─────▶ SAMR over \samr  (445)         target: 5145 \samr          T1087 / T1069
   where are admins logged on ─────▶ NetSessionEnum \srvsvc (445)   target: 5145 \srvsvc        T1033 / T1049
   what computers exist       ─────▶ LDAP (objectClass=computer)    DC: 4662                    T1018
   what services (SPNs) exist ─────▶ LDAP (servicePrincipalName=*)  DC: 4662 / 1644             T1046 (+ Kerberoast prep)
   who trusts whom            ─────▶ LDAP trustedDomain / nltest    DC: 4662 ; host: 4688 nltest T1482
   full graph (all at once)   ─────▶ SharpHound: all of the above   burst across all sources     T1087+T1069+T1482+T1046
```

Hold the right-hand columns. Module 06 taught the **store-change tree** (watch for writes). Enumeration
detection adds the mirror image: the **access/query shape** — who is reading the directory, how much, how
fast, and against how many hosts.

### The two vantage points: the DC and the member host

Directory recon shows up in **two** places, and you need both:

- **On the domain controller**, LDAP queries and SAMR calls that hit the directory database are recorded by
  **Directory Service Access auditing** as **event 4662** ("An operation was performed on an object"), with
  **4661** ("a handle to an object was requested") for SAM/DS handle opens. 4662 is only emitted for objects
  that carry a **SACL** (a system access control list that says "audit access to me"). By default the SACL
  coverage is thin — which is why **honey objects** (objects you deliberately SACL) are so powerful: a read
  of one is almost never legitimate.
- **On the member host being enumerated**, SAMR/LSARPC and session/share enumeration arrive as **SMB named
  pipe access**, logged by **event 5145** (detailed file-share access) against the hidden **`IPC$`** share
  and pipes named **`\srvsvc`** (sessions/shares), **`\samr`** (SAM/account enumeration), **`\lsarpc`**
  (LSA/policy, SID lookups) and **`\winreg`**. A network logon (**4624 type 3**) precedes the access.

### Rate, breadth and source — not presence

A healthy domain is **full** of legitimate directory traffic: every logon runs scripts and processes GPOs,
help-desk staff query groups, inventory and monitoring tools sweep the estate, and **directory-sync
accounts** (Azure AD Connect / Entra Connect, identity governance, HR sync) make *large, routine* LDAP
reads on a schedule. You cannot alert on "an LDAP query happened" or "4662 fired" — that is the baseline.
Three properties turn the baseline into a signal:

1. **Rate.** Interactive recon and graph collectors issue **hundreds to thousands** of directory reads in
   **seconds-to-minutes**. A human help-desk query is one object; SharpHound pulls *every* user, group,
   computer, GPO and ACL. Volume-over-time is the single strongest feature.
2. **Breadth.** Recon is **indiscriminate** — all users, all groups, all SPNs, every trust — and the
   SAMR/session phase touches **many hosts from one source** (the Module-09 fan-out, now aimed at `\samr`
   and `\srvsvc`). A legitimate app queries the handful of objects it needs.
3. **Source.** *Which account and which process* is asking. A directory-sync service account querying from
   the sync server is routine; the **same breadth of query from an interactive user's workstation**,
   issued by `powershell.exe` that descends from the Module-04 Office chain, is recon. Join the query back
   to its process (`ProcessGuid`, Module 04) and its logon.

### The channel → telemetry map

Learn this table; the rest of the module is applying it.

| Channel | What the attacker asks | Primary telemetry | Backup / corroboration |
|---------|------------------------|-------------------|------------------------|
| **LDAP** to the DC | users, groups, computers, SPNs, ACLs, GPOs, trusts | **Security 4662** (DS object access, needs SACL) | **1644** expensive-search (DS Field Engineering); **LDAP-Client/Operational** ETW on source; 4688 for the client |
| **SAMR / LSARPC** | SAM account & group membership enumeration | **Security 5145** on `IPC$` `\samr` / `\lsarpc` (+ 4624 type 3) | 4661/4662 on the DC; 4688 `net`/`net1` |
| **SrvSvc session/share** | *where* users (admins) are logged on; shares | **Security 5145** on `IPC$` `\srvsvc` | 4624 type 3 fan-out; Sysmon 3 to 445 |
| **Local discovery** | local groups/users/trusts on a host | **4688 / Sysmon 1** (`net localgroup`, `nltest`, `whoami /groups`) | parent = foothold shell |
| **SharpHound-style graph** | everything above, at once | **burst across all rows** in minutes | one source → DC (389) + many hosts (445) + honey-object 4662 |

> Prerequisite recap (Module 02). Logon **type 3** = network logon (the kind SAMR/SrvSvc enumeration
> creates on the target). **4688** needs *Audit Process Creation* (and, for the full command line,
> `ProcessCreationIncludeCmdLine_Enabled`). **4662** needs *Audit Directory Service Access* **and** a SACL
> on the target object — no SACL, no event. **5145** needs *Audit Detailed File Share*. **1644** is enabled
> by setting the DC's *15 Field Engineering* diagnostic (or the Search-time/Expensive thresholds). A source
> you are not logging is a question an attacker gets to ask for free.

## Technique walkthroughs

Each walkthrough names the **conceptual tool/API** an attacker uses, shows the **benign generator** (the
built-in, read-only command you run on your *own* lab DC to make the same telemetry appear), the
**telemetry to read**, and the **anomaly** that separates recon from the baseline. The Track-A generator
commands are collected in `lab/scripts/Invoke-BenignADEnum.ps1`; they only ever *read* the directory.

### 1. LDAP enumeration of users, groups and computers (T1087.002 / T1069.002 / T1018)

**What a real one does.** The attacker runs LDAP searches against the DC for every user
(`(objectClass=user)`), every group and its members (`(objectClass=group)`), and every computer
(`(objectClass=computer)`), pulling attributes like `sAMAccountName`, `memberOf`, `adminCount`,
`description` (passwords in descriptions are a classic find) and `userAccountControl`. Offensive tooling
for this includes **PowerView** (`Get-DomainUser`, `Get-DomainGroup`), the **SharpHound** collector, Impacket's
**ldapdomaindump**, or plain **ldapsearch**/`AdFind`. All of them speak ordinary LDAP on **389** (or LDAPS
636, or the Global Catalog on 3268) — the same protocol every domain-joined app uses.

**Benign generator (Track A, read-only, built-in).**

```powershell
# Microsoft AD PowerShell module (RSAT) — read-only queries against YOUR lab DC
Get-ADUser  -Filter * -Properties memberOf,adminCount,description | Select sAMAccountName
Get-ADGroup -Filter * -Properties member
Get-ADComputer -Filter * -Properties operatingSystem
dsquery user -limit 0        # classic built-in
net user /domain             # SAMR-backed, see technique 2
```

**Telemetry — DC Security 4662 (when the queried objects/classes are SACL'd):**

```
EID=4662  UTC=2026-12-16T10:30:04Z  "An operation was performed on an object"
  SubjectUserName=jsmith   SubjectDomainName=CORP
  ObjectServer=DS   ObjectType=%{bf967aba-0de6-11d0-a285-00aa003049e2}   # user class GUID
  ObjectName=%{...domainDNS...}   AccessMask=0x100   Properties=Read Property (many)
  ClientIP=10.10.10.21      # <- WS01, the compromised workstation
```

Plus, on the source host, **LDAP-Client/Operational ETW** (or **1644** on the DC) shows the raw filter:

```
LDAP-Client search  scopeOfSearch=subtree  baseDN=DC=corp,DC=local
  filter=(|(objectClass=user)(objectClass=computer)(objectClass=group))
  attrs=sAMAccountName;memberOf;adminCount;servicePrincipalName;userAccountControl;...   (returned 1,284 objects)
```

**The anomaly.** Not that an LDAP search happened — it is the **rate and breadth**: a subtree search with
a wildcard/`objectClass`-only filter returning *hundreds+* of objects, pulling a broad attribute set,
sourced from an **interactive user's workstation** rather than a sync server. The DC 4662 stream from one
`ClientIP` jumping from its baseline of a few reads/minute to hundreds in a burst is the tell. Pivot
`SubjectUserName`/`ClientIP` to the 4688/Sysmon-1 that shows `powershell.exe` descending from the
Module-04 foothold.

### 2. SAMR account/group enumeration over named pipes (T1087 / T1069)

**What a real one does.** `net user /domain`, `net group "Domain Admins" /domain`, `net localgroup
Administrators` (against a remote host), and the BloodHound "SAMR" collection method enumerate accounts and
**local group membership** via the **MS-SAMR** RPC interface, carried over the **`\samr`** named pipe on
SMB (445). This is how an attacker learns "who is a local admin on FS01" — which is exactly the
lateral-movement shopping list. LSA lookups over **`\lsarpc`** translate SIDs to names.

**Benign generator (Track A).**

```powershell
net user /domain                               # enumerate domain users (SAMR)
net group "Domain Admins" /domain              # domain group membership (SAMR)
net localgroup Administrators /domain           # (run against a lab member host you own)
```

**Telemetry — target host Security 5145 + 4624:**

```
EID=4624  UTC=2026-12-16T10:31:02Z  LogonType=3  (network)
  TargetUserName=jsmith  IpAddress=10.10.10.21  WorkstationName=WS01

EID=5145  UTC=2026-12-16T10:31:02Z  "A network share object was checked"
  ShareName=\\*\IPC$   RelativeTargetName=samr
  SubjectUserName=jsmith   IpAddress=10.10.10.21   AccessMask=0x12019f
```

**The anomaly.** `\samr` / `\lsarpc` pipe access is **rare from a workstation** — it is the signature of
account/group enumeration. One source host opening `\samr` on **several machines** in quick succession
(the fan-out) is a near-textbook SharpHound SAMR sweep. Baseline the *legitimate* `\samr` users (domain
controllers, some management tooling) and alert on everything else.

### 3. Session and share enumeration (T1033 / T1049 / T1135)

**What a real one does.** `NetSessionEnum` and `NetWkstaUserEnum` over the **`\srvsvc`** pipe ask a remote
host "**who is logged on to you right now?**" — the single most valuable question in AD attack pathing,
because it tells the attacker which box currently holds a Domain Admin session to steal. `NetShareEnum`
lists shares. BloodHound's **Session** collection hammers `\srvsvc` across every computer it found in
technique 1. Tools: PowerView `Get-NetSession`/`Get-NetLoggedOn`, `NetSess`, SharpHound.

**Benign generator (Track A).**

```powershell
# built-in equivalents, run against lab hosts you own
Get-SmbSession -CimSession FS01          # who is connected (srvsvc)
net view \\FS01 /all                     # share enumeration (srvsvc)
```

**Telemetry — target host Security 5145:**

```
EID=5145  RelativeTargetName=srvsvc   ShareName=\\*\IPC$   IpAddress=10.10.10.21   SubjectUserName=jsmith
```

**The anomaly.** Same shape as technique 2 but on `\srvsvc`: **one source → many targets**, enumerating
sessions on hosts the user has no business touching. This is the classic pre-lateral-movement sweep, and
it is why Microsoft shipped the **"Net Cease" / `SrvsvcSessionInfo`** hardening (restrict who can call
`NetSessionEnum`). Legitimate callers are few; a workstation fanning out to `\srvsvc` is high-signal.

### 4. SPN scanning (T1046, and Kerberoast preparation)

**What a real one does.** A single LDAP query for `(servicePrincipalName=*)` returns every account that
runs a service (SQL, web, etc.). This is **network service discovery done through the directory** — no port
scan needed — and it is the reconnaissance half of **Kerberoasting** (requesting those accounts' service
tickets to crack offline, which is Module 13/14 territory). Tools: `setspn -Q */*`, PowerView
`Get-DomainUser -SPN`, Impacket `GetUserSPNs`, Rubeus.

**Benign generator (Track A).**

```cmd
setspn -Q */*                 :: built-in, read-only SPN enumeration
```
```powershell
Get-ADUser -Filter {servicePrincipalName -like "*"} -Properties servicePrincipalName
```

**Telemetry.** On the DC, 4662 / 1644 showing an LDAP filter on `servicePrincipalName`; on the source host,
`setspn.exe` in 4688/Sysmon 1. (Note: SPN *scanning* is an LDAP read and does **not** itself produce 4769
Kerberos ticket events — those appear only when the attacker proceeds to request the tickets. Keep the two
phases separate in your analysis.)

**The anomaly.** An LDAP search whose filter keys on `servicePrincipalName=*`, or `setspn -Q`, from a user
workstation. If a honey service account (technique 6) is among the results read, that read alone is the
alert.

### 5. Domain trust and GPO enumeration (T1482 / T1615)

**What a real one does.** `nltest /domain_trusts`, `Get-ADTrust`, PowerView `Get-DomainTrust`, and LDAP
reads of `trustedDomain` objects map **trust relationships** — the routes into other domains/forests. GPO
enumeration (`Get-DomainGPO`, LDAP `(objectClass=groupPolicyContainer)`) reveals who controls what.

**Benign generator (Track A).**

```cmd
nltest /domain_trusts
nltest /dclist:corp.local
```

**Telemetry.** `nltest.exe` in 4688/Sysmon 1 (with its parent shell); DC 4662 on `trustedDomain` / GPO
objects if SACL'd.

**The anomaly.** `nltest /domain_trusts` and trust/GPO LDAP reads are uncommon from a workstation and nearly
always part of a recon sequence. On their own they are low-volume; their value is as **corroboration** —
seen alongside the technique-1 LDAP burst and the technique-2/3 fan-out, they confirm a mapping campaign.

### 6. Graph collection — the SharpHound/BloodHound shape (T1087+T1069+T1482+T1046)

**What a real one does.** BloodHound ingests data gathered by its **SharpHound** collector, which runs
**all of the above in one automated pass**: LDAP-dumps every user/group/computer/GPO/ACL/trust, then
(depending on collection methods) sweeps **`\samr`**, **`\srvsvc`** and remote registry across every
computer to resolve local-admin and session relationships, and writes the results to a ZIP of JSON for
graph analysis. It is the dominant attacker-recon tool precisely because it is one command.

**Benign generator.** There is **no built-in equivalent** of a full graph collection, and this course does
**not** ship a collector. Track A learners who want to see the true SharpHound shape may run the
**community SharpHound/BloodHound CE** collector **only against their own GOAD lab**, as a controlled
telemetry-generation step — it is an authorised read of a domain they own. Track B learners read the
pre-generated burst in `lab/samples/`. Either way the goal is to recognise the **shape**, not to run the
tool in anger.

**Telemetry — the composite burst.** No single event says "SharpHound." The pattern is:

```
within ~2 minutes, from ONE source (WS01, user jsmith):
  • DC 4662 : hundreds of DS reads (user/group/computer/trust/GPO classes)         [LDAP phase]
  • DC 1644 / LDAP-Client ETW : broad subtree filters, large result counts
  • target hosts 5145 : \samr + \srvsvc on MANY computers, each preceded by 4624/3 [SAMR/session phase]
  • honey-object 4662 : a read of the decoy account svc_backup_decoy               [SACL tripwire]
```

**The anomaly — and why it is the capstone.** Any one of these rows has benign look-alikes; **all of them
from one source in a two-minute window** does not. The composite — a workstation that suddenly reads the
whole directory *and* fans out to `\samr`/`\srvsvc` across the estate *and* trips a honey object — is
SharpHound-shaped collection with very high confidence. This is the detection the lab builds toward.

## Tools reference

These are **telemetry/analysis** tools (the SOC side) plus the **conceptual** attacker tooling you must
recognise by name. The course ships no collector.

| Tool | Side | Role | One-line example |
|------|------|------|------------------|
| **Audit Directory Service Access** + **SACLs** | defensive | make the DC emit **4662** for watched objects | `auditpol /set /subcategory:"Directory Service Access" /success:enable` |
| **Honey-object SACL** (`lab/sacl/Set-HoneyObject.ps1`) | defensive | SACL a decoy account so any read = high-fidelity 4662 | `.\Set-HoneyObject.ps1 -Identity svc_backup_decoy` |
| **Get-WinEvent** | defensive | query Security / DS / LDAP-Client channels | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4662}` |
| **1644 expensive-search logging** | defensive | log inefficient/large LDAP searches on the DC | set *15 Field Engineering* diagnostic to 5 |
| **LDAP-Client/Operational ETW** | defensive | see the raw search filter on the *source* host | enable `Microsoft-Windows-LDAP-Client/Debug` |
| `lab/scripts/hunt.py` v1.0 | defensive | parse the sample logs, score rate/breadth/fan-out | `python3 hunt.py --samples ../samples` |
| **SharpHound / BloodHound CE** v2.x | *attacker (conceptual)* | graph collector — the shape you detect | *(run only against your own GOAD lab, Track A)* |
| **PowerView**, `AdFind`, `ldapsearch`, Impacket `ldapdomaindump` | *attacker (conceptual)* | LDAP enumeration | *(described, not shipped)* |
| `net` / `net1`, `nltest`, `dsquery`, `setspn`, `Get-AD*` | dual-use (built-in) | benign generators on YOUR lab; also attacker LOLBins | `net group "Domain Admins" /domain` |

## Common pitfalls

- **Alerting on LDAP/4662 presence.** Every domain-joined box queries LDAP constantly and GPO processing
  reads the directory. Alert on **rate × breadth × source**, not on the fact a query happened — which means
  you need a per-source baseline.
- **No SACL, no 4662.** *Audit Directory Service Access* produces nothing until objects carry a SACL. Teams
  enable the policy, see no events, and assume they are covered. Place SACLs (at minimum, honey objects) or
  you are blind on the DC side.
- **Watching only the DC.** The LDAP phase hits the DC, but the **SAMR/session fan-out hits the member
  hosts** (5145). An estate that logs only the DC misses the "where are the admins logged on" sweep that
  actually drives lateral movement.
- **Confusing SPN scanning with Kerberoasting.** SPN *discovery* is an LDAP read (4662/1644); it emits **no**
  4769. The 4769 RC4 ticket-request events come later, when the attacker roasts. Don't wait for 4769 to
  catch the recon.
- **Treating directory-sync volume as an attack.** Azure AD Connect / identity-governance service accounts
  make *large, routine* LDAP reads — the single biggest false-positive source. Baseline and allowlist them
  **by account and source host**, then alert on the same breadth from anywhere else.
- **Reading the account name, not the source.** `jsmith` querying "Domain Admins" from the help desk is
  routine; the same query from `jsmith`'s workstation issued by `powershell.exe` descending from `winword`
  (Module 04) is recon. Always join the query to the **process and logon** behind it.
- **Logging-gap blind spots.** 4688 without `ProcessCreationIncludeCmdLine` hides the `net group …`
  arguments; 5145 needs *Audit Detailed File Share*; 4662 needs SACLs. Verify each source is live before you
  rely on it (Exercise 1).

## Detection and mitigation

### Directory Service Access auditing + honey objects (the backbone)

Enumeration is a **read**, so the primary DC-side control is auditing directory access on the objects that
matter, and the highest-fidelity form of that is the **honey object**.

- **Enable the audit.** Turn on *Audit Directory Service Access* (Success) on the domain controllers:
  ```
  auditpol /set /subcategory:"Directory Service Access" /success:enable
  ```
  This is what lets **4662** be emitted at all — but only for objects with a SACL.
- **SACL the objects you care about.** Place an *Everyone / Read* audit ACE on sensitive containers
  (the domain object, `AdminSDHolder`, privileged groups) to see broad reads, and — crucially — on
  **honey objects.**
- **Deploy honey objects (honeytokens).** Create a **decoy privileged-looking account** (e.g.
  `svc_backup_decoy`, with an `adminCount=1`, a tempting `description`, and a **SPN** so it shows up in SPN
  scans), log it on **nowhere**, use it for **nothing**, and SACL it for read auditing. *Any* 4662 read of
  it is attacker reconnaissance by construction — there is no legitimate reason to query an account nobody
  uses. This converts the thin-signal 4662 stream into a near-zero-false-positive tripwire.
  `lab/sacl/Set-HoneyObject.ps1` sets the SACL; the lab's honey object is `svc_backup_decoy`.

### Enumeration detections (field conditions — translate to your SIEM's KQL/EQL/Sigma)

```
R1  LDAP recon burst  (T1087.002 / T1069.002 / T1018)
    count( DC Security 4662 WHERE ObjectServer=DS ) GROUP BY SubjectUserName, ClientIP
      over 2m  > baseline(source)   [e.g. >200 DS reads/2m from a single workstation]
    corroborate: 1644 / LDAP-Client subtree filter (objectClass=user|group|computer) returning 100s of rows.
    FP: directory-sync accounts (Azure AD Connect), identity governance, some scanners -> allowlist by
        (account + source host); alert on the same breadth from any other source.

R2  Honey-object read  (tripwire) — HIGHEST fidelity
    DC Security 4662 WHERE ObjectName/Properties reference the decoy (svc_backup_decoy) OR
      4662/4661 handle open on the honey object.
    FP: ~none by construction. Escalate immediately; identify SubjectUserName + ClientIP.

R3  SAMR / LSA account enumeration  (T1087 / T1069)
    Security 5145 WHERE ShareName endswith IPC$ AND RelativeTargetName in {samr, lsarpc}
      GROUP BY IpAddress (source) -> count(distinct target host) > 1 in 5m
    OR 4688 net.exe/net1.exe with CommandLine ~ (user /domain | group .* /domain | localgroup .* /domain).
    FP: DCs and a few management products call \samr; baseline them, alert on workstation sources.

R4  Session / share sweep  (T1033 / T1049 / T1135)
    Security 5145 WHERE RelativeTargetName = srvsvc GROUP BY IpAddress(source)
      -> count(distinct target) >= N in 5m   [one source enumerating sessions on many hosts]
    corroborate: 4624 type 3 fan-out from the same source.
    FP: inventory/SCCM/monitoring -> allowlist source; apply "Net Cease" so workstations cannot call it.

R5  SPN scanning  (T1046 / Kerberoast prep)
    (1644 / LDAP-Client filter contains servicePrincipalName) OR 4688 setspn.exe -Q
      from an interactive user workstation.
    note: emits NO 4769 by itself; pair with later 4769 RC4 to confirm roasting.
    FP: some admin scripts; judge by source + whether a honey SPN was returned.

R6  SharpHound-style collection  (composite) — correlate R1..R5
    WITHIN 2m, SAME source: R1 (LDAP burst) AND R3/R4 (\samr or \srvsvc fan-out to many hosts)
      [AND R2 honey-object read] => high-confidence graph collection. Escalate to IR.
    tie the source process up the tree (Module 04/06) to the foothold that launched it.
```

Triage flow for any hit: **(a)** what is the **source** (host + account + process), and is it an
allowlisted sync/management identity? **(b)** measure **rate and breadth** — how many objects/hosts in how
little time versus this source's baseline; **(c)** did a **honey object** fire (R2) — if so, stop and
escalate; **(d)** join the query to its **process** (`ProcessGuid`) and walk the tree up to a Module-04
delivery or Module-06 foothold; **(e)** verdict + which control (DS auditing coverage, Net Cease, least
privilege, tiered admin) would have blocked or surfaced it, and hand off to Module 13 lateral-movement
watch.

### DC and source-host logging essentials

The detections only exist if the sources are live and scoped:

- **DC:** *Audit Directory Service Access* (Success) **+ SACLs** (honey objects at minimum) → 4662/4661;
  optional **1644** expensive-search logging for the raw LDAP filters.
- **Member hosts:** *Audit Detailed File Share* → 5145 (filter to `IPC$` + `\samr`/`\srvsvc`/`\lsarpc`);
  *Audit Logon* → 4624 type 3.
- **Source host:** *Audit Process Creation* **with command line** → 4688 (`net`, `nltest`, `dsquery`,
  `setspn`); optional **LDAP-Client/Operational** ETW for the search filter at the origin. Sysmon 1/3
  (Module 02) corroborate the process and the 389/445 connections.

### Hardening and least privilege

- **Honeytokens everywhere they help:** decoy accounts, decoy computers, and a honey SPN — each SACL'd — turn
  the DC's thin 4662 stream into high-fidelity tripwires at near-zero cost.
- **"Net Cease" / restrict `NetSessionEnum`:** remove the default right for ordinary users to query session
  info, so the technique-3 sweep simply fails (and what remains is a strong signal).
- **`RestrictRemoteSAM` (SAMR hardening):** restrict which principals can remotely enumerate SAM accounts,
  cutting the technique-2 channel for non-privileged users.
- **Tiered administration & "where admins log on":** keep Domain Admins off workstations (so the session-enum
  question has a boring answer), separate admin tiers, and remove local admin from users — the same control
  that blunted Module 06 persistence also limits what recon can reach and where credentials can be stolen.
- **Minimise attribute exposure:** do not store secrets in `description`/`info`; limit who can read sensitive
  attributes; and baseline directory-sync accounts so their large, legitimate reads never mask an attacker's.

### MITRE ATT&CK mapping

- **T1087 Account Discovery** — .001 Local Account, **.002 Domain Account** (LDAP/SAMR user enumeration).
- **T1069 Permission Groups Discovery** — .001 Local Groups, **.002 Domain Groups** (group membership, admins).
- **T1482 Domain Trust Discovery** — trust/forest mapping (`nltest`, `trustedDomain` LDAP).
- **T1046 Network Service Discovery** — SPN scanning via LDAP (services without a port scan).
- Related: **T1018 Remote System Discovery** (computer enumeration), **T1033 System Owner/User Discovery**
  and **T1049 System Network Connections Discovery** (session enumeration), **T1135 Network Share
  Discovery**, **T1615 Group Policy Discovery**, **T1057/T1082** (local host discovery seen in Module 02).

## Key takeaways

- Recon = **asking the directory questions**, and the directory (and member hosts) **log the asking** — the
  read is the artifact, mirroring the write you hunted in Module 06. The four questions are *who are the
  admins, where are they, what can I reach, who trusts whom.*
- You cannot alert on an LDAP query or a 4662 *existing* — the domain is full of legitimate directory
  traffic. Alert on **rate × breadth × source**: hundreds of reads in minutes, indiscriminate scope, from a
  workstation/account that has no business doing it.
- Watch **both vantage points**: the **DC** (4662/4661 for LDAP, needs SACLs) and the **member hosts**
  (5145 on `\samr`/`\srvsvc`/`\lsarpc` for the SAMR/session fan-out, preceded by 4624 type 3).
- **Honey objects** (SACL'd decoy accounts, ideally with a SPN) turn the thin 4662 stream into a
  near-zero-false-positive tripwire: nobody legitimately reads an account nobody uses.
- The **SharpHound shape** is the capstone — LDAP dump + `\samr`/`\srvsvc` fan-out + honey-object read, all
  from one source in a two-minute window. Join it to the process and logon behind it, and hand off to the
  lateral-movement watch of Module 13.

## Further reading

- MITRE ATT&CK: [T1087](https://attack.mitre.org/techniques/T1087/),
  [T1087/002](https://attack.mitre.org/techniques/T1087/002/),
  [T1069](https://attack.mitre.org/techniques/T1069/),
  [T1482](https://attack.mitre.org/techniques/T1482/),
  [T1046](https://attack.mitre.org/techniques/T1046/),
  [T1018](https://attack.mitre.org/techniques/T1018/),
  [T1033](https://attack.mitre.org/techniques/T1033/).
- Microsoft Learn: *4662(S): An operation was performed on an object*; *4661(S): A handle to an object was
  requested*; *5145(S): A network share object was checked*; *4624 logon types*; *Audit Directory Service
  Access*; *How to configure Active Directory diagnostic event logging (1644 / Field Engineering)*.
- Microsoft: *Net Cease — Hardening `NetSessionEnum`* and the `SrvsvcSessionInfo` restriction;
  *`RestrictRemoteSAM` — remote SAM enumeration restriction*.
- Microsoft *Protocol* references: **MS-SAMR** (SAM Remote Protocol), **MS-SRVS** (`NetSessionEnum`/
  `NetShareEnum`), **MS-ADTS** / LDAP RFC **4511** (search).
- The **BloodHound** community documentation (what SharpHound collects and why — read to understand the
  *shape* you are detecting), and the SpecterOps writing on AD attack paths. Public references only; no
  collector is shipped with this course.
- **GOAD (Game of Active Directory)** — a freely licensed, vulnerable-by-design multi-DC lab for building
  your own legal AD test range (Track A).
