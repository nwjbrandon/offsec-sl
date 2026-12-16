# Active Directory Persistence

Course: SOC-200, Module 14 · Level 200 (OSDA) · Builds on Module 12 (Active Directory Enumeration —
the domain object model, `objectSid`/RID, groups, ACLs, how LDAP/SAMR reads are logged) and Module 13
(Windows Lateral Movement — stolen credentials, Kerberos service tickets, Pass-the-Hash/Ticket, logon
types). Module 13 got the attacker **moving between hosts with credentials**; this module is about what
they do once they reach, or can forge, the keys to the **whole domain** — and, as a SOC analyst, how you
catch domain *dominance* and *persistence* in Active Directory telemetry.

This is a **defensive (OSDA) module.** You are not forging tickets, running DCSync, or patching LSASS.
The dominance techniques are explained **conceptually** — enough to recognise their *shape* — and the lab
is **detection-first**: you work from **small synthetic Windows Security / Directory-Service sample logs
generated for this course** (`lab/samples/`, no domain required), and/or from **a learner-owned AD VM**
(a disposable DC or a vulnerable-by-design lab such as GOAD) where you enable the right auditing and read
the **benign, representative** indicators normal AD operation produces. Your job is the analyst's real
job: **build detections for each dominance primitive, tell the malicious indicator from the benign
baseline, and triage a hit to a verdict.**

> Scope and honesty. This module ships **no offensive tooling** — no ticket forger, no DCSync client, no
> Skeleton Key. Three things are genuinely not reproducible without a real domain, and the text says so
> plainly where it matters: (1) most of these techniques **require Domain Admin / DC access or extended
> AD rights** you only have on a lab you own; (2) the highest-value events (**4662** directory-service
> access, **5136/5137** directory-service changes, **4768/4769** Kerberos) exist **only on a Domain
> Controller** with **advanced audit policy** turned on — a workstation never sees them; and (3) a
> forged ticket is created *offline*, so the *attack* leaves no log at the moment of forging — you detect
> it only by its **downstream anomalies**. Where a step cannot fire on your box, the synthetic sample
> logs stand in. The benign indicators you can safely generate yourself (normal replication, normal
> Kerberos, SDProp running, a legitimate GPO edit) are called out as **baseline**.

## Learning objectives

By the end of this module you should be able to:

1. Explain the difference between **lateral movement** (Module 13: using credentials to reach a host) and
   **domain dominance/persistence** (forging or abusing the domain's own trust so access survives password
   resets and account disablement), and name why the **`krbtgt` account key** is the single master secret
   that makes golden tickets and DCSync so powerful.
2. Describe, conceptually, the principal AD dominance and persistence primitives — **DCSync**, **golden /
   silver / diamond tickets**, **Skeleton Key**, **AdminSDHolder / ACL backdoors**, **DCShadow**, and
   **GPO modification** — in terms of *what each forges or abuses* and *which store or protocol it touches*.
3. Read each primitive from Domain-Controller telemetry: **Security 4662** with **directory-replication
   extended-right GUIDs** (DCSync), **4768/4769/4770/4624** Kerberos anomalies (ticket forgery), **5136/
   5137/5141** directory-service changes and **4780** (ACL/AdminSDHolder backdoors), **4742/4929** and
   rogue `nTDSDSA` creation (DCShadow).
4. Separate a **malicious** indicator from the large **benign baseline**: legitimate DC-to-DC replication
   also produces 4662 with the replication GUIDs; legitimate Kerberos uses AES; SDProp legitimately writes
   protected ACLs every hour; admins legitimately edit GPOs. Detection is about **who / from where / with
   what / is it new**, not the event's mere presence.
5. Write SIEM-ready detection logic for each primitive (as EVTX field conditions and KQL/EQL-style
   pseudo-rules), triage a hit from alert to verdict, and state each rule's realistic false positives.
6. Map the module to **MITRE ATT&CK T1003.006** (DCSync), **T1558** (Steal or Forge Kerberos Tickets —
   .001 golden, .002 silver), **T1207** (Rogue Domain Controller / DCShadow) and **T1484.001** (Domain
   Policy Modification — Group Policy), and write the mitigations: **krbtgt double-reset hygiene**, a
   **tiered administration** model, Protected Users / least privilege, and directory-change auditing.

## Background

### From lateral movement to domain dominance

Module 13 ended with the attacker holding **a** credential and moving host to host. That access is fragile:
reset the password, disable the account, and it dies. **Domain dominance** is the attacker's move to make
their access *independent of any single account* by subverting the mechanisms the domain uses to prove
identity. Once they can **forge the proofs of identity themselves**, resetting a user's password changes
nothing — they were never using that password.

Active Directory's trust rests on a few secrets and a few privileged capabilities. Dominance techniques
each target one of them:

```
   WHAT THE ATTACKER GETS / ABUSES         GIVES THEM                         TECHNIQUE
   ─────────────────────────────────────   ────────────────────────────────  ─────────────────
   the krbtgt account's key            ──▶  forge any TGT = any user, forever  Golden ticket (T1558.001)
   a service account's key             ──▶  forge a TGS for that one service   Silver ticket (T1558.002)
   AD replication extended rights      ──▶  pull any secret incl. krbtgt       DCSync (T1003.006)
   write access to LSASS on a DC       ──▶  a master password for all accounts Skeleton Key (T1556)
   WriteDACL on a protected object     ──▶  self-renewing admin via SDProp     AdminSDHolder (T1098/.007)
   the right to register a DC          ──▶  push arbitrary AD changes, no log   DCShadow (T1207)
   edit rights on a linked GPO         ──▶  code/accounts pushed to every host  GPO abuse (T1484.001)
```

Hold the middle column. The defender's game in this module is the same as in Module 06, raised to the
domain: know the **stores and protocols** these touch (the Kerberos exchange, the AD replication right,
the directory objects `AdminSDHolder` / the domain head / the Configuration partition, SYSVOL), know their
**normal** contents and actors, and catch the use that does not belong.

### The krbtgt key: why it is the master key

Every Kerberos **TGT** (Ticket-Granting Ticket) a DC issues is encrypted and signed with the key of a
special account, **`krbtgt`**. A DC trusts any TGT it can decrypt with that key — it does **not** re-check
that the user still exists, is enabled, or has that password. So anyone who holds the `krbtgt` key can
**mint a valid TGT for any principal, with any group membership, offline**, with no further contact with
the DC until the ticket is *used*. That forged TGT is a **golden ticket** (T1558.001). This is also why
`krbtgt` is the prize of **DCSync**, and why resetting it is special (see *krbtgt double-reset*, below).

A **service account's** key plays the same role one level down: it signs the **service ticket (TGS)** for
that one service. Hold it and you can forge a TGS for that service alone — a **silver ticket** (T1558.002).

### The DC is the only witness

Almost every indicator in this module exists **only on a Domain Controller**, and only if **advanced
audit policy** is enabled. DCSync's 4662, directory changes 5136/5137, the Kerberos 4768/4769 — none of
these appear on a workstation. Two consequences for a SOC:

- **Forward DC security logs.** If your DCs are not shipping Security + Directory-Service telemetry to the
  SIEM, you are blind to the entire domain-dominance category.
- **The forge itself is silent.** A golden/silver ticket is created offline from a stolen key; the DC logs
  nothing at forge time. You detect it only when the ticket is **presented** — and then only by its
  **anomalies** (missing AS-REQ, odd lifetime, RC4 downgrade, nonexistent account). Learn the anomalies.

### The dominance → telemetry map

| Primitive | What to watch | Primary telemetry (DC) | ATT&CK |
|-----------|---------------|------------------------|--------|
| **DCSync** | replication pulled by a **non-DC** principal | **Security 4662** with replication extended-right GUIDs | T1003.006 |
| **Golden ticket** | a TGT that was never issued | **4769 without a preceding 4768**; odd lifetime; RC4 (0x17); nonexistent/mismatched account | T1558.001 |
| **Silver ticket** | service access with no DC ticket request | service logon (**4624** type 3) on a member server with **no 4768/4769** on the DC | T1558.002 |
| **Diamond ticket** | a real TGT with a forged PAC | 4768 present but 4769 group/claims inconsistent with the account | T1558 |
| **Skeleton Key** | LSASS patched on a DC | LSASS access (**Sysmon 10 / 4663**), **4673**, sudden **RC4** where AES is normal, DC driver/service anomalies | T1556 |
| **AdminSDHolder / ACL backdoor** | DACL changes on protected objects | **5136** on `AdminSDHolder` or the domain head (`nTSecurityDescriptor`); **4780**; **4738/4728** | T1098 / T1222 |
| **DCShadow** | a rogue DC registered | **4742** (SPNs `GC/…`, DRS GUID) + **5137** (`nTDSDSA`/server object) + **4929** | T1207 |
| **GPO modification** | a linked policy changed | **5136** on a `groupPolicyContainer`; SYSVOL file writes (`GptTmpl.inf`, `ScheduledTasks.xml`); **4739** | T1484.001 |

> Prerequisite recap. The GUIDs you must recognise for DCSync are the AD **control-access rights**:
> `DS-Replication-Get-Changes` = **`1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`**, `DS-Replication-Get-Changes-
> All` = **`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`**, and `…-In-Filtered-Set` =
> **`89e95b76-444d-4c62-991a-0facbeda640c`**. Kerberos **ticket-encryption types**: `0x12` = AES256,
> `0x11` = AES128, **`0x17` = RC4-HMAC** (the legacy/downgrade type forged tickets historically use),
> `0x18` = RC4-HMAC-EXP. A DC issues AES by default to modern clients; a lone RC4 is a flag.

## Technique walkthroughs

Each walkthrough gives the **concept** (what a real one does and why it works), the **telemetry to read**,
and the **anomaly** that separates it from the benign baseline. No offensive commands are provided; where
a benign baseline exists you can reproduce it safely on your own lab DC (noted as **Baseline**).

### 1. DCSync (T1003.006)

**Concept.** AD lets Domain Controllers replicate directory data (including secrets) to each other via the
**Directory Replication Service (DRS)** protocol. A principal that holds the **replication extended
rights** on the domain head can *ask a DC to replicate account secrets to it* — including the hashes of any
user and of **`krbtgt`** — without ever logging on to the DC or touching NTDS.dit on disk. That is DCSync.
It is the normal path to the `krbtgt` key that enables golden tickets. By default only **Domain
Controllers, Domain/Enterprise Admins** hold these rights; an attacker either compromises such an account
or **grants the right to their own account** (see #7, ACL backdoor).

**Telemetry — Security 4662 on the DC:**

```
EID=4662  "An operation was performed on an object."
  SubjectUserName=jsmith              <-- WHO asked to replicate (a USER, not a DC)
  SubjectDomainName=CORP
  ObjectType={19195a5b-6da0-11d0-afd3-00c04fd930c9}   (domainDNS)
  Properties=  Control Access
     {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}  DS-Replication-Get-Changes
     {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}  DS-Replication-Get-Changes-All
  AccessMask=0x100   (Control Access)
```

**The anomaly.** 4662 carrying those replication GUIDs is **expected between Domain Controllers** — that
is how AD replicates. The signal is the **actor**: a `SubjectUserName` that is **not a DC machine account**
(`DC01$`, `DC02$`…) and is **not a recognised directory-sync service account**, requesting replication.
`jsmith` (a workstation user from the Module-04/13 chain) pulling `Get-Changes-All` is DCSync. Pivot: did
that account legitimately become a Domain Admin? From **where** (4624 on the DC / source IP) was the
request made?

### 2. Golden ticket (T1558.001)

**Concept.** With the `krbtgt` key (from #1), the attacker forges a **TGT** offline for any principal —
commonly a fabricated or privileged user — stamped with Domain Admin / Enterprise Admin group SIDs and an
arbitrary lifetime. Presenting it, they get service tickets for anything. Because the DC trusts any TGT it
can decrypt with the `krbtgt` key, the account named in the ticket **need not exist or be enabled**.

**Telemetry.** There is **nothing at forge time**. The tells appear when the ticket is *used*:

```
# Normal: AS-REQ then TGS-REQ for the same user
EID=4768  Kerberos TGT requested    TargetUserName=alice   TicketEncryptionType=0x12 (AES256)
EID=4769  Kerberos service ticket   TargetUserName=alice   ServiceName=cifs/FS01   0x12

# Golden-ticket tell: a TGS-REQ (4769) with NO preceding AS-REQ (4768) for that user,
# often RC4, often an odd/fabricated account name or a wild lifetime.
EID=4769  Kerberos service ticket requested
  TargetUserName=sqlsvc-admin@CORP.LOCAL     <-- account that does not exist in AD
  ServiceName=cifs/DC01                        TicketEncryptionType=0x17 (RC4)   <-- downgrade
  ClientAddress=10.10.10.21 (WS01)
  # no 4768 for this principal anywhere; TGT "issued" offline
```

**The anomaly.** (a) **4769 with no matching 4768** for the principal (the TGT was never really issued);
(b) **RC4 (0x17)** where your domain issues AES; (c) a **TargetUserName that does not resolve** to a real,
enabled account, or whose group SIDs in the resulting logon are inconsistent with the directory; (d)
historically, absurd **ticket lifetimes** (Mimikatz's default golden ticket was 10 years). Correlate the
4769 `ClientAddress` back to the compromised host.

### 3. Silver ticket (T1558.002)

**Concept.** With a **service account's** key (e.g. a computer account `FS01$`, or a service's hash from
Kerberoasting in Module 13), the attacker forges a **TGS for that one service** offline. They never contact
the DC — they present the forged TGS straight to the target service.

**Telemetry.** The defining tell is an **absence on the DC**: because no AS-REQ and no TGS-REQ occur, the
DC logs **no 4768 and no 4769** for the access. On the **target member server** you still see the service
logon:

```
# On FS01 (the target), NOT on the DC:
EID=4624  Logon   LogonType=3   TargetUserName=Administrator   AuthenticationPackageName=Kerberos
  IpAddress=10.10.10.21
# ...but the DC has NO 4769 for cifs/FS01 by this user around this time.
```

**The anomaly.** A Kerberos **service logon (4624 type 3) on a member server with no corresponding 4769 on
the DC** is the silver-ticket signature — the ticket was forged, so the DC never issued it. This requires
correlating member-server logons against DC ticket issuance; a gap is the detection. (Also: silver tickets
are scoped to one service, so expect narrow, targeted access.)

### 4. Diamond ticket (T1558)

**Concept.** A refinement of the golden ticket that is harder to spot: instead of forging a TGT from
scratch, the attacker requests a **real** TGT (so a legitimate **4768** exists), decrypts it with the
`krbtgt` key, **modifies the PAC** (adding privileged group SIDs), re-encrypts and uses it. The ticket now
has a genuine issuance record.

**Telemetry / anomaly.** A real **4768** is present, so the "missing AS-REQ" tell for golden tickets does
not fire. You fall back to **PAC/authorisation inconsistency**: the groups or privileges effective in the
resulting access (4769 / downstream 4624 / resource access) do not match the account's **actual** directory
membership. This is genuinely hard from logs alone and is where **privileged-group change auditing** (does
this account's Domain Admin membership have a corresponding 4728/5136 add?) and behavioural baselining earn
their keep. Be honest in triage: diamond tickets are a known detection gap; defence leans on protecting the
`krbtgt` key in the first place.

### 5. Skeleton Key (T1556)

**Concept.** Skeleton Key malware (e.g. Mimikatz `misc::skeleton`) **patches LSASS in memory on a Domain
Controller** so that, alongside each account's real password, a single attacker-chosen **master password**
authenticates as *anyone*. It is **in-memory and does not survive reboot**, and it typically **downgrades
affected auth to RC4**.

**Telemetry.** No single clean event — this is a correlation:

- **LSASS access** on a DC by a non-system process (**Sysmon EID 10** `TargetImage=lsass.exe` with
  `GrantedAccess` like `0x1fffff`, or **Security 4663** with a SACL on LSASS).
- **4673** "Sensitive Privilege Use" / unusual debug-privilege use on the DC.
- A fleet-wide shift to **RC4 (0x17)** Kerberos/NTLM where AES is the norm.
- DC **service/driver anomalies** or an unexpected DC reboot (admins sometimes reboot to clear it).

**The anomaly.** *Anything* opening LSASS on a Domain Controller is a near-certain incident (DCs run almost
no software that legitimately reads LSASS memory). Combine with the RC4 downgrade and treat as critical.

### 6. AdminSDHolder / SDProp ACL backdoor (T1098.007 / T1222)

**Concept.** AD protects privileged groups (Domain Admins, Enterprise Admins, etc.) with a mechanism called
**SDProp**: roughly once an hour, the DC copies the DACL of the **`CN=AdminSDHolder,CN=System,DC=…`** object
onto every protected account and sets **`adminCount=1`**. An attacker with write access to `AdminSDHolder`
adds **their own account** with full control to *its* DACL. SDProp then **re-stamps that right onto the
protected accounts for them, automatically, forever** — a self-healing backdoor that survives having the
attacker's direct group membership removed.

**Telemetry — Security 5136 / 4780 on the DC:**

```
EID=5136  "A directory service object was modified."
  ObjectDN=CN=AdminSDHolder,CN=System,DC=corp,DC=local
  AttributeLDAPDisplayName=nTSecurityDescriptor      <-- the ACL itself
  SubjectUserName=jsmith
  OperationType=Value Added

EID=4780  "The ACL was set on accounts which are members of administrator groups."
  (fires when SDProp propagates — expected hourly, but content should be stable)
```

**The anomaly.** **5136 modifying `nTSecurityDescriptor` on the `AdminSDHolder` object** is rare and
high-value — baseline who legitimately changes it (almost no one). Watch, too, for accounts that suddenly
gain **`adminCount=1`** (5136 / 4738) without a corresponding, approved privileged-group membership change.
4780 itself is expected (SDProp runs hourly); the signal is a **change in what it propagates**.

### 7. ACL backdoor: granting DCSync rights (T1222 / enables T1003.006)

**Concept.** Rather than hold a Domain Admin, the attacker modifies the **DACL of the domain head** object
to grant *their own* account the two replication extended rights (#1) — a quiet, durable path to DCSync and
thus to the `krbtgt` key, with no visible group membership.

**Telemetry — Security 5136 on the DC:**

```
EID=5136  "A directory service object was modified."
  ObjectDN=DC=corp,DC=local                           <-- the domain head
  AttributeLDAPDisplayName=nTSecurityDescriptor
  AttributeValue=  O:...G:...D:(OA;;CR;1131f6aa-...;;S-1-5-21-...-1114)   <-- grants Get-Changes to jsmith
  SubjectUserName=jsmith
```

**The anomaly.** A **DACL modification on the domain head (or a DC object) that adds a control-access
right whose GUID is one of the replication GUIDs**, granted to a non-DC/non-admin SID, is an explicit
grant of DCSync capability. This is a prime hunt: parse the SDDL in the 5136 `AttributeValue` for the
replication GUIDs. Requires **Audit Directory Service Changes** enabled with a SACL on the domain NC head.

### 8. DCShadow (T1207)

**Concept.** DCShadow (Mimikatz `lsadump::dcshadow`) makes a non-DC machine **temporarily register itself
as a Domain Controller** — creating the directory objects a DC needs (a server object and an **`nTDSDSA`**
object in the Configuration partition, plus the DRS **SPNs** on a computer object) — then **pushes
arbitrary replicated changes** (e.g. adding a SID to a group, setting `sIDHistory`) that other DCs accept
as legitimate replication. Because the change arrives as *replication*, it largely **bypasses normal
directory-change auditing** on the receiving DCs — hence its appeal and the need to watch for the
*registration* rather than the change.

**Telemetry.** Catch the **rogue DC registration**, not the pushed change:

```
EID=4742  "A computer account was changed."
  TargetUserName=WS01$
  ServicePrincipalNames=  GC/WS01.corp.local/...   E3514235-4B06-11D1-AB04-00C04FC2DCD2/...  <-- DRS/GC SPNs on a non-DC

EID=5137  "A directory service object was created."
  ObjectDN=CN=NTDS Settings,CN=WS01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,...
  ObjectClass=nTDSDSA                                 <-- a new DC "brain" object

EID=4929  "An Active Directory replica source naming context was removed."  (teardown of the rogue DC)
```

**The anomaly.** **DRS/GC SPNs appearing on a computer that is not a Domain Controller** (4742), and the
**creation of an `nTDSDSA`/server object in the Configuration partition** for a non-DC (5137), are both
near-zero-false-positive outside of a genuine `dcpromo`. A legitimate new DC is a planned, change-ticketed
event; a surprise one is DCShadow.

### 9. GPO modification (T1484.001)

**Concept.** A Group Policy Object linked at the domain or an OU is applied to every computer/user in
scope. An attacker with edit rights on such a GPO can push an **immediate scheduled task**, a **startup
script**, a **new local administrator**, or a **restricted-group** change to many hosts at once — both a
mass-deployment and a persistence mechanism. A GPO has two halves: an AD object (`groupPolicyContainer`)
and files in **SYSVOL**.

**Telemetry.** Watch both halves:

```
EID=5136  object modified   ObjectClass=groupPolicyContainer
  AttributeLDAPDisplayName=versionNumber | gPCMachineExtensionNames    SubjectUserName=jsmith
# SYSVOL file writes (file auditing / EDR):
  \\corp.local\SYSVOL\corp.local\Policies\{GUID}\Machine\...\ScheduledTasks\ScheduledTasks.xml
  \\...\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf          (Restricted Groups / rights)
EID=4739  "Domain Policy was changed."
```

**The anomaly.** A GPO edit (5136 / SYSVOL write) by an account that is **not** a delegated GPO admin, or a
change to a **high-scope** GPO (Default Domain Policy) adding a scheduled task / startup script / group
membership, is persistence. Baseline who edits GPOs and how often; diff SYSVOL policy files.

## Tools reference

These are **reading / telemetry / hygiene** tools — SOC and AD-admin tools, not attack tools.

| Tool | Role | Key flags / fields | One-line example |
|------|------|--------------------|------------------|
| **Get-WinEvent** | query DC Security / Directory-Service channels | `-FilterHashtable @{LogName='Security';Id=4662}` | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4662} \| ? Message -match '1131f6aa'` |
| **`auditpol.exe`** | verify advanced audit subcategories are on | `/get /category:*`, `/set /subcategory:"Directory Service Access"` | `auditpol /get /category:"DS Access"` |
| **`repadmin`** | read legitimate replication (baseline) | `/showrepl`, `/showchanges` | `repadmin /showrepl` |
| **`Get-ADObject` / `Get-ACL`** (RSAT) | read object DACLs (AdminSDHolder, domain head) | `-SearchBase`, `nTSecurityDescriptor` | `(Get-ACL 'AD:\CN=AdminSDHolder,CN=System,DC=corp,DC=local').Access` |
| **`Get-ADUser -Filter {adminCount -eq 1}`** | list protected / privileged accounts | `-Properties adminCount` | `Get-ADUser -Filter {adminCount -eq 1} -Properties adminCount` |
| **`klist`** | inspect cached Kerberos tickets (enc type, lifetime) | `klist`, `klist tgt` | `klist` (look for RC4 / abnormal lifetimes) |
| **Sysmon** v15.15 | LSASS-access telemetry on DCs (Skeleton Key) | EID **10** (ProcessAccess), `TargetImage`, `GrantedAccess` | `Sysmon64.exe -accepteula -i .\sysmon\sysmon-dc.xml` |
| **Microsoft `Reset-KrbtgtKeyInteractive.ps1`** | krbtgt double-reset hygiene (official script) | reset, wait a replication cycle, reset again | run on a DC during maintenance (see Detection & mitigation) |
| Course script | read-only AD-persistence hunter | see `lab/scripts/Hunt-ADPersistence.ps1` | `.\scripts\Hunt-ADPersistence.ps1 -Path .\samples\` |

## Common pitfalls

- **Alerting on 4662 with the replication GUIDs, full stop.** DC-to-DC replication produces exactly that
  event constantly. The signal is the **actor** (a non-DC, non-sync account), not the GUID. Allowlist DC
  machine accounts and known sync services first, or you drown.
- **Expecting the forge to be logged.** Golden/silver/diamond tickets are made **offline**; the DC logs
  nothing at creation. If you wait for a "ticket forged" event you will wait forever — hunt the **usage
  anomalies** instead.
- **Trusting account enabled/disabled state.** A golden ticket authenticates an account that may be
  **disabled or nonexistent**. "That account is disabled, so it can't be them" is wrong when a forged TGT
  is in play.
- **Only resetting krbtgt once.** The `krbtgt` account keeps its **current and previous** key (N and N-1);
  a single reset leaves tickets signed with the old key valid until the *second* reset. One reset does not
  invalidate a golden ticket — see below.
- **Not logging the DCs / wrong audit policy.** 4662 needs **Audit Directory Service Access**; 5136/5137
  need **Audit Directory Service Changes** **and a SACL** on the objects; 4768/4769 need the Kerberos audit
  subcategories. A DC without advanced audit policy is silent on this whole module.
- **Reading group membership instead of effective access.** Diamond tickets and sIDHistory abuse grant
  privilege **inside the ticket/PAC**, not via a visible group add. Check what access actually occurred,
  not only the `memberOf` list.
- **Treating 4780 / SDProp as the alert.** SDProp runs hourly and 4780 is expected; alert on a **change to
  what it propagates** (a new ACE on `AdminSDHolder`), not on the propagation itself.
- **Ignoring SYSVOL.** Half of a GPO lives in files, not the directory. A `groupPolicyContainer` 5136 with
  no matching SYSVOL file diff — or SYSVOL changes with no 5136 — each tell only half the story.

## Detection and mitigation

### DCSync detection via 4662 + replication GUIDs

The backbone DCSync rule, in words: **a 4662 whose `Properties` contain a replication extended-right GUID,
where the `SubjectUserName` is not a Domain Controller machine account or an approved directory-sync
service account.**

```
R1  DCSync  (T1003.006)
    Security EID 4662
    AND Properties/AccessMask indicates Control Access
    AND Properties contains any of:
        1131f6aa-9c07-11d1-f79f-00c04fc2dcd2   (DS-Replication-Get-Changes)
        1131f6ad-9c07-11d1-f79f-00c04fc2dcd2   (DS-Replication-Get-Changes-All)
        89e95b76-444d-4c62-991a-0facbeda640c   (…-In-Filtered-Set)
    AND SubjectUserName NOT in {DC machine accounts: *$ that are DCs} 
    AND SubjectUserName NOT in {approved sync service accounts (Azure AD Connect, etc.)}
    FP: DC-to-DC replication, directory-sync/IdM products. Allowlist by SID, not by name.
```

Enrich every hit: is that principal *supposed* to be a Domain Admin? from which host (correlate DC 4624 /
`ClientAddress`)? Pair with **R5** — was the right **granted** to them recently via a domain-head ACL edit?

### Ticket-forgery anomalies (golden / silver / diamond)

```
R2  Golden ticket  (T1558.001)
    Security 4769 (TGS requested) with NO preceding 4768 (AS-REQ) for the same TargetUserName/day
    OR 4768/4769 TicketEncryptionType = 0x17 (RC4) where the domain baseline is AES (0x12/0x11)
    OR TargetUserName does not resolve to a real/enabled account
    OR ticket lifetime far exceeds domain policy (legacy forgers used years)
    FP: legacy apps / trusts that still negotiate RC4 — baseline them, then alert on the rest.

R3  Silver ticket  (T1558.002)
    Member-server 4624 LogonType=3 AuthPackage=Kerberos to a service
    with NO corresponding 4769 on the DC for that user+service around that time
    FP: clock skew / log-collection gaps — require a real correlation window; investigate gaps.

R4  Diamond ticket / PAC abuse  (T1558)
    4768 present but effective privilege (group SIDs in downstream access) inconsistent with the
    account's actual directory membership (no 4728/5136 group-add explains it)
    FP: legitimate recent membership changes — reconcile against change records. (Known hard case.)
```

### ACL / AdminSDHolder / directory-change detections

```
R5  Replication-right grant  (enables T1003.006)
    Security 5136 on ObjectDN = domain head (or a DC object)
    AND AttributeLDAPDisplayName = nTSecurityDescriptor
    AND the new SDDL/ACE contains a replication GUID (1131f6aa / 1131f6ad)
        granted to a non-DC/non-admin SID
    FP: legitimate delegation changes — should be rare, change-ticketed; verify.

R6  AdminSDHolder backdoor  (T1098.007)
    Security 5136 on ObjectDN = CN=AdminSDHolder,CN=System,DC=...
    AND AttributeLDAPDisplayName = nTSecurityDescriptor
    OR an account newly gains adminCount=1 (5136/4738) with no approved privileged-group add
    FP: approved delegation work — baseline the (tiny) set of legitimate AdminSDHolder editors.

R7  Rogue DC / DCShadow  (T1207)
    Security 4742 adding SPNs matching GC/ or E3514235-4B06-11D1-AB04-00C04FC2DCD2 to a NON-DC computer
    OR Security 5137 creating an nTDSDSA / server object in CN=Configuration for a non-DC
    OR 4928/4929 replica-context add/remove not tied to a planned DC promotion
    FP: a genuine, planned dcpromo — reconcile against change management; otherwise treat as critical.

R8  GPO modification  (T1484.001)
    Security 5136 ObjectClass=groupPolicyContainer (versionNumber / gPCMachineExtensionNames)
    OR SYSVOL write to ScheduledTasks.xml / GptTmpl.inf / startup scripts under \Policies\{GUID}\
    by an account that is not a delegated GPO administrator, or on a high-scope GPO
    FP: routine GPO admin — baseline editors and cadence; focus on new editors + high-scope GPOs.

R9  Skeleton Key  (T1556)
    Sysmon EID 10 (or 4663 via SACL) TargetImage=lsass.exe on a DC by a non-system process
    (optionally correlated with a fleet shift to RC4 and 4673)
    FP: approved EDR/AV/debugging on the DC — allowlist those images; everything else is critical.
```

Triage flow for any hit: **(a)** is the **actor** a legitimate one for this action (DC account? delegated
admin? approved service)?; **(b)** is it **new** vs. a known baseline (replication partners, GPO editors,
AdminSDHolder ACL)?; **(c)** read the **detail** — the GUID in the 4662/5136 SDDL, the ticket's enc type
and principal, the SPNs in the 4742 — not just the event ID; **(d)** correlate across the **chain**: a
domain-head ACL grant (R5) → a DCSync (R1) → a golden ticket (R2) is one story; **(e)** verdict + which
control would have blocked or surfaced it.

### krbtgt double-reset hygiene

Because the `krbtgt` account retains its **current and previous** password, a single reset does **not**
invalidate golden tickets forged from the old key — tickets signed with password N-1 still validate. The
correct response (e.g. after a suspected `krbtgt` compromise) is a **double reset**:

1. Reset `krbtgt` once.
2. **Wait for at least one full AD replication cycle** across all DCs (so every DC has the new key as
   "current" and the old key becomes "previous").
3. **Reset `krbtgt` a second time.** Now both the stolen key and the first-reset key are out of the N/N-1
   window, and every golden ticket forged from the stolen key is dead.

Use Microsoft's official **`Reset-KrbtgtKeyInteractive.ps1`** and do it during a maintenance window;
resetting too fast (before replication) can break Kerberos. Treat this as a **scheduled hygiene** item too,
not only an incident response — on a long cadence it limits the useful lifetime of any undiscovered
golden ticket.

### Tiered administration and least privilege

Most of this module is only reachable by an account that is **Tier 0** (controls AD/DCs). The strategic
control is to stop Tier-0 credentials from ever being exposed on lower tiers where Modules 04/05/13 steal
them:

- **Tiered admin model.** Tier 0 = DCs, AD, PKI; Tier 1 = servers; Tier 2 = workstations. Administrative
  accounts of one tier **never log on to** a lower tier (so a workstation compromise can never harvest a
  Domain Admin ticket). Enforce with logon-restriction GPOs and separate admin accounts.
- **Protected Users** group + **PAWs** (Privileged Access Workstations): members cannot use RC4/NTLM/
  delegation and their credentials are not cached — this directly blunts ticket forgery and theft.
- **Least privilege on the directory:** no standing Domain Admins where possible (JIT/PIM); tightly audited
  delegation; a **SACL** on `AdminSDHolder`, the domain head, and the Configuration partition so R5–R7 can
  even fire.
- **Protect the DCs:** restrict and alert on **any** LSASS access on a DC (R9); minimise software on DCs;
  forward DC Security + Directory-Service logs to the SIEM (without this, the whole module is invisible).
- **Audit policy baseline:** enable *Directory Service Access* (4662), *Directory Service Changes* (5136/
  5137/5141), the Kerberos subcategories (4768/4769/4771), *Logon* (4624), *Sensitive Privilege Use*
  (4673). `lab/audit/advanced-audit-policy.md` lists the exact subcategories and SACLs.

### MITRE ATT&CK mapping

- **T1003.006 OS Credential Dumping: DCSync** — the 4662 replication-GUID detection (R1).
- **T1558 Steal or Forge Kerberos Tickets** — **.001 Golden Ticket** (R2), **.002 Silver Ticket** (R3);
  diamond tickets map to the parent T1558 (R4).
- **T1556 Modify Authentication Process** — Skeleton Key (R9).
- **T1098 Account Manipulation** (**.007** relates to privileged-group/ACL abuse) and **T1222 File/Directory
  Permissions Modification** (directory DACLs) — AdminSDHolder and ACL backdoors (R5, R6).
- **T1207 Rogue Domain Controller** — DCShadow (R7).
- **T1484.001 Domain Policy Modification: Group Policy Modification** — GPO abuse (R8).
- Related: **T1550.003** Pass-the-Ticket (how a forged ticket is *used* — Module 13), **T1134.005** SID-
  History injection (often the payload of DCShadow/golden tickets).

## Key takeaways

- **Lateral movement uses credentials; dominance forges the proofs of identity themselves.** Once the
  attacker holds the **`krbtgt` key** (via DCSync) or a service key, resetting user passwords does nothing.
- **The DC is the only witness, and the forge is silent.** These indicators exist only on Domain
  Controllers with **advanced audit policy** on, and forged tickets are made offline — you detect them by
  **downstream anomalies** (missing 4768, RC4 downgrade, nonexistent principal, ticket/DC gaps).
- **DCSync's signature is 4662 + the replication GUIDs from a non-DC actor** — not the GUIDs themselves,
  which DC-to-DC replication produces constantly. Allowlist DC and sync accounts by **SID**.
- **ACL and directory backdoors (AdminSDHolder, domain-head DACL, DCShadow) show up in 5136/5137/4742/
  4780** — read the **SDDL and SPNs**, and baseline the tiny set of legitimate actors.
- **Mitigation is structural:** **krbtgt double-reset** (never a single reset), a **tiered admin model** +
  Protected Users/PAWs so Tier-0 keys are never exposed below, least-privilege delegation with SACLs, and
  forwarding DC telemetry so any of this can be seen at all.

## Further reading

- MITRE ATT&CK: [T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/),
  [T1558 Steal or Forge Kerberos Tickets](https://attack.mitre.org/techniques/T1558/),
  [T1558.001 Golden Ticket](https://attack.mitre.org/techniques/T1558/001/),
  [T1558.002 Silver Ticket](https://attack.mitre.org/techniques/T1558/002/),
  [T1207 Rogue Domain Controller](https://attack.mitre.org/techniques/T1207/),
  [T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/),
  [T1556 Modify Authentication Process](https://attack.mitre.org/techniques/T1556/).
- Microsoft Learn: *4662*, *4768*, *4769*, *4624*, *4742*, *5136*, *5137*, *4780*, *4673* security-event
  references; *Advanced security audit policy* (DS Access, DS Changes, Kerberos subcategories);
  *AdminSDHolder, protected accounts and groups, and the SDProp process*; *Protected Users security group*;
  *Securing privileged access / the tiered administration model*.
- Microsoft: *AD Forest Recovery — Resetting the krbtgt password* and the official
  **`Reset-KrbtgtKeyInteractive.ps1`** guidance (why two resets and one replication cycle are required).
- Microsoft Open Specifications: **[MS-DRSR]** Directory Replication Service (the protocol DCSync and
  DCShadow abuse); **[MS-KILE]** Kerberos (ticket structure, PAC, encryption types).
- The AD control-access-right GUIDs are documented in **[MS-ADTS]** / the AD schema (Extended-Rights
  container); `DS-Replication-Get-Changes`, `-All`, `-In-Filtered-Set`.
- Vulnerable-by-design practice domains for a learner-owned lab: **GOAD** (Game of Active Directory) and
  **DetectionLab** — both freely licensed, run on hardware you own.
