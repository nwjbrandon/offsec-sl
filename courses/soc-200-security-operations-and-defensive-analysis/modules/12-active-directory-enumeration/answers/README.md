# Answers: Active Directory Enumeration (detection)

Course: SOC-200, Module 12. Worked solutions for `lab/README.md`. References are to the two files in
`lab/samples/` (`security-ad-enum.log`, `ldap-client.log`). Track A (VM) answers match what
`Invoke-BenignADEnum.ps1` generates; the reasoning is identical, only the account/host names change. Do
the lab before reading this. `python3 -I lab/scripts/hunt.py --samples lab/samples` reproduces the
machine-checkable parts.

---

## Exercise 1 — Verify your visibility

| Channel | Source that reveals it | Blind if that source is off |
|---------|------------------------|------------------------------|
| LDAP to DC | **Security 4662** (DS object access) — needs *Audit Directory Service Access* **and a SACL**; corroborate with **1644** / LDAP-Client ETW | all directory reads (T1087.002/T1069.002/T1018/T1482) on the DC side |
| SAMR / LSA | **Security 5145** on `IPC$` `\samr` / `\lsarpc` (+ **4624** type 3) | remote account/group enumeration (T1087/T1069) |
| SrvSvc sessions | **Security 5145** on `IPC$` `\srvsvc` (+ 4624 type 3) | "where are admins logged on" session sweep (T1033/T1049) |
| Local discovery | **4688 / Sysmon 1** (`net`, `nltest`, `dsquery`, `setspn`, cmdline) | the discovery binaries and their arguments |
| Honey object | **Security 4662/4661** on the SACL'd decoy | the single highest-fidelity tripwire (R2) |

Key point: 4662 produces **nothing without a SACL** — enabling the audit policy alone leaves you blind,
which is exactly why honey objects (SACL'd decoys) are the backbone. Track A: confirm with
`auditpol /get /subcategory:"Directory Service Access"`.

## Exercise 2 — Rate and breadth: the LDAP burst

**Recon source: WS01 (10.10.10.21), `CORP\jsmith`.** In `ldap-client.log` (and 4662 in `security-ad-enum.log`):

- `(&(objectCategory=person)(objectClass=user))` subtree → **640** entries @ 10:30:03, greedy attribute set
  (`memberOf;adminCount;description;servicePrincipalName;userAccountControl;…`).
- `(objectClass=group)` → **210** @ 10:30:18; `(objectClass=computer)` → **128** @ 10:30:36.
- All within ~90 s from a single workstation; DC **1644** flags the user search as expensive (Visited=11234,
  Index=none).

**Benign baseline excluded:** `svc_adsync` from **ADSYNC01 (10.10.10.15)** @ 10:00:02 makes the *same* broad
`(objectClass=user)` read returning 640 objects. It is **not** the attacker — note the reasoning: it is
excluded because it is an **allowlisted account on its expected source host running on schedule
(Azure AD Connect)**, *not* because it read fewer objects (it read the same number). Breadth alone does not
distinguish them; **source + account + regularity** does. `hunt.py` R1 marks WS01 as `** RECON BURST **` and
ADSYNC01 as `ALLOWLISTED`.

## Exercise 3 — The honey-object tripwire

**4662 @ 10:31:12** on `ObjectName=CN=svc_backup_decoy,OU=ServiceAccounts,DC=corp,DC=local`,
`SubjectUserName=jsmith`, `ClientIP=10.10.10.21` (and the decoy also appears in the SPN-scan results in
`ldap-client.log` @ 10:31:54). The account `svc_backup_decoy` is a honeytoken: disabled, logged on nowhere,
used by nothing, SACL'd for read auditing. There is therefore **no legitimate reason to read it**, so a
single 4662 referencing it is reconnaissance by construction — no rate/breadth math required. This is rule
**R2**, the highest-fidelity detection in the module. Control: *Audit Directory Service Access* **+ the
SACL** placed by `Set-HoneyObject.ps1`. Verdict: escalate immediately; the reading source (WS01/jsmith) is
the recon host.

## Exercise 4 — The SAMR / session fan-out

One source, **WS01 (10.10.10.21)**, fans out across member hosts in ~10 s (each access preceded by a
**4624 type 3** network logon as `jsmith`):

| Pipe | Hosts touched | Meaning | T-ID |
|------|---------------|---------|------|
| `\samr` | FS01 (10:31:41), SQL01 (10:31:45) | SAM account / local-group enumeration | T1087 / T1069 |
| `\lsarpc` | SQL01 (10:31:47) | LSA policy / SID→name lookups | T1087 |
| `\srvsvc` | FS01 (10:31:42), SQL01 (10:31:46), WS02 (10:31:51) | `NetSessionEnum` — *where are users/admins logged on* | T1033 / T1049 / T1135 |

`\samr`/`\lsarpc`/`\srvsvc` access is **rare from a workstation** — these pipes are normally driven by DCs
and a few management products. The **one-source → many-targets** shape (Module 09 fan-out, now aimed at the
enumeration pipes) is the signal. The benign `\srvsvc` on FS01 by **`svc_sccm` from 10.10.10.60** @ 09:15 is
**excluded** (allowlisted management source, single host). `hunt.py` R3/R4 lists each pipe with its targets;
the SCCM source is tagged allowlisted.

## Exercise 5 — SPN scan vs. Kerberoast

- (a) Filter `(&(objectClass=user)(servicePrincipalName=*))` @ 10:31:54 (`ldap-client.log`; DC 1644 same
  timestamp), also `setspn -Q */*` in **4688** @ 10:31:55 on WS01. Returned svc_sql, svc_web,
  **svc_backup_decoy (honey)**, MSOL_…
- (b) **T1046** — Network Service Discovery performed through the directory (find service accounts without a
  port scan).
- (c) It produces **no 4769** because SPN *scanning* is an **LDAP read** of the `servicePrincipalName`
  attribute — no Kerberos ticket is requested. A **4769** (service-ticket request, especially with RC4/
  `0x17`) appears only when the attacker *proceeds to Kerberoast* those accounts (requesting the tickets to
  crack offline), which is Module 13/14 territory. Don't wait for 4769 to catch the recon.
- The honey account appearing in the results is itself the tripwire (links to Ex. 3).

## Exercise 6 — Join the recon to its process

All of it traces to one process. In `security-ad-enum.log`, `dsquery`, `net`, `setspn` and `nltest` each
show `ParentProcessName=powershell.exe ParentProcessId=0x1b84(7044)`, and the LDAP-Client ETW records carry
`ProcessId=7044 Image=powershell.exe`. **PID 7044** is the High-integrity foothold shell from Modules
04/05/06 (Office → PowerShell → fodhelper UAC bypass). Because the recon originates from a **known foothold
process on a user workstation**, not from a sanctioned admin or the sync server, it is an **incident** — the
same `ProcessGuid`/parent-walk discipline from Module 04 that tied persistence to delivery now ties recon to
the foothold.

## Exercise 7 — Capstone timeline

| UTC | Channel | T-ID | What was asked | Source | Evidence |
|-----|---------|------|----------------|--------|----------|
| 10:30:03 | LDAP | T1087.002 | all users (640), greedy attrs | WS01/jsmith | LDAP-Client + 4662 10:30:04; 1644 |
| 10:30:18 | LDAP | T1069.002 | all groups (210) + members | WS01/jsmith | LDAP-Client; 4662 10:30:19 |
| 10:30:36 | LDAP | T1018 | all computers (128) | WS01/jsmith | LDAP-Client; 4662 10:30:37 |
| 10:30:58 | LDAP | T1482 | trustedDomain objects | WS01/jsmith | 4662 10:30:58; nltest @ 10:32:20 |
| 10:31:12 | LDAP (honey) | — / tripwire | read of `svc_backup_decoy` | WS01/jsmith | **4662 honey** (rule R2) |
| 10:31:41–47 | SAMR/LSA | T1087 / T1069 | `\samr`,`\lsarpc` on FS01/SQL01 | WS01/jsmith | 5145 + 4624/3 |
| 10:31:41–51 | SrvSvc | T1033 / T1049 | `\srvsvc` sessions on FS01/SQL01/WS02 | WS01/jsmith | 5145 + 4624/3 |
| 10:31:54 | LDAP | T1046 | `servicePrincipalName=*` SPN scan | WS01/jsmith | LDAP-Client/1644; setspn 4688 |

**Distinct techniques:** **seven** families — T1087(.002), T1069(.002), T1018, T1482, T1046, T1033, T1049
(plus T1135 via `net view`/share enum on Track A) — all from one source.

**SharpHound-shaped? Yes.** The composite rule **R6** is satisfied: an **LDAP burst** (R1) **and** a
`\samr`/`\srvsvc` **fan-out to multiple hosts** (R3/R4) **and** a **honey-object read** (R2), all from
**one source (WS01) within ~2 minutes**. No single event says "SharpHound"; the co-occurrence does. Any one
row has a benign look-alike (the sync account's broad LDAP read; SCCM's session query) — the *combination
from one workstation foothold* does not.

**Single most effective control.** For **detection**: **honeytokens + Directory Service Access auditing** —
the decoy read (R2) caught this with zero false positives and no tuning, and it is cheap to deploy. For
**prevention/denial**: **tiered administration + `RestrictRemoteSAM` + Net Cease** — keep Domain Admins off
workstations (so the session-enum question has a boring answer) and deny ordinary users the `\samr`/
`\srvsvc` channels, which removes the technique-2/3 fan-out that actually drives the next step
(lateral movement, Module 13). A defensible answer names one of these with reasoning; the strongest answer
pairs the honeytoken (detect) with tiered admin (deny).

---

## Self-check quiz

1. In one sentence, why is AD reconnaissance detectable at all, and what is the "artifact"?
2. Why can't you alert on "an LDAP query happened" or "4662 fired"? What three properties turn directory
   traffic into a signal?
3. Which event, and which precondition beyond enabling the audit policy, is required to see an LDAP read of
   an object on the DC?
4. A workstation opens the `\samr` and `\srvsvc` named pipes on five servers in ten seconds. Which event
   records it, what does each pipe mean, and which ATT&CK techniques apply?
5. What is a honey object, and why is a single read of one higher-fidelity than any rate-based LDAP rule?
6. Does SPN scanning produce a 4769 Kerberos event? Explain, and say what *does*.
7. The Azure AD Connect account makes the same broad `(objectClass=user)` read as the attacker. How do you
   tell them apart without looking at object counts?
8. Name the two vantage points for AD-enumeration telemetry and the primary event at each.
9. What is the "SharpHound shape," i.e. the composite that confirms graph collection with high confidence?
10. Map to ATT&CK: domain user enumeration, domain group enumeration, domain trust discovery, SPN scanning.

### Quiz answers

1. Active Directory only answers questions **asked over the wire**, and the DC and member hosts **log the
   asking** — the read (4662 / 5145 / LDAP search record) is the artifact, mirroring the *write* hunted in
   Module 06.
2. Because the domain is full of legitimate directory traffic (logons, GPO processing, sync accounts), so
   presence is baseline. The signal is **rate** (hundreds of reads in minutes), **breadth** (indiscriminate —
   all users/groups/SPNs; many hosts), and **source** (which account/process/host, vs. an allowlisted sync/
   management identity).
3. **Security 4662**, and the object must carry a **SACL** (*Audit Directory Service Access* alone emits
   nothing without one) — hence honey objects.
4. **Security 5145** on `IPC$`. `\samr` = SAM account/group enumeration (T1087/T1069); `\lsarpc` = LSA/SID
   lookups (T1087); `\srvsvc` = `NetSessionEnum`/`NetShareEnum` — session/share enumeration (T1033/T1049/
   T1135). The one-source→many-hosts fan-out is the signal.
5. A **decoy object** (disabled account used nowhere, often with `adminCount` and a SPN) that is SACL'd for
   read auditing. It has **no legitimate reads**, so a single 4662 referencing it is recon by construction —
   zero false positives, no rate math, no tuning.
6. **No.** SPN *scanning* is an **LDAP read** of `servicePrincipalName` (4662/1644, `setspn` in 4688). A
   **4769** service-ticket request (esp. RC4/`0x17`) appears only when the attacker *Kerberoasts* — requests
   those tickets to crack offline (Module 13/14).
7. By **source + account + regularity**: the sync read comes from the **allowlisted service account on its
   expected sync server, on schedule**; the attacker's identical-breadth read comes from a **user
   workstation** via a foothold process. Counts are the same; provenance differs.
8. The **domain controller** — primary event **4662** (LDAP/DS object access, needs SACL); and the **member
   host** being enumerated — primary event **5145** (`\samr`/`\srvsvc`/`\lsarpc` named-pipe access), preceded
   by 4624 type 3.
9. One source, within ~2 minutes: an **LDAP read burst** across user/group/computer/trust classes **plus** a
   **`\samr`/`\srvsvc` fan-out to many hosts** **plus** a **honey-object read**. No single event names
   SharpHound; the co-occurrence does (rule R6).
10. Domain users → **T1087.002**; domain groups → **T1069.002**; domain trusts → **T1482**; SPN scanning →
    **T1046** (service discovery via the directory).
