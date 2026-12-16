# Lab: Active Directory Enumeration (detection)

Course: SOC-200, Module 12 · Level 200 (defensive / OSDA).

This lab is **build-then-detect**. You generate **benign, authorised** directory reconnaissance and then
hunt it, exactly as a SOC analyst hunts the real thing. There are **two tracks**; do either or both:

- **Track A — your own AD lab VM.** On a domain **you own** (a one-DC lab, or the freely licensed
  vulnerable-by-design **GOAD** build), enable Directory Service Access auditing, deploy the honey object
  with `lab/sacl/Set-HoneyObject.ps1`, then run `lab/scripts/Invoke-BenignADEnum.ps1` — which issues only
  **built-in, read-only** queries (`Get-AD*`, `net`, `setspn`, `nltest`, `Get-SmbSession`). Then detect the
  telemetry it produced on the DC (4662) and the member hosts (5145). Learners who want to see the *true*
  SharpHound shape may run the community **SharpHound/BloodHound CE** collector **only against their own
  GOAD lab** as a telemetry-generation step — this course ships no collector.
- **Track B — synthetic logs, no domain.** Work entirely from the small sample logs in `lab/samples/`
  (hand-generated for this course; not a capture from any real system). This track needs only a text editor
  and Python 3. The data tells **one story**: the WS01 foothold from Modules 04/05/06 now enumerating
  CORP.LOCAL, with benign baseline directory traffic mixed in to be told apart.

> Legal/ethical scope. **Enumerate only a domain you own.** Every Track-A command is read-only and built-in;
> nothing is weaponised and no collector is shipped. The synthetic logs use RFC 5737 / RFC 5737-style
> private lab IPs and invented names. Never run enumeration against a domain you do not control.
>
> Honesty about gaps. **Active Directory cannot run in a single container** — Track A needs a real DC VM.
> Two signals exist *only* on a real DC: **4662** (needs *Audit Directory Service Access* **and** a SACL,
> which is why the honey object matters) and **1644** expensive-search logging. Track B's samples reproduce
> both so you can still build and test the detections without a domain.

## Goal

Prove you can: name the telemetry for each enumeration channel (LDAP→4662, SAMR/session→5145, discovery
binaries→4688); tell **recon** from the benign directory baseline by **rate × breadth × source** rather than
presence; recognise the **honey-object tripwire** as highest-fidelity; spot the **one-source→many-hosts
fan-out** of SAMR/session enumeration; and assemble the composite **SharpHound shape** and tie it back to
the Module-04/06 foothold.

## Requirements

- **Track A:** a lab you own — **Windows Server 2019/2022** DC + a **Windows 10/11** client (and 1–2 extra
  member hosts to enumerate), or **GOAD**. RSAT **ActiveDirectory** PowerShell module. Optional **Sysmon
  v15.15** (Module 02 config) for process/network corroboration. Local admin on the client; rights to set a
  SACL on the DC.
- **Track B:** any OS with a text editor and **Python 3.8+** (developed on 3.12). No domain, no network.
- A copy of the **MITRE ATT&CK Enterprise matrix** (<https://attack.mitre.org/>, v16) open to look up IDs.

## Provided files

```
lab/
  README.md                       (this file)
  triage-worksheet.md             your deliverable — fill it in as you go
  sacl/
    Set-HoneyObject.ps1           Track A: create a decoy account + audit SACL (honeytoken, rule R2)
  scripts/
    Invoke-BenignADEnum.ps1       Track A: READ-ONLY built-in enumeration (the benign generator)
    hunt.py                       Track B: parse the samples; score rate/breadth/fan-out + honey tripwire
  samples/
    security-ad-enum.log          Track B: synthetic Security log — 4662 (DC), 4624/5145 (hosts), 4688
    ldap-client.log               Track B: synthetic LDAP-Client ETW + DC 1644 (the raw search filters)
```

## Setup

**Track A (VM):**

```powershell
# On the DC (elevated): enable directory-service access auditing
auditpol /set /subcategory:"Directory Service Access" /success:enable
# On member hosts: detailed file share + process-creation-with-cmdline auditing (GPO or local policy)
auditpol /set /subcategory:"Detailed File Share" /success:enable
auditpol /set /subcategory:"Process Creation" /success:enable
# Deploy the honey object (creates a DISABLED decoy + SACL):
.\sacl\Set-HoneyObject.ps1 -CreateAccount -OUPath "OU=ServiceAccounts,DC=corp,DC=local"
# From the client, generate benign recon telemetry against hosts you own:
.\scripts\Invoke-BenignADEnum.ps1 -TargetHosts FS01,SQL01,WS02
# Then hunt on the DC (4662 by ClientIP) and each target (5145 on \samr/\srvsvc).
```

**Track B (logs):**

```bash
# open the two files in lab/samples/ in a pager, then run the triage helper:
python3 -I scripts/hunt.py --samples samples
```

## Environment the data describes

```
   CORP.LOCAL                         targets (member hosts)
   DC01  10.10.10.10  ◀── LDAP 389 ── WS01 10.10.10.21 (CORP\jsmith, COMPROMISED)
     │  4662 on SACL'd objects          │  foothold PID 7044 (Office→PS→fodhelper, Mods 04/05/06)
     │  honey: svc_backup_decoy         ├── \samr/\srvsvc 445 ─▶ FS01 10.10.10.30
     │                                  ├────────────────────▶ SQL01 10.10.10.40
   ADSYNC01 10.10.10.15 (benign sync)   └────────────────────▶ WS02 10.10.10.22
```

## How to work an exercise

Use the triage loop from Module 01: **Observe → Enrich → Scope → Decide → Document**, timestamps in UTC.
Fill in `triage-worksheet.md`; it is your deliverable. Do not open `answers/` until it is complete.

### Exercise 1 — Verify your visibility (warm-up)

For each channel — **LDAP to the DC, SAMR/LSA, SrvSvc sessions, local discovery, and the honey object** —
name the **one** telemetry source (EID + channel, or the audit setting) that reveals it, and one sentence
on what you are **blind** to if that source is off. For Track A, confirm the three `auditpol` subcategories
are enabled.

**Success condition:** five channels each mapped to the correct source (e.g. SAMR → Security **5145** on
`IPC$\samr`; LDAP → **4662**, which needs a **SACL**), with the blind-spot for each.

### Exercise 2 — Rate and breadth: find the LDAP burst

In `ldap-client.log` (and the DC 4662 stream in `security-ad-enum.log`), identify the **source** making a
broad, high-volume directory read, and quantify it (objects returned, time window). Contrast it with the
**benign baseline** read in the same files.

**Success condition:** WS01 / `jsmith` identified as the recon source (subtree `(objectClass=user/group/
computer)` returning ~640/210/128 objects in ~90 s), and the Azure AD Connect `svc_adsync` read from
ADSYNC01 correctly **excluded** as benign — with the reason (allowlisted account + source, scheduled), not
"it queried fewer objects." (`hunt.py` R1 computes this.)

### Exercise 3 — The honey-object tripwire

Exactly one event is a read of the decoy account `svc_backup_decoy`. Find it, state why its mere presence
is a high-fidelity alert (no rate/breadth analysis needed), and name the control that produced it.

**Success condition:** the **4662 @ 10:31:12** read of `CN=svc_backup_decoy` named; the reasoning (the
account is used nowhere, so any read is recon by construction — rule **R2**); and the control identified as
*Audit Directory Service Access* + a **SACL** on the honey object. (`hunt.py` R2 flags it.)

### Exercise 4 — The SAMR / session fan-out

Using the 5145/4624 events, show the **one-source → many-hosts** pattern. List the pipes touched, the
target hosts, and what each pipe means. Why is `\samr`/`\srvsvc` access from a workstation high-signal?

**Success condition:** source WS01 (10.10.10.21) shown touching **`\samr`** (FS01, SQL01), **`\srvsvc`**
(FS01, SQL01, WS02) and **`\lsarpc`** (SQL01), each preceded by a **4624 type 3**; `\samr`=account/group
enumeration (T1087/T1069), `\srvsvc`=session enumeration ("where are admins logged on", T1033/T1049); and
the point that these pipes are rare from a workstation. The benign `svc_sccm` `\srvsvc` on FS01 (from
10.10.10.60) is **excluded** as allowlisted management.

### Exercise 5 — SPN scan vs. Kerberoast

Find the SPN-scanning query. State (a) its LDAP filter; (b) the technique ID; (c) why it produces **no 4769**
Kerberos event, and what *would* produce one. Note which returned account is the honey object.

**Success condition:** filter `(&(objectClass=user)(servicePrincipalName=*))` (also `setspn -Q */*` in
4688); **T1046** (service discovery via the directory); the explanation that SPN *scanning* is an LDAP read,
and 4769 appears only when the attacker later *requests* the tickets (Kerberoasting, Modules 13/14); and
that `svc_backup_decoy` appearing in the results is itself the honey tripwire.

### Exercise 6 — Join the recon to its process

Tie the recon back to the foothold. Which process on WS01 issued these queries, and what is its ancestry?

**Success condition:** the discovery binaries (`dsquery`, `net`, `setspn`, `nltest`) and the LDAP searches
all parent to **`powershell.exe` PID 7044** — the High-integrity foothold shell from Modules 04/05/06
(Office → PowerShell → fodhelper). Declared an incident because the recon source is a known foothold, not a
sanctioned admin/sync identity.

### Exercise 7 — Capstone: reconstruct the enumeration campaign

Combine both sample files (Track B) or your VM's logs (Track A) into one chronological timeline. In
`triage-worksheet.md`: list every recon action with its technique ID and the exact evidence, count the
distinct techniques, state whether this is **SharpHound-shaped collection** (and why), and recommend the
**single control** that would have blocked or surfaced the most of it.

**Success condition:** a timeline containing the LDAP user/group/computer/trust reads (T1087.002/T1069.002/
T1018/T1482), the SPN scan (T1046), the SAMR and session fan-out (T1087/T1069/T1033/T1049), and the
honey-object read; a correct count of distinct techniques; a justified "yes, SharpHound-shaped" verdict
(LDAP burst **+** `\samr`/`\srvsvc` fan-out **+** honey read from **one source in ~2 minutes**); and a
defensible single control (e.g. honeytokens + DS auditing for detection, or Net Cease / `RestrictRemoteSAM`
+ tiered admin to deny the channels) with reasoning. `python3 -I scripts/hunt.py --samples samples`
cross-checks your work.

## Teardown / reset

- **Track A:** remove the decoy and SACL — `Remove-ADUser svc_backup_decoy` (or clear the SACL if you kept
  the account); optionally revert the audit subcategories. Revert the VM snapshot. Nothing else persists.
- **Track B:** nothing to tear down — restore a clean copy of `triage-worksheet.md` to retry.
