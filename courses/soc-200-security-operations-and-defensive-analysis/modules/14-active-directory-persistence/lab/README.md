# Lab: Active Directory Persistence (detection)

Course: SOC-200, Module 14 · Level 200 (defensive / OSDA).

This lab is **build-then-detect**, but with an honest caveat: domain *dominance* techniques (DCSync,
golden/silver tickets, DCShadow) require Domain Admin / DC access and ship **no offensive tooling in this
course**. So the "build" half is limited to **benign, representative indicators** you can safely produce on
a lab you own, and the attack indicators come from **synthetic sample logs generated for this course**.
There are **two tracks**; do either or both:

- **Track A — your own AD lab.** On a disposable Domain Controller you own (a single Windows Server DC, or a
  vulnerable-by-design lab such as **GOAD** or **DetectionLab**), enable the advanced audit policy in
  `lab/audit/advanced-audit-policy.md` and generate the **benign baseline**: let the DC replicate (`repadmin
  /showrepl`), log on normally (AES Kerberos), let SDProp run, and make one *legitimate* GPO edit. Observe
  what 4662 / 4768 / 4769 / 5136 / 4780 look like **when nothing is wrong**. This is the baseline you later
  diff the attack against.
- **Track B — synthetic logs, no domain.** Work entirely from the sample logs in `lab/samples/`
  (hand-generated for this course; not a capture from any real system). This track needs only a text
  editor. The sample data tells **one story**: the CORP domain-dominance burst continuing the WS01
  intrusion from Modules 01/04/05/13, with benign baseline events mixed in to be told apart.

> Legal/ethical scope. Everything in Track A runs on a domain you own and uses only **normal
> administration** (replication, logon, a GPO edit, an audit-policy change) — no ticket forging, no
> DCSync, no LSASS patching. The synthetic logs use RFC 5737 documentation IPs (`203.0.113.0/24`) and
> invented names (`corp.local`). Never run anything from this lab against a production or shared domain.

## Goal

Prove you can: recognise each **domain-dominance primitive** from DC telemetry; tell a **malicious**
indicator from the **benign baseline** (DC-to-DC replication vs. DCSync; AES vs. RC4; SDProp running vs. an
`AdminSDHolder` ACL change; a legitimate GPO edit vs. a malicious one); read the **detail** (the
replication GUID in a 4662, the SDDL in a 5136, the SPNs in a 4742, the enc-type/principal in a 4769) rather
than the event ID alone; **correlate the chain** (ACL grant → DCSync → golden ticket); and know which DC
audit source covers each primitive — and where the genuine detection gaps are.

## Requirements

- **Track A:** a disposable **Windows Server 2019/2022 Domain Controller** you own (or GOAD/DetectionLab),
  **Domain Admin** on that lab, RSAT (`ActiveDirectory` PowerShell module), and the ability to set
  **advanced audit policy** and **SACLs** (see `lab/audit/advanced-audit-policy.md`). Optional: **Sysmon
  v15.15** on the DC for LSASS-access (EID 10) telemetry.
- **Track B:** any OS with a text editor/pager and PowerShell 5.1+ (to run the read-only hunter against the
  sample files). No domain, no network.
- A copy of the **MITRE ATT&CK Enterprise matrix** (<https://attack.mitre.org/>, v16) open in a browser.

## Provided files

```
lab/
  README.md                        (this file)
  triage-worksheet.md              dominance-timeline template — your deliverable
  audit/
    advanced-audit-policy.md       exact audit subcategories + SACLs so the events below exist
  scripts/
    Hunt-ADPersistence.ps1         READ-ONLY detector: scans the sample logs (or a live DC) for R1-R9
  samples/
    directory-services.log         SYNTHETIC Security: 4662 (DCSync), 5136/5137 (ACL/AdminSDHolder/DCShadow), 4742, 4780, 4739
    kerberos-logon.log             SYNTHETIC Security: 4768/4769/4770/4624 (golden/silver ticket anomalies) + benign baseline
```

## Setup

**Track A (AD lab):**

```powershell
# 1. Snapshot the DC/lab first so you can roll back.
# 2. Enable the advanced audit policy and SACLs (elevated, on the DC):
#    follow lab/audit/advanced-audit-policy.md  (auditpol /set ... and the AdminSDHolder/domain-head SACLs)
# 3. Generate the BENIGN baseline and observe the events:
repadmin /showrepl                 # legitimate replication -> benign 4662 with the replication GUIDs (from DC$)
klist                              # confirm your tickets are AES (0x12), not RC4
# make ONE legitimate GPO edit via gpmc.msc -> watch 5136 on the groupPolicyContainer
# wait up to ~60 min and watch 4780 (SDProp) fire with STABLE content
# 4. Read the baseline out of the Security log:
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4662} | ? Message -match '1131f6aa'
```

**Track B (logs):** open the two files in `lab/samples/` in a pager/editor, and/or run
`.\scripts\Hunt-ADPersistence.ps1 -Path .\samples\`. That is the whole setup.

## Environment the data describes

```
   external                     CORP.LOCAL internal (10.10.10.0/24)
  203.0.113.37 (C2, RFC5737)      DC01  (10.10.10.10, DC01$)  <- the only witness
       ▲                          FS01  (10.10.10.30, file server)
       │                          WS01  (10.10.10.21, user CORP\jsmith) <- Mod 04/05/13 foothold
       └── dominance over ─────────┤  jsmith reached effective domain control (Mod 13) and now
           the domain              └─▶ establishes persistence/dominance across AD
```

## How to work an exercise

Use the triage loop from Module 01: **Observe → Enrich → Scope → Decide → Document**, and record every
timestamp in UTC. A success condition is met only when your answer names **both the ATT&CK technique ID and
the exact telemetry (EID + field/line)** that justifies it. Fill in `triage-worksheet.md` as you go; it is
your deliverable. Do not open `answers/` until the worksheet is complete.

### Exercise 1 — Verify your visibility (warm-up)

Before hunting, state which **audit subcategory** (and, where relevant, which **SACL**) must be enabled for
each of these to appear: **4662** (DCSync), **4768/4769** (Kerberos tickets), **5136/5137** (directory
changes), **4780** (AdminSDHolder propagation). For Track A, confirm each with `auditpol /get /category:*`
and `lab/audit/advanced-audit-policy.md`.

**Success condition:** four event groups, each mapped to the correct subcategory (and SACL where needed),
with one sentence on what you would be **blind** to if that source were off — and the observation that
**all** of them exist only on a **Domain Controller**.

### Exercise 2 — DCSync vs. legitimate replication

`directory-services.log` contains several **4662** events carrying the replication GUIDs. Exactly one is
malicious. Identify it, quote the GUID(s) and the `SubjectUserName`, and explain **why the others are
benign** even though they carry the same GUIDs.

**Success condition:** the DCSync event identified by its **non-DC `SubjectUserName`** (`jsmith`), the
replication GUID(s) quoted, **T1003.006** named, and the DC-machine-account (`DC01$`/`DC02$`) events
correctly excluded as normal replication — with the one-line rule "the actor, not the GUID, is the signal".

### Exercise 3 — Spot the forged TGT

In `kerberos-logon.log`, one service-ticket request has **no preceding AS-REQ** for its principal and uses
an unusual encryption type. Identify it, state the three anomalies that mark it as a golden ticket, and
contrast it with the benign `alice` logon in the same file.

**Success condition:** the **4769 with no matching 4768**, **RC4 (0x17)** where the baseline is AES, and a
**principal that does not resolve** all named; **T1558.001**; and `alice` (4768→4769, AES, real account)
correctly called benign.

### Exercise 4 — The silent service access (silver ticket)

Somewhere in the data, a member server records a Kerberos **4624 (type 3)** service logon for which the DC
has **no corresponding 4769**. Find the gap, explain why a forged TGS produces exactly this signature, and
name the technique.

**Success condition:** the member-server logon identified, the **absence of a DC 4769** for that
user+service named as the tell, **T1558.002**, and one sentence on why silver tickets never touch the DC.

### Exercise 5 — Read the ACL change

`directory-services.log` has two **5136** events that modify `nTSecurityDescriptor`. One is on the
**domain head**, one on **`AdminSDHolder`**. For each, state what the attacker gained and the technique ID,
and explain how each is a **self-standing persistence backdoor** even if `jsmith`'s group memberships are
later stripped.

**Success condition:** the domain-head 5136 identified as a **DCSync-rights grant** (replication GUID in the
SDDL, enables T1003.006 / T1222) and the `AdminSDHolder` 5136 as the **SDProp self-healing backdoor**
(T1098.007), each with why it survives membership cleanup.

### Exercise 6 — Catch the rogue DC

`directory-services.log` shows a **4742** and a **5137** that together indicate a machine behaving like a
Domain Controller that is not one. Identify both, quote the SPNs / object class that give it away, and name
the technique and why it largely evades normal directory-change auditing.

**Success condition:** the **4742 adding DRS/GC SPNs to a non-DC** (`WS01$`) and the **5137 creating an
`nTDSDSA`/server object** for it both identified; **T1207**; and one sentence on why DCShadow's pushed
change arrives as replication and is therefore not logged as an ordinary 5136.

### Exercise 7 — Capstone: reconstruct the dominance campaign

Combine both sample files (Track B) or your lab's logs (Track A) into one chronological timeline of the
CORP dominance burst. In `triage-worksheet.md`: list every primitive with its technique ID and the exact
creating event; show the **chain** (which ACL grant enabled which DCSync, which DCSync enabled which golden
ticket); count the distinct primitives; name the one with the weakest log-based detection; and recommend the
**single most effective control**.

**Success condition:** a timeline containing DCSync, the domain-head ACL grant, the AdminSDHolder backdoor,
the golden ticket, the silver ticket, and the DCShadow registration — each with the correct T-ID and
creating EID; an explicit **ACL-grant → DCSync → golden-ticket** chain; a correct count; the **diamond/
silver gap** (or Skeleton Key) named as weakest-detection with justification; and a defensible single
control (**krbtgt double-reset**, or a **tiered admin model** so Tier-0 keys are never exposed) with
reasoning.

## Teardown / reset

- **Track A:** revert the DC/lab snapshot. If you changed audit policy on a lab you intend to keep, that is
  a *good* change to leave on; the only thing to undo is any test GPO/SACL you added for the exercise.
- **Track B:** nothing to tear down — restore your clean copy of `triage-worksheet.md` to retry.
