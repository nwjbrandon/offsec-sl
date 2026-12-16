# Answers: Active Directory Persistence (detection)

Course: SOC-200, Module 14. Worked solutions for `lab/README.md`. Line references are to the two files in
`lab/samples/` (`directory-services.log`, `kerberos-logon.log`). Track A (your own DC) answers match the
same reasoning; only hostnames/SIDs change. Do the lab and fill in `triage-worksheet.md` before reading.

---

## Exercise 1 — Verify your visibility

| Event group | Audit subcategory | SACL? | Blind if off |
|-------------|-------------------|-------|--------------|
| **4662** (DCSync) | **DS Access → Directory Service Access** | yes — on the domain head | all DCSync / replication-right abuse (T1003.006) |
| **4768 / 4769** (Kerberos) | **Account Logon → Kerberos Authentication Service** (4768) and **Kerberos Service Ticket Operations** (4769) | no | all ticket-forgery anomalies (T1558) |
| **5136 / 5137** (DS changes) | **DS Access → Directory Service Changes** | yes — on the object(s) changed | ACL / AdminSDHolder / GPO / DCShadow object changes (T1222/T1098/T1484.001/T1207) |
| **4780** (AdminSDHolder) | **Account Management** (fires from SDProp) | n/a | SDProp propagation visibility |

What they have in common: **all four exist only on a Domain Controller**, and the DS-Access/Changes ones
need a **SACL** on the target object as well as the subcategory. A DC with default auditing — or a SOC that
does not forward DC logs — is blind to this entire module. (See `lab/audit/advanced-audit-policy.md`.)

## Exercise 2 — DCSync vs. legitimate replication

Malicious: **4662 @ 10:25:07Z, `SubjectUserName=jsmith`** (event C), `Properties` carrying
`1131f6aa-…` (**DS-Replication-Get-Changes**) and `1131f6ad-…` (**-Get-Changes-All**) on the domain head.
`jsmith` is a **workstation user, not a Domain Controller account**, so a replication pull by that
principal is **DCSync — T1003.006**.

Benign and correctly excluded: the **06:00:04Z (`DC02$`)** and **06:15:04Z (`DC01$`)** 4662 events carry
the *same* GUIDs but are **DC machine accounts** performing normal DC-to-DC replication. **Rule: the actor,
not the GUID, is the signal.** Allowlist DC and directory-sync accounts by **SID** (the script's
`-ReplicationAllowList` does it by name for teaching; production should use SIDs).

## Exercise 3 — Spot the forged TGT

Event **(H), 4769 @ 10:30:44Z** for `TargetUserName=sqlsvc-admin@CORP.LOCAL`. Three anomalies:

1. **No preceding 4768** — search `kerberos-logon.log`: there is no AS-REQ for `sqlsvc-admin` anywhere, so
   the TGT was never issued by the DC; it was **forged offline** with the `krbtgt` key.
2. **RC4 (`0x17`)** where the domain baseline is **AES (`0x12`)** — a downgrade typical of forged tickets.
3. **The principal does not resolve** — `sqlsvc-admin` is not a real account in the directory.
   (Supporting: event **(K)** shows an **absurd ticket lifetime** ~10 years, a legacy-forger default.)

Technique **T1558.001 (Golden Ticket)**. Benign contrast: **`alice`** has a full **4768 → 4769 chain**, is
**AES (0x12)**, and is a real account — a normal logon, not an alert.

## Exercise 4 — The silent service access (silver ticket)

Event **(J), 4624 LogonType=3 Kerberos on FS01 @ 10:35:12Z** for `Administrator` from 10.10.10.21 (WS01).
Searching **DC01's** log, there is **no 4769 for `cifs/FS01` by `Administrator`** around that time. A
**silver ticket** is a **forged TGS presented straight to the target service**, so the DC is never
contacted — hence **no 4768 and no 4769** on the DC. The signature is exactly that **gap**: a Kerberos
service logon on a member server with **no corresponding DC ticket issuance**. Technique **T1558.002**.
(Contrast `alice`'s 4624 @ 08:11:06, which *does* have a matching 4769.)

## Exercise 5 — Read the ACL change

| 5136 target | What attacker gained | Technique | Survives cleanup because… |
|-------------|----------------------|-----------|---------------------------|
| **domain head `DC=corp,DC=local`** (event A, 10:20:14Z) | the **DS-Replication-Get-Changes/-All** rights granted directly to jsmith's SID (`…-1114`) in the SDDL — i.e. **DCSync capability** | **T1222 → enables T1003.006** | the ACE sits on the domain object, independent of any group; removing jsmith from Domain Admins leaves the explicit replication right in place |
| **`AdminSDHolder`** (event B, 10:22:41Z) | **GenericAll** for jsmith on the SDProp template | **T1098.007** | **SDProp re-stamps the AdminSDHolder DACL onto every protected account hourly**, so even if jsmith's rights on an admin account are removed, SDProp *re-grants* them at the next cycle — a self-healing backdoor |

Both are read out of the **5136 `AttributeValue` SDDL**; the domain-head one is confirmed by the
replication GUID appearing in the ACE. Note the **ordering**: event A (grant) precedes event C (the DCSync
in Ex 2) — the grant is what made the DCSync possible.

## Exercise 6 — Catch the rogue DC

- **4742 @ 10:40:19Z** adds **DRS/GC SPNs** to **`WS01$`** — a **non-DC** computer: `GC/WS01.corp.local/…`
  and the DRS replication SPN `E3514235-4B06-11D1-AB04-00C04FC2DCD2/…`. A workstation has no business
  advertising Global-Catalog / directory-replication services.
- **5137 @ 10:40:25Z** creates an **`nTDSDSA`** object (`CN=NTDS Settings,CN=WS01,…,CN=Configuration,…`) —
  the "brain" object only a real Domain Controller should have.

Technique **T1207 (Rogue Domain Controller / DCShadow)**. It largely evades ordinary directory-change
auditing because the actual malicious change (e.g. a group/SID edit) is **pushed as replication** from the
rogue DC and arrives at the real DCs as a *replicated* write, not as a locally-originated 5136 — so you
catch the **registration** (4742 + 5137, and the teardown 4929 @ 10:41:10) rather than the change itself.
Outside a planned `dcpromo`, these are near-zero-false-positive.

## Exercise 7 — Capstone timeline

| UTC | Primitive | Technique | Creating EID | Actor |
|-----|-----------|-----------|--------------|-------|
| 10:20:14 | ACL grant on domain head (DCSync rights) | T1222 → T1003.006 | 5136 (nTSecurityDescriptor) | jsmith |
| 10:22:41 | AdminSDHolder backdoor | T1098.007 | 5136 (nTSecurityDescriptor) | jsmith |
| 10:25:07 | **DCSync** (pull secrets incl. krbtgt) | T1003.006 | 4662 (replication GUIDs) | jsmith (non-DC) |
| 10:30:44 | **Golden ticket** used | T1558.001 | 4769 w/o 4768, RC4, fake principal | WS01 (10.10.10.21) |
| 10:35:12 | **Silver ticket** used | T1558.002 | 4624 Kerberos on FS01, no DC 4769 | WS01 |
| 10:40:19–25 | **DCShadow** rogue DC | T1207 | 4742 (DRS/GC SPNs) + 5137 (nTDSDSA) | jsmith |
| 10:55:02 | Malicious GPO edit (Default Domain Policy) | T1484.001 | 5136 (groupPolicyContainer) | jsmith |

**The chain:** the **10:20 domain-head ACL grant (R5)** gave jsmith the replication right, which enabled
the **10:25 DCSync (R1)**, which yielded the **`krbtgt` key**, which enabled the **10:30 golden ticket
(R2)**. Reading the events in isolation misses this; reading them as a chain is the point.

**Distinct primitives:** **seven** (domain-head ACL grant, AdminSDHolder backdoor, DCSync, golden ticket,
silver ticket, DCShadow, GPO modification) spanning T1003.006 / T1558.001 / T1558.002 / T1207 / T1484.001 /
T1098.007 / T1222.

**Weakest log-based detection:** the **silver ticket** (and, conceptually, a **diamond ticket** or
**Skeleton Key**). The silver ticket leaves **no DC event at all** — you only catch it by *correlating an
absence* (member-server logon with no DC 4769), which is fragile against log gaps and clock skew. A diamond
ticket would even have a real 4768. These are honest detection gaps; defence leans on protecting the keys.

**Single most effective control:** either answer is defensible with reasoning —

- **krbtgt double-reset hygiene** (reset, wait one full replication cycle, reset again). Because `krbtgt`
  keeps current + previous keys, a single reset does **not** kill a golden ticket; the double reset
  invalidates every ticket forged from the stolen key and is the direct remediation for the DCSync→golden
  chain that is the spine of this incident.
- **A tiered administration model + Protected Users/PAWs**, so Tier-0 credentials are **never exposed on a
  workstation** like WS01 in the first place — which would have prevented jsmith from ever reaching the
  domain-head ACL. This is the *preventive* counterpart; the krbtgt double-reset is the *responsive* one.

(ASEP/AD baselining and a SACL-backed directory-change alert pipeline are strong supporting answers — they
are what made the ACL grant, DCSync and DCShadow *visible* at all.)

---

## Self-check quiz

1. What single secret makes a golden ticket possible, and why does holding it defeat password resets?
2. A 4662 on the DC carries `1131f6aa-…` and `1131f6ad-…`. Why is that **not** automatically an alert, and
   what one field decides whether it is DCSync?
3. What are the three anomalies that mark a 4769 as a likely golden ticket?
4. Why does a **silver** ticket produce **no** 4768/4769 on the Domain Controller, and what is the only
   signature left?
5. Why must `krbtgt` be reset **twice**, and what must happen between the two resets?
6. What is the AdminSDHolder/SDProp backdoor, and why is it "self-healing"?
7. Which two events reveal a DCShadow rogue-DC registration, and why do you hunt the registration rather
   than the change it pushes?
8. Map each to its ATT&CK technique: DCSync, golden ticket, silver ticket, DCShadow, malicious GPO edit.
9. Why do these indicators appear only on a Domain Controller, and what two audit prerequisites must be in
   place for 5136 to fire?
10. What is a **diamond** ticket, and why is it harder to detect than a golden ticket?

### Quiz answers

1. The **`krbtgt` account key**. A DC trusts any TGT it can decrypt/verify with that key without
   re-checking the account, so forging a TGT makes access **independent of any user password** — resetting
   the user changes nothing.
2. DC-to-DC replication produces that 4662 constantly; presence is noise. The **`SubjectUserName`** decides
   it — a **non-DC, non-sync account** (e.g. `jsmith`) exercising the replication right is **DCSync**.
   Allowlist DC/sync accounts by SID.
3. (a) **A 4769 with no preceding 4768** for that principal (TGT never issued); (b) **RC4 (0x17)** where the
   domain uses **AES (0x12)**; (c) a **principal that does not resolve / impossible group membership**
   (plus, supporting, an absurd ticket lifetime).
4. A silver ticket is a **forged TGS presented directly to the service**, so the attacker never contacts
   the DC — no AS-REQ, no TGS-REQ. The only tell is a **member-server Kerberos logon (4624 type 3) with no
   matching DC 4769**, found by correlation.
5. `krbtgt` retains its **current (N) and previous (N-1)** password; a single reset leaves tickets signed
   with the old key valid until the second reset. You must **wait for at least one full AD replication
   cycle** between the two resets so all DCs agree on the new key first.
6. SDProp copies the **`AdminSDHolder` object's DACL** onto every protected (admin) account roughly hourly
   and sets `adminCount=1`. Adding your account to the AdminSDHolder DACL makes SDProp **re-grant you rights
   on admin accounts every hour**, so removing your access is undone at the next cycle.
7. **4742** (DRS/GC SPNs added to a **non-DC** computer) and **5137** (an **`nTDSDSA`/server object**
   created for it). You hunt the registration because the actual malicious change is **pushed as
   replication** and arrives at real DCs as a replicated write, not a locally-logged 5136.
8. DCSync → **T1003.006**; golden ticket → **T1558.001**; silver ticket → **T1558.002**; DCShadow →
   **T1207**; malicious GPO edit → **T1484.001**.
9. They record **directory, replication and Kerberos operations that only a DC performs**. For 5136 you need
   both the **Directory Service Changes** audit subcategory **and a SACL** on the object being changed.
10. A **diamond** ticket requests a **real** TGT (so a legitimate 4768 exists), then decrypts it with the
    `krbtgt` key, **modifies the PAC** (adding privileged SIDs) and re-uses it. The "missing AS-REQ" golden-
    ticket tell does not fire, so detection falls back to spotting **privilege inconsistent with actual
    directory membership** — a known hard case.
