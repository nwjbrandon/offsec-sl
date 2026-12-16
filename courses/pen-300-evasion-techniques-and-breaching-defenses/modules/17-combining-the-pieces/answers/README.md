# Answers: Combining the Pieces — Engagement Report

Course: PEN-300, Module 17. This is the worked capstone, written as the **engagement report** the lab's
Stage 8 asks you to produce: the end-to-end attack path, the decision at each fork, the dead ends worth
knowing, and the blue-team view and one breaking control per phase. A self-check quiz is at the end.

**Scope reminder.** Everything below happened on GOAD hosts the learner owns. Offensive steps are
described at the level of *decisions and public tools* — which tool, why, and what it cost in telemetry —
not as copy-paste exploit chains, because (a) the capstone skill is sequencing, not keystrokes you
already have from Modules 02–16, and (b) a complete turnkey chain is a weapon. Exact hostnames, IPs,
tool output, `GrantedAccess` masks and event IDs vary with your pinned GOAD commit, Windows build and
tool versions — the **shape** of each result is what matters.

Steps that cannot be fully reproduced on hardware you own are marked **[simulated]** or
**[reasoned, not reproduced]**. Being honest about those is part of the deliverable.

---

## Executive summary

Starting from no access, a single operator reached **Enterprise-Admin-equivalent control of both GOAD
forests** and retrieved all five objective flags. The path was: a client-side lure gave an unprivileged
foothold on a member server; in-memory evasion and a pivot made the internal segment reachable; local
privilege escalation and credential harvesting produced a reusable domain credential; BloodHound chose the
shortest path; lateral movement through an MSSQL server and a Kerberoast/ACL edge produced Domain Admin in
the first domain; and a child-trust hop followed by a forest-trust hop produced control of the second
forest. **The single control that would have broken the chain earliest is an enforced administrative tier
model** — a workstation/member credential that can never reach a DC removes most of the path regardless of
how good each individual technique is. Full per-phase remediation is in the matrix at the end.

Attack path at a glance:

```
 lure(open)      evasion+pivot        SYSTEM+LSASS        BloodHound        MSSQL/xp_cmdshell
OUTSIDE ───▶ FOOTHOLD(castelblack) ───▶ LOCAL_SYSTEM ───▶ DOMAIN_USER ───▶ SQL svc ctx ──┐
 FLAG1            FLAG2 (SYSTEM)                             (graph)         FLAG3         │
                                                                                          ▼
                              Kerberoast/ACL → DA(sevenkingdoms) ──child trust──▶ forest root
                                   FLAG4 (DC)                                              │
                                                              forest trust ──▶ DA(essos)  ▼
                                                                                   FLAG5 (meereen)
```

---

## Phase-by-phase walkthrough

### Stage 1 — Foothold via client-side execution → FLAG 1

**What we did.** Built a client-side lure (an Office document with a macro was the primary choice; an
HTA/JScript variant was prepared as a fallback — Modules 02/03). The macro's job was deliberately minimal:
pull and run a staged implant in memory, nothing on disk. **[simulated]** delivery — we opened the lure
ourselves on `castelblack` as an unprivileged domain user, because GOAD ships no user to phish and real
mail-gateway/sandbox/user behaviour cannot be reproduced on owned hardware. We got an interactive session
as that user and read `C:\Users\Public\flag1.txt` = **FLAG 1**.

**Decision point.** Macro vs. HTA vs. LNK+script. We chose the macro because the target opened Office
documents as part of its role, so the lure's *context* was plausible; the HTA fallback existed in case
macro execution was blocked by policy. The payload was a stager, not a full implant, to keep the on-open
footprint small.

**Dead end worth knowing.** A first attempt embedded the implant directly in the macro. It was large,
slower to open, and (had EDR been tuned) more likely to be scanned on write. The stager-pulls-implant
pattern was both quieter and more flexible.

**Blue view.** Three independent high-signal events: the document written to disk (Sysmon EID 11), Office
spawning a script/host child process (`winword.exe` → `wscript.exe`/`powershell.exe`; Sysmon EID 1, and
the ASR "block Office child process" rule if enabled), and the outbound stager connection (proxy/Sysmon
EID 3). **Breaking control:** ASR "block Office child process" + macro blocking/signing + attachment
detonation — any one of them ends Stage 1.

### Stage 2 — Survive the host's defences

**What we did.** Made the post-ex toolkit survivable before doing anything loud: obfuscated/packed the
stager (Module 05), chose techniques that defeat AMSI and on-exec scanning (Module 06), ran the implant in
memory and migrated into a benign long-lived host process (Module 04), and — where AppLocker was enforced —
used a trusted, allowed execution path rather than dropping an unapproved binary (Module 07). We verified a
clean run produced **no** Defender/EDR block and **no** AppLocker 8004 deny.

**Decision point.** Living-off-the-land vs. custom tooling. On a monitored host the OSEP instinct is
LOLBins/signed-and-trusted execution first, custom code only where unavoidable. We used LOLBins for the
routine steps and reserved the custom in-memory implant for the one thing LOLBins could not do quietly.

**Dead end.** A naive first run of an unobfuscated script was caught by AMSI (an EID in the AMSI/Defender
operational log). We kept that event *on purpose* — the contrast between the blocked naive attempt and the
clean evaded run is a concrete report finding showing the control working and then being bypassed.

**Blue view.** AMSI scan results, Defender on-write/on-exec scans, AppLocker 8003/8004, Sysmon EID 7
(image load from an unusual path) and EID 8/10 (remote thread / process access) from injection/migration.
**Breaking control:** EDR with behavioural detection + WDAC in enforce mode; signature AV alone was not
enough and that is the finding.

### Stage 3 — Egress + pivot

**What we did.** The DCs and `essos.local` were unreachable from `castelblack`'s own interface, and the
host could not open arbitrary outbound ports. We established an egress channel over an **allowed protocol**
(HTTPS to a plausible-looking host for the C2 channel — Module 08) and a pivot (Ligolo-ng/Chisel) that gave
the attacker VM a route/SOCKS proxy into the internal GOAD segment *through* the foothold. Before the
pivot, `nxc smb <DC>` from the attacker VM timed out; after it, the same command enumerated the DC. That
before/after is the success evidence.

**Decision point.** Egress channel and pivot layer. HTTPS beaconing with jitter blended with the
network's real traffic; a raw-TCP channel or a fixed-interval fast beacon would have stood out. We pivoted
at L7 (SOCKS) so individual tools could reach individual hosts without routing the whole attacker subnet
in.

**Dead end.** An early attempt to reach the DC by adding a static route on the foothold was blocked by
host-based filtering; tunnelling the specific tool traffic over the existing C2 was both quieter and
actually worked.

**Blue view.** The NGFW/proxy sees the egress — a good channel blends, a greedy one (rare TLD, no SNI,
fixed interval) is flagged. The pivot creates east-west connections the internal IDS can baseline.
**Breaking control:** egress filtering with TLS inspection + east-west network segmentation.

### Stage 4 — SYSTEM, harvest, and map → FLAG 2

**What we did.** First we asked the capstone's key question — *do we even need local SYSTEM?* We ran
SharpHound as the foothold user and checked for a domain path that avoided privesc. There was one longer
term, but local harvest on `castelblack` was the quickest way to a reusable credential, so we escalated:
a mis-configured service permission on the member host gave SYSTEM (Module 10). As SYSTEM we read
`C:\Windows\System32\config\flag2.txt` = **FLAG 2**, then harvested credential material (Module 12):
cached logons, LSA secrets (the SQL service account's context lived here), and any tickets in memory.

**Decision point.** Which store yields a credential *usable on the next hop*. The win was the SQL service
account's material (reusable toward Stage 5) and a cached higher-privileged logon, not a dead-end local
account. **[reasoned, not reproduced]** where the host had `RunAsPPL`/Credential Guard on, LSASS memory
was not readable; we reasoned to the alternatives — DCC2 offline cracking, DPAPI, and tickets — exactly as
Module 12 taught, and noted which path we would have taken.

**Dead end.** We initially tried to crack a cached domain cred (DCC2) — correctly slow and salted
(Module 12), and the password was strong, so it did not fall. The LSA-secrets service-account path was the
one that advanced the chain; chasing the DCC2 crack further would have been wasted time.

**Blue view.** The loudest action in the chain: a handle to `lsass.exe` with a memory-read `GrantedAccess`
mask (Sysmon EID 10 — the Module 12 headline), SAM/registry save if used, and service creation/modification
for the privesc (4697/7045). **Breaking control:** Credential Guard + `RunAsPPL` + LSASS-access auditing;
least-privilege service permissions for the privesc.

### Stage 5 — Lateral movement to the SQL host + MSSQL abuse → FLAG 3

**What we did.** BloodHound and the harvested SQL service material pointed at a SQL member server. We
moved there using the **credential form we actually held** — an overpass-the-hash / pass-the-ticket style
authentication with the service account's key, which presents as a normal logon rather than an exploit
(Module 13) — then abused MSSQL (Module 15): enabled/`used xp_cmdshell` (or an impersonation/trustworthy-
DB path where `xp_cmdshell` was disabled) to execute as the SQL service context. We read **FLAG 3** in the
SQL service context. GOAD's MSSQL links also offered a path *between* hosts, noted for the report.

**Decision point.** Movement primitive. We preferred the quiet authenticated primitive over a
service-creation PsExec, because a valid logon to a server the account legitimately uses blends with admin
life, whereas PsExec-style service creation is a textbook detection. We also weighed the SQL path vs. the
OS path to the same place and took the quieter one.

**Dead end.** A straight PsExec-style move to the SQL host would have worked but created a service-install
event on the target; the authenticated/ticket path reached the same place without it.

**Blue view.** Logon events (4624 type 3), ticket requests (4768/4769), and — the tell — a SQL service
process spawning `cmd.exe`/`powershell.exe` (Sysmon EID 1 parent/child anomaly), plus `xp_cmdshell`
enablement in SQL audit logs. **Breaking control:** disable `xp_cmdshell`, least-privilege SQL service
account, SMB signing / NTLM reduction, and MSSQL link hardening.

### Stage 6 — Domain compromise → FLAG 4

**What we did.** BloodHound's shortest path to Domain Admin in `sevenkingdoms.local` was a short edge, not
a host-by-host grind. We took it: **Kerberoasted** a privileged service account (requested its TGS, cracked
the RC4 ticket offline because the SPN password was weak — Module 16) which chained into an **ACL edge**
(the account had `GenericAll`/write rights letting us reset a password or add to a privileged group). With
that we authenticated as a Domain Admin and performed a **`DCSync`** to pull domain secrets including
`krbtgt`. We read `C:\Windows\flag4.txt` on the DC = **FLAG 4**.

**Decision point.** Which edge. Kerberoasting is quiet but needs a crackable password; ACL abuse is
reliable but auditable. We used the roast to *get into* the ACL position (quiet first), then the ACL edge
only once, to minimise auditable directory changes.

**Dead end.** One Kerberoastable account had a strong password that did not crack — a reminder that
roasting is only as good as the target password. BloodHound showed a second roastable account whose
password did fall; reading the graph correctly saved hours on the uncrackable one.

**Blue view.** 4769 TGS requests with RC4 encryption (roasting signature), directory object changes (5136)
for the ACL abuse, and the loudest reliable detection a mature SOC has: a replication/`DCSync` pull from a
non-DC principal (4662 with the DS-Replication-Get-Changes GUIDs). **Breaking control:** gMSA + strong SPN
passwords (kills roasting), tight ACLs (kills the edge), and `DCSync` alerting on non-DC replication.

### Stage 7 — Trust and forest compromise → FLAG 5

**What we did.** From `sevenkingdoms.local` DA we hopped the **child/parent trust**: with the domain's
`krbtgt` key from Stage 6, the child→parent escalation concept (a forged TGT carrying the enterprise
admin SID via SID-history / extra-SIDs — Module 16, **[reasoned & demonstrated on your own DC]**) gave
control of the forest root. Then we crossed the **forest trust** into `essos.local` using the inter-forest
trust key / foreign principal path. We authenticated to `meereen` (the `essos.local` DC) with privilege
obtained only via the trust hop and read `C:\Windows\flag5.txt` = **FLAG 5**.

**Decision point.** Trust direction and transitivity. The child trust is within one forest and permits the
SID-based escalation; the forest trust is the boundary that SID filtering is *meant* to protect — we noted
which abuse the trust's configuration actually allowed and which key material each hop required.

**Dead end.** A forest trust with SID filtering enforced would block the naive extra-SIDs trick across the
forest boundary; we reasoned about (and in GOAD's deliberately weak config, demonstrated) the path that
remained, and flagged SID filtering as the exact control that would have stopped it.

**Blue view.** Forged tickets (golden/diamond) show anomalies in 4769 — odd lifetimes, RC4 where AES was
expected, PAC mismatches — and cross-trust authentications appear where they never did before. **Breaking
control:** SID filtering on trusts + selective authentication + separate admin tiers per forest; rotate
`krbtgt` twice after any suspected compromise.

### Stage 8 — Report

The matrix below is the graded artefact. Delivered with the executive summary, the attack-path diagram,
and the dead ends above, it is the capstone deliverable — not the flags.

| Phase | ATT&CK (example) | Telemetry generated | One breaking control |
|-------|------------------|---------------------|----------------------|
| 1 Initial access | T1566 / T1204 | EID 11 doc write, EID 1 Office child, EID 3 egress, ASR | ASR Office-child + macro blocking |
| 2 Evasion | T1027 / T1055 / T1218 | AMSI/Defender scans, AppLocker 8003/8004, EID 7/8/10 | EDR behaviour + WDAC enforce |
| 3 Egress/pivot | T1071 / T1090 | proxy/NGFW egress, east-west conns | egress filter + TLS inspect + segmentation |
| 4 Privesc + cred | T1068 / T1003 | EID 10 on lsass, 4697/7045 | Credential Guard + RunAsPPL + least-priv svc |
| 5 Lateral + MSSQL | T1550 / T1505 | 4624/4768/4769, SQL→cmd EID 1, SQL audit | disable xp_cmdshell + least-priv + SMB signing |
| 6 Domain compromise | T1558 / T1484 / T1003.006 | 4769 RC4, 5136, 4662 DCSync | gMSA + tight ACLs + DCSync alerting |
| 7 Trust/forest | T1558.001 / T1134.005 | forged-ticket 4769 anomalies, new cross-trust auth | SID filtering + selective auth + per-forest tiers |
| 11 Persistence | T1136 / T1098 | service/object creation, golden-ticket anomalies | proactive hunting + krbtgt rotation |

**Top remediation, prioritised:** (1) enforce an administrative tier model so member/workstation creds
cannot reach DCs; (2) Credential Guard + `RunAsPPL` everywhere; (3) gMSA + kill weak SPN passwords; (4)
ASR + WDAC + behavioural EDR on endpoints; (5) SID filtering and selective authentication on every trust.

---

## Self-check quiz

1. The capstone grades sequencing over exploits. State the three ordering rules from the content, and give
   one concrete failure each rule prevents.
2. You land a `FOOTHOLD` as an unprivileged domain user. Name two reasons to run BloodHound *before*
   attempting local privilege escalation.
3. In Stage 4 the foothold host had Credential Guard and `RunAsPPL` enabled, so LSASS memory was not
   readable. Name two credential sources Module 12 says remain, and why CG/PPL does not cover them.
4. Stage 5 offered both a PsExec-style move and an authenticated/ticket move to the SQL host. Which is
   quieter, which single Windows telemetry artefact distinguishes them, and why?
5. Explain how a `DCSync` performed from a non-DC principal is detected, and name the control that both
   reduces the need for DCSync-able accounts and the one that alerts on the act.
6. For the Stage-7 forest hop, which single trust control would have blocked the extra-SIDs / SID-history
   escalation across the forest boundary, and why?
7. "A mistake in phase n surfaces as an alert in phase n+2." Give a concrete example from this engagement
   where OPSEC debt incurred early would have produced a detection later.
8. You reached Enterprise Admin but your egress channel was a fast, fixed-interval raw-TCP beacon. Explain
   why the engagement might still be judged a failure, and what you would change.
9. Which *single* control, applied before the engagement, would have broken the chain earliest, and which
   later-phase controls become redundant once it is in place?
10. Why does the capstone treat the report — not the five flags — as the actual deliverable?

### Answers

1. **Enumerate before you escalate** (prevents wasted, noisy local privesc when a domain edge was
   shorter); **harvest before you move** (prevents lateral movement by exploit instead of by legitimate
   credential, which is louder and more fragile); **evade before you execute** (prevents burning the whole
   chain on one AV/EDR event the first time you run tooling on a monitored host).
2. (a) The graph may reveal a path to DA that avoids local privesc entirely (a roastable/DCSync-capable
   account, an ACL edge), making the escalation wasted noise; (b) it tells you the *shortest* path so you
   do not grind host-by-host. Enumeration is cheap and quiet relative to privesc.
3. Any two of: **SAM** (on disk, not in LSASS), **LSA secrets** (on-disk service-account plaintext),
   **DCC2 cached creds** (on disk, offline-crackable), **DPAPI blobs/keys** (on disk), **Kerberos tickets
   from earlier sessions**. CG/PPL isolate secrets *in LSASS memory*; they do not protect on-disk stores,
   which is why the harvest can still succeed against them.
4. The **authenticated/ticket move is quieter**. The distinguishing artefact is **service creation on the
   target** (EID 7045/4697) that PsExec-style execution produces and the authenticated logon does not. A
   valid logon to a server the account legitimately uses blends with normal admin activity.
5. `DCSync` triggers a **4662 directory-access event with the DS-Replication-Get-Changes(-All) GUIDs** from
   a principal that is **not a domain controller** — replication from a non-DC is the anomaly. **gMSA +
   tight tiering** reduces how many accounts can ever reach DCSync rights; **non-DC replication alerting**
   detects the act.
6. **SID filtering** on the forest trust: it strips foreign/extra SIDs (including injected enterprise-admin
   SIDs) from authentication crossing the trust, so a forged ticket carrying those SIDs loses them at the
   boundary. (Selective authentication further limits which principals may authenticate at all.)
7. Example: an unobfuscated payload or a loud LSASS dump in Stage 2/4 generates an AMSI/EID-10 alert the
   SOC later correlates, so by the time you attempt the DCSync in Stage 6 the host/account is already under
   scrutiny and the replication alert is believed rather than dismissed. OPSEC debt is cumulative.
8. OSEP (and real clients) grade **stealth and reporting**, not just root. A chain that reaches EA while
   lighting up every egress sensor would be caught and evicted in a real environment; the finding is real
   but the tradecraft failed. Fix: HTTPS to a plausible host, randomised jitter, long sleep, separate
   exfil from C2.
9. An **enforced administrative tier model** (workstation/member admin creds can never authenticate to
   DCs). With it, the harvested member-host and SQL-service credentials cannot reach the DC, so Stages 6–7
   cannot be assembled regardless of the individual techniques. It makes much of the per-host privesc and
   lateral-movement effort moot — though Credential Guard, gMSA and SID filtering remain valuable
   defence-in-depth.
10. Because the chain's value to a client is the **actionable narrative**: the ordered path, the decision
    points, the dead ends, and one breaking control per phase, mapped to telemetry. Flags prove access was
    reached; the report is what lets the client remediate. A root with no narrative is a low-value
    deliverable — and the exam scores it as one.
