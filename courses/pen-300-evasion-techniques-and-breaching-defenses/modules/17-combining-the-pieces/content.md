# Combining the Pieces

Course: PEN-300, Module 17 · Level 300 · Capstone. This module has no new technique of its own. It is
where the sixteen modules before it stop being a list of tricks and become **one engagement**:
a single operator moving from "I have no access at all" to "I own every forest" without ever being
caught long enough to be evicted. The question the capstone answers is not *can you Kerberoast?* — you
learned that in Module 16 — but **in what order, against which host, with which evasion, and knowing
what the defender saw at each step, do the pieces fit together into a chain that holds?**

Every host in this module is one you own, built on your own hardware from a public, vulnerable-by-design
project (GOAD). There is no OffSec lab machine, no third-party target, and no real credential. The
offensive steps are written at the level of *decisions and public tools* — which tool, why, what it
costs you in telemetry — not as turnkey exploit scripts, because a working chain handed over whole is a
weapon, and because the skill the capstone tests is the sequencing, not the keystrokes you already have
from Modules 02–16.

**Detection-aware throughout.** Each phase below ends with *what a blue team would have seen* and *what
would have stopped you*. A chain that works but lights up every sensor is a failed OSEP answer; the
exam grades stealth and reporting, not just root. Treat the "blue view" paragraphs as the real payload
of this module.

## Learning objectives

By the end of this module you should be able to:

1. **Decompose a multi-host engagement into phases** — recon, initial access, local evasion, privilege
   escalation, credential access, lateral movement, domain/forest compromise — and state the *entry*
   and *exit* condition of each phase (what you must have before it, what you hand to the next).
2. **Sequence the Module 02–16 skills into a single kill chain**, choosing at each fork the technique
   that advances the objective at the lowest detection cost, and justifying the choice.
3. **Carry an operational state across hosts** — loot (hashes, tickets, keys), footholds (beacons,
   pivots), and OPSEC debt (artefacts left behind) — and reason about how a mistake in phase *n*
   surfaces as an alert in phase *n+2*.
4. **Pivot between network segments** that your initial foothold cannot reach directly, using
   living-off-the-land and tunnelled access rather than new inbound connections.
5. **Map each phase to MITRE ATT&CK and to the telemetry it generates**, and for every phase name the
   one control that would have broken the chain — the deliverable a client actually pays for.
6. **Write the engagement as a report**: attack path, decision points, dead ends, and prioritised
   remediation — not a transcript of commands.

## Background

### The chain as a state machine, not a checklist

A beginner thinks of an engagement as a bag of exploits: try them until one lands. An OSEP-level
operator thinks of it as a **state machine**. You are always in exactly one state, defined by *what you
currently hold*, and each action is a transition that must leave you in a strictly better state or it
is not worth the telemetry it costs.

```
          client-side exec            local admin               domain cred
 OUTSIDE ───────────────────▶ FOOTHOLD ──────────▶ LOCAL_SYSTEM ──────────▶ DOMAIN_USER
   │          (Mod 02/03)       │   (Mod 04/05/06/07)  │   (Mod 10/12)          │
   │                            │                      │                        │ (Mod 13/15/16)
   │                            │                      │                        ▼
   │                            │                      │                 DOMAIN_ADMIN ──┐
   │                            │                      │                        │        │ trust hop
   │                            └──── pivot (Mod 08) ──┴──── (Mod 09/14 Linux) ─┘        ▼ (Mod 16)
   └──────────────────────────────────────────────────────────────────────────▶ ENTERPRISE_ADMIN
```

The arrows are the Module 02–16 techniques. The capstone is learning **which arrow to take from each
state**, given a defender watching. The same loot has different value in different states: an NT hash
is nothing in `OUTSIDE`, a lateral-movement key in `LOCAL_SYSTEM`, and evidence of over-privilege in
the report at the end.

### Operational state you must track

Across a multi-host chain, keep an explicit ledger. Losing track of it is the single most common reason
a real engagement stalls:

| Category | Examples | Why it matters next phase |
|----------|----------|---------------------------|
| **Credentials** | NT hashes, AES keys, TGTs/TGSs, cleartext, DPAPI masterkeys | Decides whether the next hop is PtH, PtT, or overpass-the-hash |
| **Access** | shells/beacons per host, pivot tunnels, SOCKS proxies | Decides what you can *reach* without a new inbound connection |
| **Context** | which user/SYSTEM each session runs as, integrity level | Decides whether you can even attempt an action |
| **Recon** | BloodHound graph, trust map, service accounts, ACLs | Decides the *shortest* path, not just *a* path |
| **OPSEC debt** | dropped files, new services, cleared logs, noisy auth | Is what gets you caught two phases later |

### Why ordering is the whole game

Three concrete examples of sequencing that the capstone forces you to internalise:

- **Enumerate before you escalate.** Running BloodHound as an unprivileged domain user (Module 16)
  *first* often reveals a path that avoids local privilege escalation entirely — a Kerberoastable
  service account that is already `DCSync`-capable, say. Escalating locally when you did not need to is
  wasted noise.
- **Harvest before you move.** Dumping credential material (Module 12) on a host *before* you move
  laterally (Module 13) means your lateral step uses a legitimate credential and looks like normal
  admin activity, instead of an exploit.
- **Evade before you execute.** Staging an unobfuscated payload (skipping Modules 05–07) on a host with
  EDR burns the whole chain in one event. Evasion is not an optional polish; it is a precondition for
  every `exec` transition on a monitored host.

### The lab this module uses

The engagement runs on **GOAD (Game of Active Directory)** — a free, vulnerable-by-design,
multi-domain, two-forest AD lab you build on your own hardware. It gives you exactly the terrain the
capstone needs: several Windows hosts across trust boundaries, MSSQL servers, service accounts, bad
ACLs, delegation, and a child/parent trust plus a forest trust. The lab README pins versions and is
honest about the ~24 GB RAM this costs; a two-host "GOAD-Light" and a hand-built three-VM fallback are
given for smaller hardware. GOAD ships *no* initial-access vector (no user to phish), so the
client-side phase (Modules 02/03) is **simulated on a workstation VM you own** — you play the user who
opens the document. That boundary is called out honestly in the lab and answers.

## Phase walkthroughs

Each phase lists its **entry/exit state**, the **modules it draws on**, the **decision** the capstone is
testing, and the **blue view**. Commands are kept conceptual and point at public tools; the full, ordered
path for *this* lab is in `answers/README.md`.

### Phase 0 — Recon and planning (entry: `OUTSIDE`)

Before a single packet, decide the objective and the constraints. In a real engagement that is the
scope document; in the lab it is the Rules of Engagement you fill in (`lab/engagement/scope-and-roe.md`).
Externally, enumerate only what your scope allows: exposed services on the perimeter host, mail/web
surface, naming conventions. The exit condition is a **target hypothesis**: the service you will abuse
for initial access and the user population you will aim the client-side vector at.

- **Draws on:** general methodology; feeds every later module.
- **Decision tested:** can you state a *falsifiable* plan — "I will get exec via an Office macro run by a
  helpdesk user, who I expect to be local admin on workstations" — rather than scanning blindly?
- **Blue view:** external scanning is the single loudest thing you can do. A perimeter IDS (Module 08)
  and the firewall's connection logs see sweeps instantly. Enumerate narrowly, slowly, and only what the
  hypothesis needs.

### Phase 1 — Initial access (entry: `OUTSIDE` → exit: `FOOTHOLD`)

Get your first code execution as an unprivileged user on an internal host. The capstone vector is
**client-side**: a Microsoft Office document (Module 02) or a JScript/HTA/`.lnk` payload (Module 03)
that a user opens. In the lab you *simulate the user*: you build the lure on the attacker VM and open it
yourself on the workstation VM, which is honest about the fact that real delivery (mail gateway,
sandbox detonation, user susceptibility) cannot be reproduced on hardware you own.

- **Draws on:** Modules 02 (Office), 03 (JScript/HTA), and immediately 04–07 for the payload inside.
- **Decision tested:** which container (macro vs. HTA vs. LNK+script) survives the host's controls, and
  what the payload does on open — a direct beacon, or a stager that pulls the real implant.
- **Blue view:** this is where most chains die. The document hitting disk, Office spawning a child
  process (`winword.exe` → `powershell.exe`/`wscript.exe`), and the outbound connection are three
  separate, high-signal detections (Sysmon EID 1/11, ASR "Office child process" rule, proxy egress).
  Every one of them is a finding you will write up.

### Phase 2 — Local evasion and execution (entry: `FOOTHOLD`)

Your foothold runs inside a monitored user session. Before you do anything loud, make your execution
survivable: obfuscate/pack the payload (Module 05), defeat signature and heuristic AV (Module 06),
run in memory and migrate into a benign host process (Module 04), and bypass application whitelisting if
the host enforces AppLocker/WDAC (Module 07). Only then stage your real post-ex tooling.

- **Draws on:** Modules 04, 05, 06, 07.
- **Decision tested:** living-off-the-land (LOLBins, trusted signed binaries) vs. custom tooling —
  the OSEP instinct is to prefer LOLBins on a monitored host and reserve custom code for where you must.
- **Blue view:** AMSI scans of scripts, Defender/EDR on-write and on-exec scans, AppLocker 8003/8004
  events, Sysmon EID 7 (image load) and EID 8/10 (remote-thread/process-access) on injection. Process
  migration into `explorer.exe` hides the parent but creates a cross-process access event.

### Phase 3 — Egress and pivoting (entry: `FOOTHOLD`)

Your foothold can talk to the attacker, but the interesting hosts (the DCs, the SQL servers, the other
segment) usually cannot be reached from your box or cannot reach you back. Establish a tunnel that rides
an allowed protocol out (Module 08) and a pivot/SOCKS proxy *in* to the internal segment, so the rest of
the chain runs *through* the foothold rather than from new inbound connections.

- **Draws on:** Module 08 (DNS/HTTPS egress, domain fronting concepts, tunnelling).
- **Decision tested:** which egress channel blends with this network's real traffic, and whether to
  pivot at L3 (routed), L4 (port-forward) or L7 (SOCKS).
- **Blue view:** a proxy/NGFW sees the egress; a well-chosen channel (HTTPS to a plausible host, slow
  beacon jitter) blends, a greedy one (raw TCP, fast fixed-interval beacons, rare TLDs) stands out. The
  pivot itself creates east-west connections the internal IDS can baseline against.

### Phase 4 — Local privilege escalation (entry: `FOOTHOLD` → exit: `LOCAL_SYSTEM`)

Rise from your user to SYSTEM/administrator on the foothold host — but **only if recon says you need
it.** Often a mis-ACL'd service, an unquoted path, a writable `PATH` directory, or a token you can
impersonate is enough (Module 10). Sometimes you skip this phase entirely because a domain path is
shorter (see Phase 6).

- **Draws on:** Module 10 (Windows post-ex / privesc), Module 09 if the foothold is Linux.
- **Decision tested:** escalate locally *now* vs. move laterally with current creds and escalate on a
  softer host later.
- **Blue view:** service creation/modification (EID 4697/7045), new processes running as SYSTEM with an
  unusual parent, token manipulation. Potato-style abuse of `SeImpersonatePrivilege` is well-signatured.

### Phase 5 — Credential access (entry: `LOCAL_SYSTEM`)

With SYSTEM you can harvest the local credential stores (Module 12): LSASS memory, SAM, LSA secrets,
cached domain creds, DPAPI, and any Kerberos tickets in memory. This is the fuel for lateral movement.
Harvest *before* you move, so the next hop can use a real credential.

- **Draws on:** Module 12 (and Module 04 for how a dumper touches LSASS).
- **Decision tested:** which store yields a credential that is *usable on the next hop* — a cached
  domain-admin logon, a service account's AES key, a reusable NT hash — vs. a dead-end local account.
- **Blue view:** this is the loudest single action in the chain. A handle to `lsass.exe` with a
  memory-read `GrantedAccess` mask (Sysmon EID 10, the Module 12 headline detection), SAM-hive save via
  shadow copy or `reg save`, and Credential Guard either blocking or not. Where the lab host has
  `RunAsPPL`/Credential Guard on, you reason about the alternative (DCC2 offline, DPAPI, tickets).

### Phase 6 — Domain enumeration (entry: any domain credential)

The instant you hold *any* domain credential — even an unprivileged one from Phase 5 or even Phase 1 —
map the domain with BloodHound/SharpHound and PowerView (Module 16). The graph tells you the *shortest*
path to Domain Admin, which is frequently not "escalate on every host" but a single ACL edge,
Kerberoastable account, delegation primitive, or AD CS template.

- **Draws on:** Module 16 (enumeration half).
- **Decision tested:** read the graph correctly — distinguish a path that needs more access from one you
  can already walk.
- **Blue view:** SharpHound's LDAP and SAMR collection is a burst of directory queries from a
  non-admin host; EDR and AD auditing can flag the collection pattern. Throttle and scope it.

### Phase 7 — Lateral movement (entry: a usable credential → exit: access on a new host)

Move to the host the graph points at, using the credential form you hold: pass-the-hash,
overpass-the-hash, pass-the-ticket, or legitimate remote exec (WMI, WinRM, SMB/PsExec-style) in Windows
(Module 13), or SSH key / agent / trust abuse in Linux (Module 14). Prefer the quietest primitive that
works — a WinRM logon with a valid credential looks like admin life; a service-creation PsExec does not.

- **Draws on:** Modules 13 (Windows), 14 (Linux).
- **Decision tested:** match the movement primitive to the credential you actually have and to the
  target's logging.
- **Blue view:** logon type 3/9/10 events (4624), ticket requests (4768/4769), service creation on the
  target for PsExec-style exec, remote WMI/WinRM process creation. Pass-the-ticket shows a ticket with no
  matching 4768. Repeat Phases 5–7 per host as you spread.

### Phase 8 — Service and database abuse (entry: access to a SQL host)

GOAD's SQL servers are a first-class path, not a sideshow (Module 15). Abuse MSSQL links, `xp_cmdshell`,
trustworthy databases, and SQL-service-account impersonation to get code execution as the service
account — which is frequently privileged or trusted across the trust boundary. Database links can walk
you between hosts and even domains.

- **Draws on:** Module 15 (MSSQL), feeding Modules 13/16.
- **Decision tested:** whether the SQL path is shorter or quieter than the OS path to the same place.
- **Blue view:** `xp_cmdshell` enabling and execution, SQL audit logs, a SQL service spawning
  `cmd.exe`/`powershell.exe` — a textbook Sysmon EID 1 parent/child anomaly.

### Phase 9 — Domain compromise (entry: a path to privileged AD → exit: `DOMAIN_ADMIN`)

Walk the graph edge to domain dominance (Module 16): Kerberoast a privileged service account and crack
offline; abuse an ACL (GenericAll/WriteDacl) to reset a password or add yourself to a group; abuse
unconstrained/constrained/resource-based delegation; or abuse AD CS. The end state of the phase is
`DOMAIN_ADMIN` and, with it, `DCSync` to pull every hash in the domain — including `krbtgt`.

- **Draws on:** Module 16 (exploitation half), Modules 12/13 for using the result.
- **Decision tested:** pick the edge with the best stealth/reliability trade-off; Kerberoasting is quiet
  but needs a crackable password, ACL abuse is reliable but auditable.
- **Blue view:** 4769 TGS requests with RC4 for roasting, directory object changes (5136) for ACL abuse,
  a `DCSync`-style replication pull from a non-DC (4662 with the replication GUIDs) — the latter is one
  of the loudest and most reliable detections a mature SOC has.

### Phase 10 — Trust and forest compromise (entry: `DOMAIN_ADMIN` → exit: `ENTERPRISE_ADMIN`)

GOAD is multi-domain and two-forest on purpose. From one domain's DA, hop the trust: child→parent
escalation via the SID-history / golden-ticket-with-extra-SIDs concept, inter-forest abuse via trust
keys or foreign-group membership, and delegation across the trust (Module 16). The exit is control of
the other domains/forest — the capstone's final objective.

- **Draws on:** Module 16 (trusts), Module 12 (keys/tickets).
- **Decision tested:** which trust direction and transitivity actually permits the hop, and which key
  material you need to forge it.
- **Blue view:** forged tickets (golden/diamond) show anomalies in 4769 (lifetimes, encryption,
  mismatched PAC), cross-trust authentications appear where they never did before. A golden ticket with
  a bad lifetime is a classic hunt.

### Phase 11 — Persistence, collection, reporting (entry: `ENTERPRISE_ADMIN`)

Establish just enough persistence to survive a reboot or a single eviction without creating a second
loud artefact (Modules 10/12 concepts — golden ticket, AdminSDHolder, a hidden service), collect the
objective loot (the flags you placed in the lab), and then do the work that is actually graded: write
the engagement report. Attack path, every decision point, every dead end, and prioritised remediation
mapped to the blue view of each phase.

- **Decision tested:** can you turn the whole chain into a narrative a client can act on?
- **Blue view:** persistence is where attackers get caught *after* the fact; the quieter the
  persistence, the more the report should recommend proactive hunting for it.

## Tools reference

Public tools the learner installs; none shipped here. Pin versions in the lab.

| Tool | Phase | What it does | One-line example (conceptual) |
|------|-------|--------------|-------------------------------|
| **GOAD** (Orange Cyberdefense) | lab | Vulnerable multi-forest AD lab | `./goad.sh -t install -l GOAD -p virtualbox` |
| **NetExec (nxc)** | 1,5,7 | Swiss-army SMB/WinRM/MSSQL/LDAP | `nxc smb <range> -u u -p p` |
| **Impacket** | 5,7,9,15 | PtH/PtT, DCSync, MSSQL, PsExec-style exec | `secretsdump.py`, `mssqlclient.py`, `getST.py` |
| **BloodHound CE + SharpHound** | 6 | Graph the attack paths | collect, then query shortest path to DA |
| **PowerView / PowerSploit** | 6,9 | AD enumeration and ACL abuse from a session | enumerate ACLs, SPNs, trusts |
| **Rubeus** | 5,7,9,10 | Kerberos: roast, S4U, PtT, forge | `rubeus kerberoast` / `asktgt` / `s4u` |
| **mimikatz / pypykatz** | 5,10 | Credential + ticket operations (concept) | LSASS/DCSync/golden (reasoned here) |
| **Certipy** | 9 | AD CS enumeration and abuse | `certipy find` |
| **Chisel / Ligolo-ng** | 3 | Egress tunnel + pivot / SOCKS | `ligolo-ng` agent+proxy |
| **Covenant / Sliver / Mythic** | 1–11 | C2 to carry the beacon (pick one) | HTTPS listener + implant |
| **Ghostpack (SharpHound/Seatbelt/etc.)** | 2,6 | Host and domain recon in-session | `seatbelt -group=all` |

## Common pitfalls

- **Scanning before hypothesising.** A perimeter sweep on turn one is the loudest possible opening and
  usually unnecessary; the client-side vector rarely needs it.
- **Escalating locally when a domain edge was shorter.** Run BloodHound first. Over-escalation is wasted
  noise that shows up in the report as *your* findings against *you*.
- **Moving before harvesting.** Lateral movement with a credential you did not stop to collect means
  exploits instead of logons — louder and more fragile.
- **One channel for everything.** Using your loud C2 channel to also exfiltrate or to pivot concentrates
  all your signal in one place; separate concerns.
- **Forgetting the state ledger.** Losing track of which session is which user on which host is how
  operators fire an action they have no rights for and generate a failed-access alert.
- **Golden/forged tickets with default lifetimes.** The forge is trivial; a wrong lifetime or encryption
  type is the tell that gets it hunted. If you forge, forge correctly.
- **Treating the report as an afterthought.** OSEP (and real clients) grade the write-up. A root with no
  narrative and no remediation is a low-value deliverable.

## Detection and mitigation

The per-phase "blue view" paragraphs above *are* the detection content; collect them into a single
matrix in your report. The one-control-per-phase summary a defender would act on:

| Phase | One control that breaks the chain here |
|-------|----------------------------------------|
| 1 Initial access | ASR "block Office child process", attachment sandboxing, macro signing/blocking |
| 2 Evasion | EDR with AMSI + behavioural detection; WDAC in enforce mode |
| 3 Egress/pivot | Egress filtering + TLS inspection + east-west segmentation |
| 4 Local privesc | Least privilege, service-permission hardening, LSA/token hardening |
| 5 Cred access | Credential Guard + `RunAsPPL`, LSASS-access auditing (Sysmon EID 10) |
| 6 Enumeration | Tiered admin model limits what any one credential reveals; LDAP query baselining |
| 7 Lateral movement | Tiering, LAPS (unique local admin), SMB signing, disable NTLM where possible |
| 8 MSSQL | Disable `xp_cmdshell`, least-priv service accounts, link hardening |
| 9 Domain compromise | gMSA + strong SPN passwords, tight ACLs, AD CS template hardening, DCSync alerting |
| 10 Trust/forest | SID filtering on trusts, selective authentication, admin-tier separation per forest |
| 11 Persistence | Proactive hunting (golden tickets, AdminSDHolder, rogue services), `krbtgt` rotation |

The unifying mitigation is **tiering**: if a workstation admin credential can never reach a DC, most of
the chain above cannot be assembled no matter how good each individual technique is. Say that in the
report.

## Key takeaways

- The capstone tests **sequencing and stealth**, not individual exploits. You already have the exploits.
- Model your position as a **state machine** with an explicit loot/access/OPSEC ledger; every action
  must leave you strictly better off for the telemetry it costs.
- **Enumerate before you escalate, harvest before you move, evade before you execute.** Most chains die
  from violating one of these three.
- A mistake in phase *n* usually surfaces as an **alert in phase n+2** — OPSEC is cumulative.
- The deliverable is the **report**: path, decisions, dead ends, and one breaking control per phase.
- Every host here is **yours**; the one piece that cannot be reproduced on your own hardware (real
  phishing delivery) is simulated and called out honestly.

## Further reading

Public references only.

- MITRE ATT&CK — Enterprise matrix and the "chaining techniques" perspective: <https://attack.mitre.org/>
- GOAD (Game of Active Directory), Orange Cyberdefense: <https://github.com/Orange-Cyberdefense/GOAD>
- Microsoft, "Securing privileged access" / the administrative tier model:
  <https://learn.microsoft.com/security/privileged-access-workstations/>
- Microsoft, "Attack surface reduction rules reference":
  <https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference>
- SpecterOps, BloodHound documentation: <https://bloodhound.readthedocs.io/>
- The Hacker Recipes (AD attack reference): <https://www.thehacker.recipes/>
- MITRE ATT&CK techniques referenced by phase: T1566 (phishing), T1055 (process injection), T1027
  (obfuscation), T1218 (signed-binary proxy exec), T1090 (proxy/tunnel), T1003 (OS credential dumping),
  T1550 (use of alternate auth material), T1558 (Kerberos ticket abuse), T1484/T1134 (domain policy /
  token), T1482 (domain trust discovery).
