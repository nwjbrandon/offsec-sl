# Answers: Trying Harder (Mock OSEP Challenge)

Course: PEN-300, Module 18. **Do not read this until your clock has stopped.** This is one worked path
through the challenge, written the way an engagement report is written: the ordered chain, the decision at
each fork, the dead ends, how each *enabled defence* changed the approach, and a methodology debrief on the
time/points discipline the challenge is really testing. It is **not** the only path, and — exactly as in
Modules 02–16 and the Module 17 capstone — the offensive steps are kept at the level of *decisions, public
tools and telemetry*, not turnkey exploit scripts. The skill being graded is sequencing, adaptation and
reporting under a clock; you already have the keystrokes.

Hostnames follow GOAD v3 (`sevenkingdoms.local` / `north.sevenkingdoms.local` / `essos.local`); adapt to
your pinned checkout. Point values refer to `lab/scripts/flags.manifest`.

---

## How to read this

Each phase below gives: **state in → state out**, the **cheapest-flag reasoning** that chose it, the
**defence that bit** and the lane taken instead, the **proof** that scored, and the **blue view**. The
order shown is one sensible cheapest-first ordering; your run may differ and still be correct. What should
*not* differ is the method: hypothesis, one-variable retries, cost ceiling, HARD STOP, real-time notes.

---

## Phase 0 — Plan the scoreboard (state: OUTSIDE)

Before touching a key: the clock, the pass line, and a *draft flag order* go into
`engagement/objective-control.md`. The cheapest-first draft almost writes itself from the points table:
FLAG 1 (10, any session on the foothold) is the cheapest; FLAG 2 (10, local SYSTEM) follows once you are
on; FLAG 3 (20, SQL context) is reachable from the same member host; FLAG 4 (25) needs a domain path;
FLAG 5/6 (15 + 20) need the trust hops last. So the plan is roughly **1 → 2 → 3 → (enumerate) → 4 → 5 →
6**, with the standing rule that enumeration may re-order everything (a BloodHound edge might make FLAG 4
cheaper than FLAG 3).

- **Decision:** write a falsifiable plan, not "scan and see." Entry hypothesis: a `sevenkingdoms.local`
  user opens a crafted document on `castelblack`; that gives an unprivileged session there.
- **Blue view:** nothing yet — which is the point. External noise is deferred until the hypothesis needs it.

---

## Phase 1 — Initial access, around ASR (OUTSIDE → FOOTHOLD) · FLAG 1 (10)

**Cheapest-flag reasoning.** FLAG 1 is readable by any interactive session as the entry user — the single
cheapest point on the board — but it requires the foothold first, so Phase 1 *is* the FLAG-1 play.

**The defence that bit.** The Module-17 reflex — an Office macro that spawns `powershell.exe` — is dead
here: the ASR rule *block Office apps from creating child processes* (`D4F940AB…`) stops the spawn, and
Defender real-time + AMSI flags a naive macro body. This is the row-1 situation from the `content.md`
control→alternative table.

**The lane taken instead.** Change the *container*, not the volume (one variable). Options you learned in
Modules 02/03 that avoid an Office child-process spawn: an **HTA/JScript** lure (Module 03) executed by
`mshta`/`wscript` rather than from Office; a **`.lnk`**-based chain; or an in-document technique that
executes without Office spawning a scripting host. Whichever container you pick, the payload inside must
also survive AMSI/Defender (Phase 2's concern) — so the lure stages a minimal, obfuscated loader rather
than carrying a signatured implant. Because real delivery cannot be reproduced on your own hardware, **you
play the user**: open your lure on `castelblack` yourself. That boundary is called out honestly — on a real
engagement, user susceptibility and the mail gateway are variables you do not control.

- **State out:** interactive, unprivileged session as the entry domain user on `castelblack`.
- **Proof / FLAG 1:** read `foothold.proof` from the entry user's `Documents`; screenshot shows flag +
  `hostname`/`whoami` + IP in one frame. Bank it in the scoreboard.
- **Dead end worth knowing:** retrying the blocked macro with a different encoder is the classic
  rabbit hole — it changes the *payload* variable while leaving the *container* variable (the thing ASR
  actually blocked) untouched. The block was structural, not signature; only changing the container helps.
- **Blue view:** the lure on disk (Sysmon EID 11), the scripting host executing it (EID 1 with an unusual
  parent), the ASR *block* event if you tripped it first, and the first egress attempt. All report lines.

---

## Phase 2 — Survive enforcement (state: FOOTHOLD)

**The defence that bit.** On `castelblack` you now face Defender real-time, **AppLocker in enforce** (EXE/
Script/MSI/DLL) and **Constrained Language Mode**. A dropped `.exe` in a user-writable path is denied
(AppLocker 8004); full-language offensive PowerShell is neutered by CLM; a signatured tool is quarantined.

**The lane taken instead (rows 2–4 of the table).** Prefer **living off the land**: LOLBins and
allowed-path/signed execution (Module 07), trusted interpreters, and in-memory execution of obfuscated
code (Modules 05/06) that never touches a denied path as a file. Where you need more than CLM allows, run
compiled tooling from an *allowed* location or shift the action to a host/context where CLM does not apply.
AMSI handling (Module 06) is what keeps your in-memory stages from being read and blocked.

- **Decision:** on a monitored, enforced host, reach for the LOLBin before the custom binary every time;
  reserve custom code for where no LOLBin exists. The OSEP instinct is *quietest primitive that works.*
- **Proof:** a clean run of your post-ex tooling with **no** Defender block and **no** AppLocker 8004 for
  your actions, shown alongside the (quiet) telemetry. If a naive attempt was blocked first, keep that
  event — the contrast is a strong report finding.
- **Blue view:** AMSI scans, Defender on-write/on-exec, AppLocker 8003/8004, PowerShell script-block logs
  (now on), Sysmon EID 7 image loads, and EID 8/10 if you inject. Enforcement means your *failures* are as
  loud as your successes — one more reason to change one variable at a time.

---

## Phase 3 — Egress and pivot (state: FOOTHOLD)

**The defence that bit.** The outbound firewall baseline blocks arbitrary egress; only 443/53 leave, via a
path you control. The DCs and the far forest are unreachable from the foothold's interface. (Row 5.)

**The lane taken instead.** Establish C2/egress over the **allowed protocol** (HTTPS to a plausible host,
or DNS) — Module 08 — and stand up a **pivot/SOCKS** (Ligolo-ng or Chisel) so your attacker VM's tooling
reaches the internal GOAD segment *through* the foothold rather than via new inbound connections.

- **Decision:** which channel blends with this network's real traffic (slow-jitter HTTPS beats raw TCP on
  an odd port), and whether to pivot at L3/L4/L7. Separate your C2 channel from any bulk exfil so you do
  not concentrate all signal in one place.
- **Proof:** before/after reachability — from the attacker VM, an SMB/LDAP enumeration of a host that was
  unreachable *before* the pivot and reachable *after*, through the foothold.
- **Blue view:** the NGFW/proxy sees the egress; a well-chosen channel blends, a greedy one stands out.
  The pivot creates east-west connections an internal IDS can baseline.

---

## Phase 4 — Local SYSTEM + enumerate (FOOTHOLD → LOCAL_SYSTEM) · FLAG 2 (10)

**Cheapest-flag reasoning.** FLAG 2 needs local SYSTEM on `castelblack`. Before escalating, ask recon
whether you even need it — but here FLAG 2's 10 points *are* behind SYSTEM, and SYSTEM is also what lets
you attempt (and probably fail, see Phase 5) local credential access, so it is worth taking.

**The play.** Local privilege escalation per Module 10 — a mis-ACL'd service, unquoted path, writable
`PATH` dir, or an impersonation primitive if the SQL service runs here with `SeImpersonate`. Take SYSTEM,
read `system.proof`.

**Enumerate immediately.** The instant you hold *any* domain credential (even the unprivileged entry
user), run SharpHound/BloodHound (Module 16), throttled and scoped over the pivot. The graph re-prices the
board: it may show a Kerberoastable account with a path to DA that makes FLAG 4 cheaper than FLAG 3, or an
ACL edge you can walk now.

- **Proof / FLAG 2:** `system.proof` read as SYSTEM; one-frame screenshot.
- **Decision tested:** escalate now vs. move laterally and escalate on a softer host. Here SYSTEM is cheap
  and unlocks a flag, so take it; do **not** assume SYSTEM gives you domain creds (Phase 5).
- **Blue view:** service creation/modification (4697/7045), a SYSTEM process with an odd parent,
  `SeImpersonate` potato patterns (well-signatured). SharpHound's LDAP/SAMR burst from a non-admin host.

---

## Phase 5 — Credential access WITHOUT LSASS (state: LOCAL_SYSTEM)

**The defence that bit — the signature move of this challenge.** On the hardened host, the Module-17
headline play (read cleartext/NTLM from `lsass.exe`) is blocked three ways: **`RunAsPPL`** protects LSA,
**Credential Guard** isolates secrets, and the **ASR LSASS rule** (`9E6C4E1F…`) blocks the handle. A
naive dumper either fails to open LSASS or lights up Sysmon EID 10 and an ASR block. (Row 5 of the table.)

**The lane taken instead.** Reach domain credentials by a route that never touches LSASS memory:

- **Kerberoast** a service account (Module 16) and crack offline — needs a crackable password but is quiet
  and untouched by LSA protection.
- **AD CS abuse** (Certipy, Module 16) — if a vulnerable template exists, request a cert for a privileged
  principal and authenticate with it; `RunAsPPL`/Credential Guard are irrelevant to a stolen certificate.
- **DPAPI** masterkeys/secrets, **cached domain credentials (DCC2)** cracked offline, or **tickets** you
  can request/steal (overpass/pass-the-ticket) — ticket material and DPAPI are not LSASS reads.

- **Decision tested:** recognise *which* store the hardening left open and pick the one whose result is
  **usable on the next hop** (a service account's crackable hash, a cert that authenticates as an admin,
  a cached DA logon). This is exactly the "which row am I in?" reflex from `content.md`.
- **Blue view:** 4769 TGS requests with RC4 for roasting (a burst is the tell — throttle it); AD CS
  certificate-request anomalies; DPAPI access; offline cracking is invisible to the lab but the *capture*
  of the hashdb or cached creds is not.
- **Dead end worth knowing:** burning 90 minutes trying to defeat Credential Guard on the foothold is the
  textbook rabbit hole. The cost ceiling should fire first — the hardening *intends* LSASS to be closed;
  the points are behind roast/ADCS/tickets, not behind beating PPL.

---

## Phase 6 — Lateral movement to SQL + MSSQL abuse (→ SQL context) · FLAG 3 (20)

**Cheapest-flag reasoning.** With a reusable credential from Phase 5, FLAG 3's 20 points are one lateral
hop away. If your Phase-5 credential is the SQL service account itself (common when roasting
`svc_mssql`), FLAG 3 may be *cheaper* than FLAG 4 — re-price and take it first.

**The play.** Move to the MSSQL member (`castelblack` or `braavos`) with the credential *form* you actually
hold — pass-the-hash, overpass-the-hash, pass-the-ticket, or a clean WinRM/SMB logon (Module 13) — choosing
the quietest primitive that works (a valid-credential WinRM logon looks like admin life; a service-creation
PsExec does not). Then abuse MSSQL (Module 15): `xp_cmdshell`, database **links** (which can walk you
between hosts and even across the trust), and SQL-service-account impersonation, to get execution in the
SQL service context and read `sql.proof`.

- **Proof / FLAG 3:** `sql.proof` read in the SQL service context; screenshot includes
  `SELECT SYSTEM_USER` / `xp_cmdshell 'whoami'` + host.
- **Decision tested:** match the movement primitive to the credential you hold; and judge whether the SQL
  path is shorter/quieter than the OS path to the same place.
- **Blue view:** 4624 logon type 3/9/10; 4768/4769 ticket activity (pass-the-ticket shows a ticket with no
  matching 4768); service creation on the target for PsExec-style exec; `xp_cmdshell` enabling and a SQL
  service spawning `cmd.exe`/`powershell.exe` — a textbook EID 1 parent/child anomaly.

---

## Phase 7 — Domain compromise in sevenkingdoms.local (→ DOMAIN_ADMIN) · FLAG 4 (25)

**The play.** Walk the BloodHound edge to domain dominance (Module 16): the cracked Kerberoast result if
that account is privileged; an **ACL abuse** (GenericAll/WriteDacl → reset a password or add yourself to a
group); a **delegation** primitive (unconstrained/constrained/RBCD); or **AD CS**. Choose for stealth ×
reliability and justify it. End state: DA / `DCSync` in `sevenkingdoms.local`, from which you pull domain
secrets and read `da.proof` on the child DC path.

- **Proof / FLAG 4:** `da.proof` read with DA access on `winterfell`; one-frame screenshot.
- **Decision tested:** pick the edge with the best trade-off. Kerberoasting is quiet but needs a crackable
  password; ACL abuse is reliable but auditable (5136); `DCSync` is reliable but *loud*.
- **Blue view:** 4769 RC4 roast; 5136 object changes for ACL abuse; a `DCSync` replication pull from a
  non-DC (4662 with the replication GUIDs) — one of the most reliable detections a mature SOC has. State
  the single loudest event your chosen edge generated; that is a report line.

---

## Phase 8 — Trust and forest hop (→ ENTERPRISE_ADMIN / essos) · FLAG 5 (15) + FLAG 6 (20)

**The play (needs the full GOAD build).** From `sevenkingdoms.local` DA, hop the **child→parent** trust to
the forest root (`kingslanding`) — SID-history / golden-ticket-with-extra-SIDs reasoning (Module 16) — and
read `root.proof` as EA (**FLAG 5**). Then cross the **forest trust** into `essos.local` — trust-key abuse,
foreign-group membership, or delegation across the trust — to gain privilege on `meereen` and read
`essos.proof` (**FLAG 6**). The grading condition is that the `essos.local` privilege was obtained *only*
via the trust hop, so document the trust **direction and transitivity** you used and the forged-ticket /
trust-key reasoning.

- **Proof / FLAG 5, 6:** each read with the stated privilege; one-frame screenshots; note which trust and
  which key material enabled each.
- **Decision tested:** which trust direction/transitivity actually permits the hop, and which key material
  you need to forge it.
- **Blue view:** forged tickets (golden/diamond) show anomalies in 4769 (lifetimes, encryption, PAC
  mismatches); cross-trust authentications appear where they never did before. A golden ticket with a
  default lifetime is a classic hunt — forge *correctly* or do not forge.
- **Honest gap:** on GOAD-Light or the hand-built fallback there is no second forest. FLAG 5/6 are then
  **untested stretch goals** — say so plainly in the report. Honesty about non-reproducible scope is itself
  OSEP methodology and costs you nothing in a real exam done on real targets.

---

## Phase 9 — Report (the +10, and the actual grade)

Build the report from your notes' spine (one note per transition). Minimum: executive summary; ordered
attack path with all six flags and one-frame proofs; the phase → ATT&CK → telemetry → one-breaking-control
matrix (below); a decision log with at least one dead end per phase; prioritised remediation; and the
methodology debrief. A chain with no report is, on this challenge and on the exam, worth a fraction of its
points.

### Phase → ATT&CK → telemetry → one breaking control

| Phase | ATT&CK (rep.) | Telemetry generated | One control that breaks it here |
|-------|---------------|---------------------|---------------------------------|
| 1 Initial access | T1566 / T1204 | lure on disk, scripting-host child, ASR block, first egress | ASR Office-child-process + attachment sandboxing |
| 2 Evasion | T1027 / T1218 / T1055 | AMSI, Defender on-exec, AppLocker 8003/4, EID 7/8/10 | EDR behavioural + WDAC enforce + CLM |
| 3 Egress/pivot | T1090 / T1071 | proxy egress, east-west pivot connections | egress filtering + TLS inspection + segmentation |
| 4 Local privesc | T1068 / T1134 | 4697/7045, SYSTEM w/ odd parent, token abuse | least privilege + service-permission hardening |
| 5 Cred access | T1003 / T1558 / T1649 | 4769 RC4 burst, AD CS request anomaly, DPAPI access | `RunAsPPL` + Credential Guard (forced the pivot) + roast/ADCS alerting |
| 6 Lateral + MSSQL | T1021 / T1550 / T1505 | 4624 type 3/9/10, ticket use, `xp_cmdshell`, SQL→cmd | tiering + LAPS + disable `xp_cmdshell` + least-priv SQL |
| 7 Domain compromise | T1558 / T1484 / T1003.006 | 4769, 5136, 4662 replication (DCSync) | tiering + strong SPN pw/gMSA + tight ACLs + DCSync alerting |
| 8 Trust/forest | T1482 / T1558.001 | forged-ticket anomalies, new cross-trust auth | SID filtering + selective authentication + per-forest tiering |

The unifying remediation, as in Module 17, is **tiering plus closing the quiet lanes**: the hardening in
this lab made every quiet path expensive, which is *why* the chain, when it did succeed, generated loud,
baselineable telemetry at almost every step. A tier-separated environment where a member-host credential
can never reach a DC would have broken the chain between Phase 6 and Phase 7 regardless of technique skill.

---

## Methodology debrief (the real lesson)

- **Cheapest-first worked.** FLAG 1 and FLAG 2 (20 points) were bankable within the first couple of hours;
  that early score buys calm and makes the HARD STOP decision easy later.
- **The LSASS rabbit hole is the designed trap.** The hardening *intends* LSASS to be closed. Operators who
  did not set a cost ceiling lost hours trying to beat Credential Guard; operators who asked "which row am
  I in?" switched to Kerberoast/ADCS inside the ceiling and kept scoring.
- **One variable per retry is hardest under stress.** Phase 1 and Phase 2 are where panic-changing three
  things at once wastes the most time and generates the most telemetry. Slow is smooth; smooth is fast.
- **The HARD STOP is the exam.** If you were at/over your pass line at clock − 4 h, stopping new attacks to
  gather proofs and tidy notes is what converts points-in-principle into points-in-the-report. More than
  one real candidate has owned the forest and failed the exam by not writing it up.
- **Honest gaps don't cost points on the exam** (your flags are real there) and shouldn't cost you here —
  document untested stretch goals (FLAG 5/6 on small builds) rather than pretending.

---

## Self-check quiz

1. You have no flags yet and hold only an unprivileged session on the foothold. The board has FLAG 1 (10,
   readable by you now), FLAG 3 (20, needs SQL context) and FLAG 4 (25, needs DA). Which do you attempt
   next, and why?
2. Your Office-macro lure is blocked and the block event names the ASR "Office child process" rule. Name
   the *one variable* you should change for the next attempt, and name one you should **not** change.
3. On the hardened foothold you cannot read LSASS (PPL + Credential Guard + the ASR LSASS rule). List three
   distinct routes to a *reusable domain credential* that do not touch LSASS memory.
4. Why is "attack the cheapest unclaimed flag" better than "attack the most interesting host," expressed in
   terms of the exam's scoring?
5. AppLocker is in enforce mode and your `.exe` in `C:\Users\...\Downloads` is denied (event 8004). Give two
   conceptually different ways to still execute code on that host without disabling AppLocker.
6. You are 90 minutes into a lead with no state change, you have changed three things since the last note,
   and you are re-reading the same `nxc` output hoping it changed. What are these signals, and what are the
   two things you do now?
7. What exactly must be visible in a single frame for a flag screenshot to count as proof, and why does a
   screenshot of only the flag string score zero?
8. Explain the "HARD STOP at clock − 4 h" rule. What failure mode does it prevent, and why can owning the
   whole forest still fail the exam without it?
9. On GOAD-Light you cannot reproduce the forest trust, so FLAG 5 and FLAG 6 are unreachable. What do you
   write in the report, and why is that the correct OSEP answer rather than a loss?
10. For the loudest step in your chain (say a `DCSync`), name the specific telemetry it generates and the
    one control a defender should implement — i.e. turn your attack into a report finding.

### Answers

1. **FLAG 1.** It is the cheapest unclaimed point and is readable with the access you already hold; FLAG 3
   and FLAG 4 require access you do not yet have. Points-per-hour says take the reachable point now and bank
   it before chasing access you have to build.
2. Change the **container/technique** (e.g. HTA/JScript/LNK that does not make Office spawn a child
   process), because the ASR rule blocked the *structure* (Office → child), not a signature. Do **not**
   just change the macro's encoder/payload — that leaves the blocked variable untouched and teaches you
   nothing.
3. Any three of: **Kerberoast** a service account and crack offline; **AD CS** abuse (request a cert for a
   privileged principal and authenticate with it); **DPAPI** masterkeys/secrets; **cached domain creds
   (DCC2)** cracked offline; **ticket** theft/forging (overpass/pass-the-ticket). None of these read LSASS
   memory, so PPL/Credential Guard do not stop them.
4. The exam is scored against a threshold, and every flag's points are fixed regardless of how
   interesting or hard the host was. A quick cheap flag and a slow interesting one pay the same points;
   cheapest-first maximises points per hour and gets you over the pass line soonest, after which you can
   choose to stop safely.
5. Any two conceptually distinct: **LOLBin / signed binary** execution from an allowed path; **in-memory
   execution** of code that never lands as a denied file; execution from a **default-allowed location**
   (`%ProgramFiles%`/`%WINDIR%`) you can write to; abusing a **trusted interpreter** permitted by policy.
   The point is to use a lane AppLocker's rules allow, not to fight the deny.
6. They are the classic **rabbit-hole tells** (past the cost ceiling with no state change, multiple
   variables changed so results are uninterpretable, re-reading stale output). You (a) **reset to your last
   known-good state** using your notes, and (b) **take the next-cheapest flag instead**, coming back to this
   lead later — often it is trivial once a different flag grants new access.
7. One frame must show the **flag value**, the **host identity** (`hostname` + IP) and your **execution
   context** (`whoami`/`id`/`SELECT SYSTEM_USER`). A bare flag string proves nothing about *where* or *as
   whom* you read it, so a grader cannot credit it — exactly the exam's rule, and it loses points you
   actually earned.
8. At clock − 4 h, if you are at/over the pass line you stop starting new attacks and switch to
   proof-gathering and note-tidying. It prevents the failure mode of chasing "one more flag" until time runs
   out with proofs uncollected and the report unwritten. The report is graded and proofs must be present,
   so a full compromise with no written-up, proven flags scores a fraction of its points — you can own
   everything and still fall under the pass line.
9. You document FLAG 5/6 as **untested stretch goals**, state plainly that your build (GOAD-Light) has no
   second forest to reproduce the trust hop, and describe the *approach* you would have taken. Honesty about
   what scope you could and could not reproduce is core OSEP methodology; on the real exam your flags are
   real, so the habit that matters is accurate, non-inflated reporting — claiming an unproven flag is worse
   than omitting it.
10. Example (`DCSync`): it generates a **directory replication pull from a non-DC — event 4662 with the
    DS-Replication-Get-Changes GUIDs** (and no corresponding legitimate DC). The control: **alert on
    replication rights used by non-DC principals and tighten who holds `GetChanges`/`GetChangesAll`**, under
    an overall tiered-admin model. Phrasing it this way is exactly what turns your root into a client finding.
