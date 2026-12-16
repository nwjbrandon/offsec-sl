# Trying Harder

Course: PEN-300, Module 18 · Level 300 · Final challenge. Module 17 taught you to *assemble* the pieces
with hints at every fork. This module takes the hints away. It is not a new technique module — you already
have every technique you need from Modules 02–16, and you proved you can chain them in Module 17. What is
left is the thing the OSEP exam actually measures: can you do it **under a clock, against hosts with their
defences switched on, with no walkthrough, without burning two days in a rabbit hole, and still hand back a
report?**

"Try Harder" is OffSec's house motto, and it is easy to mistake for "bang your head against the wall
longer." It means the opposite. It means **structured persistence**: form a hypothesis, test it cheaply,
and when it fails, change *something specific* rather than re-running the same attack louder. The operators
who pass the exam are not the ones who know the most exploits; they are the ones who waste the least time on
the wrong one. This module is a short orientation on that discipline — exam strategy, methodology,
note-taking, time management, and the mindset — wrapped around a self-scored challenge you run on your own
hardened lab (`lab/README.md`). There is no new payload to learn here. There is a way of *working* to learn.

> **This module has no OffSec lab machine and no third-party target.** The challenge runs on the same
> learner-owned GOAD lab as Module 17, with its defences deliberately re-enabled by a hardening script you
> run. Every host is a VM you own. The offensive content stays at the level of *decisions, public tools and
> telemetry*, exactly as in Module 17 — the skill this module tests is judgement under pressure, not new
> keystrokes.

## Learning objectives

By the end of this module you should be able to:

1. **Run a time-boxed engagement end to end** against a defended multi-host, two-forest lab, from no access
   to both forests, without a walkthrough and without exceeding a self-imposed clock.
2. **Apply a points-and-objectives model** (as the OSEP exam does) to decide *what to attack next* — always
   the move with the best points-per-hour, not the most interesting one.
3. **Adapt a known chain when a defence blocks it** — recognise which control stopped you (ASR, AppLocker
   enforce, Defender real-time, Credential Guard, `RunAsPPL`, Constrained Language Mode) and pivot to the
   technique class that control does *not* cover, rather than retrying the blocked one.
4. **Keep exam-grade notes in real time** — a screenshot and command log good enough to reconstruct the
   whole chain into a report after the clock stops, including every credential, host and proof.
5. **Recognise and escape a rabbit hole** — set a cost ceiling per lead, and know the signals that say
   "reset to your last good state and take a different edge."
6. **Write the engagement report as the graded deliverable**, mapping each phase to MITRE ATT&CK, the
   telemetry it generated, and the one control that would have stopped it.

## Background

### What "exam-style" changes versus Module 17

Module 17 was a guided capstone: the brief told you, phase by phase, what to do next and what the blue team
would see. This module removes that scaffolding on purpose, and it turns on defences that Module 17 let you
leave at baseline. Three things are different, and all three are the point:

| | Module 17 (capstone) | Module 18 (challenge) |
|--|----------------------|------------------------|
| **Guidance** | Ordered stages with per-stage hints | A target list, a points table, and "go" |
| **Defences** | Telemetry on, enforcement optional | Defender real-time, ASR block, AppLocker enforce, `RunAsPPL`/Credential Guard **on** |
| **Pressure** | Untimed, reset freely | Self-imposed clock + a points threshold to "pass" |
| **Deliverable** | Report of a chain you were walked through | Report of a chain **you** sequenced under the clock |

The techniques are identical. What changes is that nothing tells you the order, and several of the quiet
paths you used in Module 17 are now blocked — so you must *choose* the path the enabled control does not
cover. That choice, made quickly and correctly, is the entire skill of this module.

### The points model: attack the scoreboard, not the network

The OSEP exam is scored. You do not need to own everything; you need to cross a points threshold within the
time box and hand in a report. This single fact should reshape how you work. The challenge lab mirrors it:
six proof flags worth 100 points total, a report worth a further 10, and a "pass line" you set before you
start (the lab suggests 80 of 100 plus a complete report).

The discipline this forces:

- **Always know the cheapest unclaimed point.** Before every action, ask: *of the flags I have not yet
  taken, which is reachable with the access I already hold, at the lowest time and detection cost?* Take
  that one. A 10-point foothold flag you can grab in ten minutes beats a 25-point domain flag you have no
  path to yet.
- **Partial credit is real.** A host you half-compromised is worth a note and sometimes a flag; it is never
  worth refusing to move on. Bank what you can prove, then continue.
- **Points per hour is the only metric.** A beautiful custom exploit that takes six hours and a LOLBin that
  takes twenty minutes are worth the *same* points. The exam does not grade elegance.

```
   Lead evaluation loop (run this before every action):

   ┌─ What state am I in? (what do I currently hold — creds, access, context)
   │
   ├─ What is the cheapest unclaimed flag reachable from here?
   │
   ├─ What is my hypothesis for reaching it, and what single cheap test confirms it?
   │        │
   │        ├─ test passes ─▶ execute, bank the proof + notes, loop
   │        │
   │        └─ test fails  ─▶ which DEFENCE or missing-access caused it?
   │                 │
   │                 ├─ defence  ─▶ switch to a technique class that control doesn't cover
   │                 └─ no path  ─▶ shelve this flag, take the next-cheapest, come back later
   │
   └─ Cost ceiling hit on this lead? ─▶ reset to last good state, pick a different edge
```

### The "Try Harder" mindset, precisely

Persistence without structure is just thrashing. Structured persistence has a shape:

- **Hypothesis before action.** "This SQL service account is probably a sysadmin on the linked server"
  is a hypothesis you can test in one query. "Let me try stuff on the SQL box" is not.
- **Change one variable per retry.** If a payload is caught, the next attempt changes exactly one thing —
  the container, the encoder, the parent process, the execution host — so that success or failure *tells
  you something*. Re-running the identical attack learns nothing and adds telemetry.
- **A cost ceiling per lead.** Decide up front how long a lead gets (the lab suggests ~90 minutes). When
  you hit the ceiling with no progress, that is data: the lead is probably wrong, or you are missing a
  prerequisite you should get elsewhere first. Shelve it.
- **Reset to a known good state, not to zero.** When a host's defences catch you repeatedly, the answer is
  rarely "start over." It is "go back to the last state I can prove I held, and take a different edge from
  there." Your notes are what make this possible.

### Which Module-17 quiet path each enabled defence takes away

The hardening script turns on controls that were optional in Module 17. Each one closes a specific lane and
forces you to the alternative you also learned. Internalising this table *is* the module:

| Enabled control | Module it maps to | The lane it closes | The lane you take instead |
|-----------------|-------------------|--------------------|---------------------------|
| ASR "block Office child process" | 02 | Macro → `powershell.exe` child | Different container (HTA/JScript/LNK, Mod 03) or in-doc technique that avoids the child spawn |
| Defender real-time + AMSI | 05/06 | Dropping a known-signatured payload / plain scripts | Obfuscation + in-memory execution; AMSI handling (Mod 06) |
| AppLocker **enforce** (exe/script/msi/dll) | 07 | Running an arbitrary binary or script from a user-writable path | LOLBins, signed/allowed-path execution, trusted interpreters (Mod 07) |
| PowerShell Constrained Language Mode | 07 | Full-language offensive PowerShell | CLM-safe tradecraft, compiled tooling run via an allowed path, or a different host |
| `RunAsPPL` + Credential Guard | 12 | Reading cleartext/NTLM from LSASS memory | Kerberoast + crack, DPAPI, cached DCC2 offline, ticket theft, AD CS (Mods 12/16) |
| Egress filtering (443/53 only) | 08 | Arbitrary outbound C2 ports | Egress over the allowed protocol + an internal pivot (Mod 08) |

When something fails on the challenge, your first question is **"which row of this table am I in?"** The
answer names the lane you should already be switching to. That is what "Try Harder" looks like in practice:
not harder, but *sideways into the lane the control doesn't watch.*

### Note-taking is not optional — it is the deliverable's raw material

On the exam, the two days of hacking produce nothing of value if you cannot reconstruct them into a report.
Treat notes as a first-class activity, not a chore you do at the end:

- **Capture as you go, not after.** Every meaningful command and its output, every credential (where you
  got it, what form, which host it works on), every flag (value, host, path, the access that read it), and
  a screenshot at each state transition. After the clock stops, memory is gone; the log is all you have.
- **One note per state transition.** When you move from `FOOTHOLD` to `LOCAL_SYSTEM`, write the transition:
  what you held before, the action, what you hold now, the telemetry it generated. This is the report's
  spine and the thing that lets you reset to a known good state.
- **Screenshots must prove, not decorate.** A proof screenshot shows the flag value, the host identity
  (`hostname`/`whoami`/IP), and your context, in one frame. A screenshot that shows only the flag string
  proves nothing to a grader.
- **Keep a loot ledger** (the same five-column one from Module 17: credentials, access, context, recon,
  OPSEC debt). Under time pressure this is what stops you firing an action you have no rights for.

## Methodology walkthroughs

This module teaches no new attack. The "walkthroughs" below are of the *work*, not of exploits. Each is a
habit the exam rewards.

### Time-boxing a 100-point run

Map the clock before you touch a key. A worked split for a self-imposed two-day sprint (adapt to your own
box):

```
  Hour 0.0–0.5   Setup check: lab hardened, flags planted, telemetry on, notes template open, ROE signed
  Hour 0.5–2.0   Recon + plan: external surface, target hypothesis, draft the flag-order plan
  Hour 2.0–X     Execute the plan, cheapest-flag-first, cost ceiling per lead, bank proofs as you go
  ...            Take a real break every ~3 hours — tired operators rabbit-hole
  Clock − 4h     HARD STOP on new attacks if you are at/over the pass line; switch to proof-gathering
  Clock − 0h     Stop hacking. Everything after this is report.
  + up to 24h    Write the report from your notes (the exam gives you a separate reporting window)
```

The single most important line is **"HARD STOP on new attacks."** Operators fail the exam not by missing a
flag but by chasing one more flag past the point where they had already passed, and then running out of time
to *write up the flags they did get*. Points you cannot prove in the report do not count.

### Recognising and escaping a rabbit hole

A rabbit hole has tells. Learn to feel them:

- You have changed more than one variable per retry and lost track of which mattered.
- You are past your cost ceiling on this lead with no state change.
- You are re-reading the same enumeration output hoping it says something new.
- You have stopped taking notes because "I'll fix it once it works."

When two or more are true, stop. Reset to your last good state, look at the points table, and take the
**next-cheapest** flag instead. The shelved lead is often trivial once you have the access a *different*
flag hands you — which is exactly why cheapest-first ordering beats most-interesting-first.

### Turning the run into the report

The report is graded, so build it from the spine you already wrote (one note per transition). Minimum
structure, same as the Module 17 engagement report plus a time/decision debrief:

1. **Executive summary** — what you achieved, in business terms, and the single worst finding.
2. **Attack path** — the ordered chain, every flag in order, with proof screenshots.
3. **Per-phase table** — phase → MITRE ATT&CK ID → telemetry generated → the one control that breaks it.
4. **Decision log** — at each fork, which edge you took and why; at least one dead end and what it taught.
5. **Prioritised remediation** — the defender's to-do list, highest-impact first (tiering usually tops it).
6. **Methodology debrief** (the Try-Harder bit) — where you rabbit-holed, where cheapest-first paid off,
   what you would do differently under the clock.

## Tools reference

No tools ship with this module. You use the exact toolkit from Module 17 (NetExec, Impacket, BloodHound CE,
Rubeus, Certipy, mimikatz/pypykatz concepts, Chisel/Ligolo-ng, a C2 of your choice, Ghostpack). What this
module adds is **process tooling**, which matters more here than any exploit:

| Tool | Purpose in the challenge | Note |
|------|--------------------------|------|
| A note system (Obsidian, CherryTree, Markdown, KeepNote) | Real-time command/credential/flag log | Pick one before you start; practise it |
| A screenshot tool with annotation (Flameshot, Greenshot, built-in) | Proof capture at each transition | One frame must show flag + host + context |
| A loot ledger (a table — even a text file) | Track creds/access/context/recon/OPSEC debt | The Module 17 five-column table |
| A timer / Pomodoro | Enforce the clock, cost ceilings, and breaks | The discipline the exam actually tests |
| A report template | So writing starts from structure, not a blank page | Reuse the six-section skeleton above |
| `harden-lab.ps1` (provided) | Turns the lab's defences **on** before you start | Benign config only; this is the "defended" in the brief |

## Common pitfalls

- **Treating the clock as infinite.** Untimed practice in Module 17 does not build the "HARD STOP" reflex.
  If you do not rehearse stopping to write up, you will not do it on the exam.
- **Attacking the most interesting host instead of the cheapest flag.** Interest is not points. The
  scoreboard does not care which box was fun.
- **Retrying a blocked payload louder.** A defence block is information: it names the lane to leave. Change
  the technique *class*, not the volume.
- **One-variable discipline forgotten under stress.** Changing three things at once when a payload is caught
  means the next result teaches you nothing. Slow down to change one.
- **Notes left for "later."** Later is after the clock stops, when you cannot reconstruct the LSASS-blocked
  pivot you did at 2 a.m. No note, no report line, no points.
- **Proof screenshots that do not prove.** Flag string alone is not proof; grader needs host + context in
  frame. This loses real, already-earned points.
- **Rabbit-holing a 25-point flag while three 10-point flags sit unclaimed.** Cheapest-first almost always
  beats hardest-first on points per hour.
- **No break for eight hours.** Fatigue is how you miss the obvious edge and chase the wrong one. Scheduled
  breaks are part of the method, not a reward.

## Detection and mitigation

The challenge runs with defences **on**, so each phase generates real telemetry; collect it into the same
phase → control matrix you built in Module 17 (that matrix is reproduced in `answers/README.md` for this
run). The module-18-specific point is the inverse: the *defender's* "Try Harder" is **making an attacker's
cheapest lane expensive at every fork**. If every quiet path is closed, the attacker is pushed toward loud
paths that your telemetry already catches — which is the whole argument for defence in depth and tiering:

| Enabled control (in this lab) | What it forces the attacker to do | What that then exposes |
|-------------------------------|-----------------------------------|------------------------|
| ASR Office-child-process block | Change initial-access container | More unusual on-disk artefacts to detect |
| AppLocker enforce + CLM | Use LOLBins / signed binaries | Anomalous LOLBin usage, which is baselineable |
| `RunAsPPL` + Credential Guard | Abandon LSASS reads for roast/DPAPI/ADCS | 4769 RC4 roast bursts, AD CS request anomalies |
| Egress filtering | Tunnel over 443/53 + pivot | East-west and egress patterns an NGFW can baseline |

The unifying remediation remains **tiering plus closing the quiet lanes**: a defended host does not stop a
skilled attacker, but a *tier-separated, lane-closed* environment forces every move into your sensors'
field of view. Say that in the report.

## Key takeaways

- This module tests **judgement under a clock**, not new exploits. You already have the exploits.
- **Attack the scoreboard:** always take the cheapest unclaimed flag; points per hour is the only metric.
- A defence block **names the lane to leave** — switch technique class, do not retry louder. Learn the
  control → alternative table cold.
- **Structured persistence:** hypothesis, one variable per retry, a cost ceiling per lead, reset to a known
  good state. That is what "Try Harder" actually means.
- **Notes are the deliverable's raw material** — capture proofs and transitions in real time or the points
  evaporate when the clock stops.
- **HARD STOP before the clock ends.** An unwritten flag is not a flag. The report is graded.
- Every host is **yours**; the one unreproducible piece (real phishing delivery) is simulated and called out
  honestly, exactly as in Module 17.

## Further reading

Public references only.

- OffSec, "Try Harder" and the OSEP exam guide (official exam structure and points concept):
  <https://help.offsec.com/hc/en-us/articles/360046904731-OSEP-Exam-Guide>
- MITRE ATT&CK — Enterprise matrix: <https://attack.mitre.org/>
- GOAD (Game of Active Directory), Orange Cyberdefense: <https://github.com/Orange-Cyberdefense/GOAD>
- Microsoft, "Attack surface reduction rules reference":
  <https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference>
- Microsoft, "AppLocker" and "Windows Defender Application Control":
  <https://learn.microsoft.com/windows/security/application-security/application-control/>
- Microsoft, "Protect derived domain credentials with Credential Guard" and "Configuring additional LSA
  protection" (`RunAsPPL`):
  <https://learn.microsoft.com/windows/security/identity-protection/credential-guard/>
- Microsoft, "Securing privileged access" (the administrative tier model):
  <https://learn.microsoft.com/security/privileged-access-workstations/>
- The Hacker Recipes (AD attack reference): <https://www.thehacker.recipes/>
- MITRE ATT&CK techniques referenced across the run: T1566 (phishing), T1055 (injection), T1027
  (obfuscation), T1218 (signed-binary proxy exec), T1090 (proxy/tunnel), T1003 (OS credential dumping),
  T1550/T1558 (alternate auth material / Kerberos abuse), T1484/T1134 (domain policy / token), T1482
  (domain trust discovery), T1505/T1649 (persistence / stolen certificates).
