# Threat Actor Landscape Overview

Course: TH-200, Module 02 · Level 200 (OSTH) · Defensive.

Module 01 gave you the **hunt loop** — the idea that threat hunting is *proactive* and
*hypothesis-driven*: you form an idea of what an adversary might be doing in your estate, turn
it into something testable against your telemetry, and go look, whether or not an alert ever
fired. That module left one question open: **where do good hypotheses come from?** A hunt that
starts with "let me grep for something weird" wanders. A hunt that starts with *"actors like the
ones who target firms like ours phish a macro that spawns PowerShell — do we see an Office app
parenting `powershell.exe`?"* has direction, a success condition, and an ATT&CK mapping before
you run a single query.

This module answers that question. It is mostly **knowledge**: who the adversaries are, what
drives them, and the vocabulary the whole field uses to describe them — **MITRE ATT&CK**, the
**Pyramid of Pain**, the **Diamond Model**, the three **levels of threat intelligence**, and the
crucial distinction between **TTPs and IOCs**. Then it makes that knowledge operational with the
one skill this course keeps coming back to: **translating a threat-actor profile into concrete,
testable hunting hypotheses** and hunting them. The lab is an **intelligence-to-hypothesis**
exercise — you are handed a synthetic actor profile and a small pile of synthetic telemetry, and
you must derive the hypotheses and find (or rule out) each TTP, mapped to ATT&CK.

> **Scope and honesty.** Everything here is **original training material**. The one actor we
> study in depth — **"SCARLET MINNOW"** — is **fictional**: a composite built only from
> **publicly documented** ATT&CK techniques (every one cited by its public ID), containing no
> classified, proprietary or genuinely attributable intelligence. Where this module names real
> ransomware families or technique IDs, it points you at public references (MITRE ATT&CK, CISA
> advisories) and does not reproduce any vendor's or OffSec's proprietary reporting. The lab
> runs **fully offline** against fabricated logs on a machine you own; all addresses are RFC1918
> or RFC5737 TEST-NET and resolve to nothing, and the "malicious" command lines are benign
> strings *shaped like* the techniques. **Be honest about attribution:** naming the actor behind
> an intrusion is an assessment with a confidence level, never a fact your telemetry proves — a
> theme we return to throughout.

## Learning objectives

By the end of this module you should be able to:

1. **Classify** threat actors by type (commodity/criminal, ransomware affiliate, APT/state,
   hacktivist, insider) and explain how each one's **motivation** changes what they do in a
   network — and therefore what you hunt for.
2. **Navigate the MITRE ATT&CK model** fluently: distinguish **tactics** (the adversary's goal)
   from **techniques/sub-techniques** (how they achieve it), and read a technique page for its
   procedure, data sources and detections.
3. **Distinguish TTPs from IOCs** and place both on the **Pyramid of Pain**, explaining why a
   hunt built on behaviour is more durable than one built on atomic indicators.
4. **Use the Diamond Model** and the three **levels of threat intelligence** (strategic /
   operational / tactical) to structure what you know about an adversary.
5. **Translate a named actor/technique profile into testable hunting hypotheses**, each with a
   data source, a query, a success condition and an ATT&CK mapping.
6. **Run the hunts** against telemetry: confirm or exclude each TTP, separate true activity from
   benign look-alikes, and reason honestly about **attribution limits**.

## Background

### Why a threat hunter studies adversaries at all

A defender has finite time and infinite things that *could* be wrong. Studying the threat
landscape is how you spend that time well: it tells you **which** behaviours are worth hunting
**first**, given who actually attacks organisations like yours. This is the difference between
*threat-informed* defence and generic hardening. You are not trying to memorise actor names for
trivia; you are building a prioritised list of **behaviours to go look for**.

The chain this module teaches runs left to right:

```
 WHO & WHY            WHAT THEY DO              HOW WE DESCRIBE IT        WHAT WE DO
 ┌───────────┐  →   ┌──────────────┐    →    ┌────────────────┐   →   ┌──────────────┐
 │ actor type│      │  TTPs        │         │ ATT&CK / Diamond│       │ hypotheses   │
 │ motivation│      │  (behaviour) │         │ Pyramid of Pain │       │ + hunts      │
 └───────────┘      └──────────────┘         └────────────────┘       └──────────────┘
   intel: strategic      operational                  tactical  ───────────► telemetry
```

### Threat-actor types and motivations

Motivation is the single most useful thing to know about an adversary, because it predicts
behaviour. A smash-and-grab extortion crew and a patient espionage team behave *differently* in
your network, so you hunt for different things.

| Type | Motivation | Characteristic behaviour | What you hunt |
|------|------------|--------------------------|---------------|
| **Commodity / crimeware** | Money, at scale, untargeted | Mass phishing, info-stealers, loaders, botnets; noisy | Known-bad deliveries, loader C2, credential theft |
| **Criminal / ransomware affiliate** | Money via extortion | Fast intrusion → escalate → steal data → encrypt; heavy **LOLBin** use | Hands-on-keyboard discovery, lateral movement, shadow-copy deletion |
| **APT / state-sponsored** | Espionage, strategic advantage, sometimes sabotage | Patient, stealthy, custom tooling, long dwell, careful OPSEC | Low-and-slow C2, living-off-the-land, valid-account abuse, staged exfil |
| **Hacktivist** | Ideology, publicity | Defacement, DDoS, leak-and-shame | Public-facing exploitation, data staging before a dump |
| **Insider** | Grievance, money, coercion | Legitimate access abused; little or no malware | Anomalous access to data, unusual egress, off-hours activity |

Two warnings. First, these categories **blur**: ransomware affiliates buy access from
commodity-malware operators, and states sometimes use criminal crews as proxies. Second,
**sophistication is not the same as impact** — a moderately skilled ransomware affiliate using
nothing but built-in Windows tools can shut down a hospital, while a very advanced APT may sit
quietly for a year. Hunt the behaviour that matches *your* risk, which the next section helps you
name precisely.

#### Ransomware and APTs — the two the course foregrounds

TH-200 (and the OSTH exam) foregrounds **ransomware groups** and **APTs** because they bracket
the problem. Public reporting on families such as **LockBit**, **CLOP** and **BlackCat/ALPHV**
(see CISA's #StopRansomware advisories, linked in *Further reading*) shows a recurring **affiliate
model**: a core group licenses the ransomware, and many affiliates carry out intrusions with
shared playbooks. That is good news for a hunter — if the *playbook* (the TTPs) is stable even as
IOCs churn, a behaviour-based hunt keeps working across campaigns. APTs sit at the other end:
better OPSEC, more living-off-the-land, longer dwell, which is exactly why Module 06's
**IoC-independent, behavioural** hunting exists.

### MITRE ATT&CK: the shared map of adversary behaviour

ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is the field's shared vocabulary.
Learn its three-level structure cold:

- **Tactic** — the adversary's *goal*, the "why" of an action. There are ~14 Enterprise tactics,
  and they read roughly as a kill chain: Reconnaissance, Resource Development, Initial Access,
  Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery,
  Lateral Movement, Collection, Command and Control, Exfiltration, Impact.
- **Technique** — *how* the goal is achieved, e.g. **T1059 Command and Scripting Interpreter**.
- **Sub-technique** — a specific variant, e.g. **T1059.001 PowerShell**.

```
 Tactic:        Execution (TA0002)         "the goal"
                    │
 Technique:      T1059 Command & Scripting Interpreter    "the method"
                    │
 Sub-technique:  T1059.001 PowerShell      "the specific variant"
                    │
 Procedure:     powershell.exe -EncodedCommand <b64>   "what one actor actually typed"
```

A technique page gives you, for free, the raw material of a hunt: the **procedure examples**
(what the behaviour looks like on a command line), the **data sources** that would record it
(e.g. *Process: Process Creation*), and suggested **detections** and **mitigations**. The
**ATT&CK Navigator** lets you shade a matrix to show an actor's known techniques as a "heat map"
— a one-glance picture of what to hunt for a given adversary.

### TTPs vs IOCs, and the Pyramid of Pain

An **IOC** (Indicator of Compromise) is an *atomic artefact*: a file hash, an IP, a domain, a
filename. A **TTP** (Tactic, Technique, Procedure) is a *behaviour*. The difference decides how
durable your hunt is, and David Bianco's **Pyramid of Pain** explains why — each level up is more
*painful for the adversary to change*, and therefore more valuable for you to detect:

```
                    ▲  more pain for the attacker to change
        ┌───────────────────────────┐
        │   TTPs  (behaviour)        │  ← hardest to change: hunt HERE
        ├───────────────────────────┤
        │   Tools                    │
        ├───────────────────────────┤
        │   Network / Host Artifacts │
        ├───────────────────────────┤
        │   Domain Names             │
        ├───────────────────────────┤
        │   IP Addresses             │
        ├───────────────────────────┤
        │   Hash Values              │  ← trivial to change: churns every build
        └───────────────────────────┘
```

An attacker recompiles a payload (new hash) in seconds and rotates an IP in minutes, so a hunt
pinned to `198.51.100.24` or a SHA256 dies the moment they re-tool. But *"an Office app spawns an
encoded PowerShell that writes a scheduled task"* describes their **method**; changing that costs
them a rewrite of their playbook. **IOCs are still useful** — they are cheap to search, great for
scoping a known incident and for blocklists — but a *hunter's* leverage is at the top of the
pyramid. The practical rule: **use IOCs to scope, hunt on TTPs.**

### The Diamond Model

The Diamond Model is a compact way to record a single intrusion event. Every event has four
linked vertices; fill them in and you have both an analytic record and a set of pivots:

```
            Adversary
           (SCARLET MINNOW)
                 ▲
                 │
 Infrastructure ◄┼► Capability
 (C2 198.51.    │   (maldoc, encoded PS,
  100.24)       │    comsvcs LSASS dump)
                 ▼
             Victim
          (FINWKS-07 / mbrown)
```

Its power is **pivoting**: from a *capability* (the comsvcs LSASS-dump technique) you pivot to
every *victim* host where you see it; from *infrastructure* (the C2 IP) you pivot to every host
that talked to it. The model also makes you state your **confidence** on each vertex — which is
where honest attribution lives.

### The three levels of threat intelligence

Threat intel is consumed differently by different people. Knowing which level you are holding
stops you from, say, trying to write a firewall rule from a boardroom trend report.

| Level | Audience | Timescale | Example | What a hunter does with it |
|-------|----------|-----------|---------|----------------------------|
| **Strategic** | Executives, risk | Months–years | "Ransomware affiliates increasingly target finance" | Decide *which actors/TTPs to prioritise* |
| **Operational** | Hunt/SOC leads | Weeks–months | "SCARLET MINNOW uses maldocs → encoded PS → scheduled tasks" | Derive *hunt hypotheses and campaigns* |
| **Tactical** | Analysts, tools | Hours–days | C2 IP `198.51.100.24`, task name `OneDriveSync` | *Search/scoping* and feeding detections |

This module lives mostly at the **operational** level: you receive an actor's playbook and turn
it into hunts. Module 03 covers how intel is *shared and classified* — including the **Traffic
Light Protocol (TLP)** — and how you report your findings.

### From profile to hypothesis — the core skill

Here is the method the lab drills. For **each** technique in an actor profile, write one line:

> **Hypothesis** (what you expect to see) · **Data source** (which telemetry) · **Query**
> (the concrete filter) · **Success condition** (what confirms/refutes it) · **ATT&CK ID**.

A hypothesis must be **falsifiable** — it must be possible for the data to say *no*. "The actor
is bad" is not a hypothesis. *"If SCARLET MINNOW is here, a signed Office binary will appear as
the **parent** of `powershell.exe` in process-creation telemetry on at least one host"* is: you
can run it, and the answer is a count. That single reframing — from an actor's prose playbook to
a countable query with an ATT&CK tag — is the whole module, and the rest of the course is you
doing it over network data (04), endpoints (05) and without IOCs at all (06).

## Technique walkthroughs

These four walkthroughs use the SCARLET MINNOW profile (`lab/intel/actor-profile.md`) and the
lab's `hunt.py` query tool so the method is concrete. The commands assume you are in `lab/`.

### Walkthrough 1 — Read a profile and shade an ATT&CK "heat map"

**What:** turn the profile's prose into a technique list. **Why:** the list *is* your hunt
backlog, and shading it in ATT&CK Navigator shows coverage at a glance.

Read Section 3 of the profile and extract the `(Tactic, ATT&CK ID, observable)` rows. You now
have ~16 techniques spanning Initial Access → Impact. In **ATT&CK Navigator**
(`mitre-attack.github.io/attack-navigator`) create a layer and select each ID; the shaded matrix
is the actor's "heat map". The shape itself is intelligence: SCARLET MINNOW lights up Execution,
Persistence, Discovery, Lateral Movement, C2 and **Impact** — the profile of a hands-on-keyboard
ransomware intrusion, not quiet espionage. That tells you to prioritise discovery/lateral/impact
behaviours, which is where the next walkthroughs aim.

### Walkthrough 2 — Turn one technique into a falsifiable hypothesis and hunt it

**What:** take **T1566.001 → T1059.001** (maldoc spawns PowerShell) and hunt it.
**Why:** the delivery child-process is an early, high-fidelity behaviour.

- **Hypothesis:** if the actor is present, a signed Office binary (`WINWORD.EXE`) will be the
  **parent** of `powershell.exe`.
- **Data source:** process-creation telemetry (Sysmon EID 1) → lab source `sysmon`.
- **Query & expected output:**

```console
$ python3 scripts/hunt.py sysmon --where ParentImage~WINWORD --where Image~powershell \
      --fields UtcTime,Computer,ParentImage
UtcTime=2025-10-06 08:04:51.900 | Computer=FINWKS-07 | ParentImage=...\Office16\WINWORD.EXE
--- 1 match(es) ---
```

- **Success condition:** ≥1 Office-parented PowerShell. **Met** — one hit on `FINWKS-07`. That
  host is now **patient zero**; pivot every later hunt to it. ATT&CK: **T1566.001 / T1204.002 /
  T1059.001**.

### Walkthrough 3 — Hunt a behaviour, not an indicator (why TTPs beat IOCs)

**What:** detect the encoded-PowerShell execution two ways. **Why:** to feel the Pyramid of Pain.

The *IOC* way is to search the payload hash from the profile:

```console
$ python3 scripts/hunt.py sysmon --where Hashes~a1b2c3 --count
2
```

That works **only** until the actor recompiles. The *TTP* way targets the **behaviour** —
an encoded command line — and survives re-tooling:

```console
$ python3 scripts/hunt.py sysmon --where Image~powershell --where CommandLine~EncodedCommand --count
1
```

Crucially, the behavioural query returns **exactly one** event and does **not** flag the benign
`Get-ChildItem` PowerShell on the contrast host — it is *precise as well as durable*. Decode the
blob to prove to yourself it is a harmless lab banner (it is base64 UTF-16LE), then record the
mapping: ATT&CK **T1059.001 / T1027**.

### Walkthrough 4 — Correlate across sources to confirm lateral movement and C2

**What:** chain host and network telemetry to confirm two behaviours no single event shows.
**Why:** real campaigns span data sources; so must your hunt.

Lateral movement (host logon telemetry):

```console
$ python3 scripts/hunt.py security --where EventID=4624 --where LogonType=3 --where IpAddress=10.20.5.37 \
      --fields Computer,TargetUserName
Computer=FILESRV-02 | TargetUserName=CORP\mbrown
Computer=FILESRV-02 | TargetUserName=CORP\administrator
--- 2 match(es) ---
```

Two network logons to `FILESRV-02` **sourced from patient zero** (`10.20.5.37`), one of them a
privileged account — **T1021.002 / T1078**. Now the C2 beacon (network telemetry):

```console
$ python3 scripts/hunt.py conn --where id.resp_h=198.51.100.24 --stats resp_bytes
   12  resp_bytes=540
    1  resp_bytes=1200
--- 13 match(es) in 2 group(s) ---
```

Twelve near-identical small SSL flows to one external host ~5 minutes apart is a textbook
**beacon** (**T1071.001**); the single larger flow is the **exfil** (**T1567.002 / T1041**).
Filtering `resp_bytes=540` isolates the beacon from the exfil. You have now reconstructed the
intrusion end to end from the profile — which is exactly the lab.

## Tools reference

| Tool | Version / source | What it is | One-line example |
|------|------------------|------------|------------------|
| **MITRE ATT&CK** | Enterprise v15+ (web) | The technique knowledge base | Look up `T1003.001` for LSASS-dump procedures, data sources, detections |
| **ATT&CK Navigator** | web app / self-host | Shade techniques into actor "heat maps" | Create a layer, select the profile's IDs, export the matrix |
| **`hunt.py`** | lab, Python 3.8+ stdlib | Tiny query tool over the lab telemetry (SIEM stand-in) | `python3 hunt.py sysmon --where CommandLine~comsvcs` |
| **`gen_telemetry.py`** | lab, Python 3.8+ stdlib | Regenerates the synthetic telemetry deterministically | `python3 -I gen_telemetry.py` |
| **`jq`** | 1.6+ (optional) | JSON filter, if you prefer it over `hunt.py` | `jq 'select(.CommandLine|test("EncodedCommand"))' data/sysmon.ndjson` |
| **Diamond Model / Pyramid of Pain** | concept | Structuring intel; prioritising what to hunt | Place each profile indicator on the pyramid before hunting it |

*(TH-200 later uses **Suricata** for network hunting in Module 04 and **CrowdStrike Falcon** /
**Splunk** for endpoint and IoC-independent hunting in Modules 05–06. This module's `hunt.py` is a
deliberately minimal stand-in so you focus on the **method** — profile → hypothesis → query — not
on operating a particular platform.)*

## Common pitfalls

- **Hunting IOCs and calling it threat hunting.** Searching a block-list of hashes/IPs is
  *indicator matching*; it finds only what someone already catalogued. Hunting means forming a
  **behavioural** hypothesis and testing it. Use IOCs to *scope*, not as the hunt itself.
- **Unfalsifiable hypotheses.** "There might be malware" cannot be proven false. Rewrite until
  the data can answer with a count: *"an Office app parents `powershell.exe` on ≥1 host."*
- **Confusing tactic with technique.** "Persistence" is a *goal*, not something you search for.
  You hunt the *technique* — a scheduled task launching hidden PowerShell (T1053.005).
- **Over-trusting attribution.** A matching TTP tells you *what*, never conclusively *who*.
  Affiliates share playbooks, brokers resell access, and false flags exist. Report attribution
  with an explicit **confidence level** and the evidence, or not at all.
- **Alerting on the look-alike.** `vssadmin list shadows` and `vssadmin delete shadows /all
  /quiet` both match `Image~vssadmin`; `certutil -hashfile` and `certutil -urlcache -f http://…`
  both match `Image~certutil`. The **verb/arguments** carry the signal — tune the query so the
  benign sibling does not match.
- **Stopping at one data source.** The beacon lives in network logs, the dump in process logs,
  the lateral move in logon logs. A one-source hunt sees a third of the campaign.
- **Treating a CTI report as gospel.** Intel is an input with its own confidence and age. A stale
  or low-confidence report can send a hunt chasing ghosts; weigh the source.

## Detection and mitigation

For a defensive module, this section is the **actor-informed, durable detections** the profile
earns you — detections written at the **TTP** level so they survive the actor re-tooling. Each is
expressed as the behaviour, the ATT&CK ID, the data source, and the benign look-alike to tune
out. (These are hunt/detection *logic*, platform-agnostic; Modules 04–06 implement the same ideas
in Suricata, Splunk and Falcon.)

| Behaviour to detect | ATT&CK | Data source / field | Tuning: exclude this benign twin |
|---------------------|--------|---------------------|----------------------------------|
| Office app parents a script interpreter | T1566.001 / T1059.001 | Process create: `ParentImage`,`Image` | legit macros that only spawn Office helpers |
| Encoded/obfuscated PowerShell | T1059.001 / T1027 | Process create: `CommandLine` (`-EncodedCommand`) | admin scripts that are *not* base64-encoded |
| Scheduled task launching hidden PowerShell | T1053.005 | Process create: `schtasks /create … -w hidden` | OS/vendor update tasks (GoogleUpdate, etc.) |
| Privileged-group enumeration | T1087.002 | Process create: `net group "Domain Admins"` | helpdesk/IT inventory scripts (allow-list hosts) |
| LOLBin download (certutil/bitsadmin) | T1105 | Process create: `certutil -urlcache -f http://` | `certutil -hashfile`, internal-only URLs |
| LSASS memory dump via comsvcs | T1003.001 | Process create: `rundll32 comsvcs.dll, MiniDump` | essentially none — treat as high-fidelity |
| Network logon to a server from a workstation | T1021.002 / T1078 | Logon: EID 4624, `LogonType=3`, source IP | admin jump hosts (allow-list source) |
| Low-and-slow HTTPS beacon | T1071.001 | Network flow: periodicity + small, regular bytes | chatty CDNs/telemetry (higher, irregular bytes) |
| Shadow-copy deletion / recovery disabled | T1490 | Process create: `vssadmin delete`, `bcdedit … recoveryenabled no` | `vssadmin list`, backup software |

**Durable mitigations the profile points to** (defence that denies the *technique*, not the
indicator): block macros from the internet and disable Office child-process spawning; constrain
PowerShell (Constrained Language Mode, script-block logging, AMSI); protect LSASS (Credential
Guard, PPL, restrict `SeDebugPrivilege`); segment the network and require unique local-admin
passwords (LAPS) so one workstation cannot log straight into a server; and keep **offline,
immutable backups** so shadow-copy deletion cannot stop recovery. Each maps straight back to a
row above — which is the point of hunting from a profile: the detection and the fix fall out of
the same ATT&CK mapping.

**Honesty about limits.** The lab's beacon is *obviously* periodic so you can learn the shape; a
real actor jitters intervals and blends with legitimate HTTPS, and robust beacon analytics are a
Module 06 topic. Byte counts and timing here are illustrative, not production thresholds. And no
single query cleanly separates "malicious" from "benign" for every technique — which is why a
hunter correlates, keeps a benign baseline, and treats a hit as a *lead to investigate*, not a
verdict.

## Key takeaways

- **Study adversaries to prioritise hunts.** Motivation predicts behaviour; behaviour is what you
  hunt. Threat-informed defence spends finite time on the threats that actually face you.
- **ATT&CK is the shared map.** Tactic = goal, technique/sub-technique = method, procedure = what
  was typed. Every hunt should carry an ATT&CK ID.
- **Hunt TTPs, scope with IOCs.** The Pyramid of Pain: hashes and IPs churn; behaviour is
  expensive to change, so behaviour-based hunts last.
- **Intel has levels and confidence.** Strategic picks the targets, operational builds the
  hunts, tactical feeds the search bar. Weigh the source.
- **Profile → falsifiable hypothesis → query → ATT&CK mapping** is the repeatable skill, and the
  rest of TH-200 is you applying it across network, endpoint and IoC-independent hunts.
- **Attribution is an assessment, not a fact.** Report who with an explicit confidence level, or
  report only what and how.

## Further reading

- MITRE ATT&CK (Enterprise): <https://attack.mitre.org/> — tactics, techniques, data sources,
  groups, and the per-technique detection/mitigation guidance.
- MITRE ATT&CK Navigator: <https://mitre-attack.github.io/attack-navigator/>
- David Bianco, *The Pyramid of Pain*: <http://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html>
- Caltagirone, Pendergast & Betz, *The Diamond Model of Intrusion Analysis* (2013):
  <https://www.activeresponse.org/the-diamond-model/>
- Lockheed Martin, *Cyber Kill Chain*: <https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html>
- CISA #StopRansomware advisories (LockBit, CLOP, BlackCat/ALPHV):
  <https://www.cisa.gov/stopransomware/ransomware-guide>
- MITRE ATT&CK techniques referenced above: T1566.001, T1204.002, T1059.001, T1027, T1053.005,
  T1033, T1087.002, T1016, T1018, T1105, T1003.001, T1021.002, T1078, T1071.001, T1567.002,
  T1041, T1490, T1486.
- US Cyber Threat Intelligence levels (strategic/operational/tactical) — see CISA and FIRST CTI
  primers: <https://www.first.org/global/sigs/cti/>
