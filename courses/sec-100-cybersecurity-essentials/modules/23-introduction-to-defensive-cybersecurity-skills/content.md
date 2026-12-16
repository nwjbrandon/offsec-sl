# Introduction to Defensive Cybersecurity Skills

Course: SEC-100 (Cybersecurity Essentials) · Module 23 · Level 100 (OSCC-SEC)
Previous: Offensive Cloud Fundamentals · Next: SOC Management Processes

Modules 16-22 put you in the attacker's chair: you enumerated targets, attacked web apps and endpoints,
evaded defences and probed the cloud. This module turns the board around. It introduces the **blue team**
— the people and processes that *defend* an organisation — and sets up the defensive block that follows:
SOC management (Module 24), defensive security processes (25), vulnerability management (26), malware
analysis (27), social engineering and phishing (28), and ransomware/DDoS/availability (29). The goal here
is **orientation**, not mastery: by the end you should know what defenders do, the frameworks they think
in, and — crucially — how everything you learned on offence becomes *fuel* for detection. The single most
important idea in this module is **attacker-informed defence**: you cannot detect what you do not
understand, so the offensive knowledge from earlier modules is exactly what makes you a good defender.

> **This module is hands-on and completely safe.** The lab asks you to *generate* benign, simulated
> attack-like activity (a fake brute-force burst in a log file, an odd process event) and then **detect**
> it with simple tools. Nothing attacks any real system, publishes any port, or touches anything outside
> your own machine. Generating telemetry so you can practise finding it is the core blue-team workflow —
> and it is the one this module teaches.

## Learning objectives

By the end of this module you should be able to:

1. State the **blue-team mission** and contrast it with the red team, and explain **defence-in-depth** and
   the **assume-breach** mindset.
2. Describe a **Security Operations Centre (SOC)** and its **tiers**, and name the core defensive
   functions: monitoring/detection, incident response, threat intelligence, threat hunting, vulnerability
   management, and digital forensics.
3. Identify the common **monitoring technologies** — SIEM, EDR, IDS/IPS — and the **log sources** they
   consume.
4. Explain the **incident-response lifecycle** (NIST SP 800-61 and the SANS model) at an awareness level.
5. Use the key defensive **frameworks** — **MITRE ATT&CK**, the **Pyramid of Pain**, the **Cyber Kill
   Chain** (read from the defender's side) and **MITRE D3FEND** — to map a finding to an attacker
   technique.
6. Perform the fundamental detection-engineering loop: **generate** benign attack-like telemetry, **write
   a detection** for it, and **map** the finding to a MITRE ATT&CK technique ID.

## Background

### Red team, blue team, purple team

Security has two classic "colours". The **red team** emulates adversaries — the offensive skills from
Modules 16-22. The **blue team** defends: it builds controls, watches for attacks, responds to incidents
and hardens systems. A **purple team** is not a third group so much as a *way of working* — red and blue
sharing knowledge so that every attack technique the red team demonstrates becomes a detection the blue
team builds. That exchange is the backbone of modern defence and the reason this course teaches offence
before defence: you are now equipped to be the "purple" bridge.

The blue-team **mission**, in one sentence: *keep the CIA triad intact — preserve the Confidentiality,
Integrity and Availability of the organisation's systems and data — by preventing, detecting and
responding to threats.* Note the three verbs. Prevention alone always eventually fails, which leads to the
two governing mindsets of modern defence:

- **Defence-in-depth.** Never rely on a single control. Layer them — a firewall *and* endpoint protection
  *and* logging *and* least privilege *and* user training — so that when (not if) one layer fails, another
  catches the attacker. Each layer you studied breaking on offence is a layer a defender stacks.
- **Assume breach.** Operate as though an attacker is *already inside*. This reframes the job from "build a
  perfect wall" (impossible) to "detect and evict intruders fast". It is why **detection** and **response**
  matter as much as prevention, and why the SOC exists.

```
   DEFENCE-IN-DEPTH (layers)                 ASSUME-BREACH (mindset)
   ┌───────────────────────────┐            "The wall will be breached.
   │ Policy / user awareness    │             How fast can we SEE it and
   │  ┌──────────────────────┐  │             KICK THEM OUT?"
   │  │ Perimeter (firewall)  │ │                 │
   │  │ ┌──────────────────┐  │ │                 ▼
   │  │ │ Network (IDS/IPS) │  │ │        detect ─► respond ─► recover
   │  │ │ ┌──────────────┐  │  │ │        (minutes, not months)
   │  │ │ │ Endpoint(EDR)│  │  │ │
   │  │ │ │ ┌──────────┐ │  │  │ │
   │  │ │ │ │ Data/    │ │  │  │ │
   │  │ │ │ │ identity │ │  │  │ │
   │  │ │ │ └──────────┘ │  │  │ │
   │  │ │ └──────────────┘  │  │ │
   │  │ └──────────────────┘  │ │
   │  └──────────────────────┘  │
   └───────────────────────────┘
```

### The Security Operations Centre (SOC) and its tiers

A **SOC** is the team (and the room, physical or virtual) responsible for continuous monitoring and
response. Analysts work in **tiers** that form an escalation ladder (Module 24 goes deep; here is the
shape):

- **Tier 1 — Triage.** Watches the alert queue, does first-pass investigation, closes false positives and
  escalates real ones. High volume, fast decisions. This is the classic entry-level SOC analyst role the
  OSCC-SEC prepares you for.
- **Tier 2 — Investigation.** Takes escalations, digs into the full context of an incident, correlates
  across data sources, and drives containment.
- **Tier 3 — Threat hunting / advanced response.** Proactively hunts for threats that *did not* alert,
  reverse-engineers malware, and builds new detections. Feeds improvements back down to Tiers 1-2.

Supporting roles around the tiers include a **SOC manager**, **detection engineers** (who write the rules
that fire alerts), **incident responders**, and **threat-intelligence** analysts.

### The core defensive functions (map of the defensive block)

This module is the index page for the functions the next six modules detail:

| Function | One-line purpose | Covered deeply in |
|---|---|---|
| **Monitoring & detection** | Collect telemetry and raise alerts on attacker behaviour | Module 24 (SOC) |
| **Incident response (IR)** | A repeatable process to handle a confirmed incident end-to-end | Module 25 |
| **Threat intelligence (CTI)** | Knowledge of adversaries (who, how, what indicators) to inform defence | Module 24/25 |
| **Threat hunting** | Proactively search for threats that evaded automated detection | Module 25 |
| **Vulnerability management** | Find, prioritise and remediate weaknesses before they are exploited | Module 26 |
| **Digital forensics** | Preserve and analyse evidence to reconstruct what happened | Module 25/27 |
| **Malware analysis** | Understand a sample's behaviour to detect and contain it | Module 27 |

### Monitoring technologies and log sources

Detection needs data. Defenders collect **telemetry** from across the estate and run detections over it.
The technology names you must recognise:

- **SIEM — Security Information and Event Management.** The central log aggregator and correlation engine
  (e.g. Splunk, Elastic/ELK, Microsoft Sentinel, Wazuh). It ingests logs from everywhere, normalises them,
  and runs detection rules that raise alerts. The SOC largely *lives* in the SIEM.
- **EDR — Endpoint Detection and Response.** An agent on each endpoint that records process, file,
  registry and network activity and can detect/block malicious behaviour and isolate a host. This is the
  defensive counterpart to the endpoint attacks in Module 20.
- **IDS/IPS — Intrusion Detection/Prevention System.** Network sensors that inspect traffic for known-bad
  patterns. An **IDS** alerts; an **IPS** can also block inline. Detection can be **signature-based** (match
  a known pattern) or **anomaly-based** (flag deviation from a learned baseline).
- **Log sources** feeding the SIEM: OS logs (Linux `auth.log`/`syslog`, Windows Event Logs and **Sysmon**),
  authentication and directory logs, web/proxy logs, DNS logs, firewall logs, cloud audit logs (e.g. AWS
  CloudTrail from Module 22), and EDR process telemetry. The lab in this module works with two of the most
  important beginner sources: a Linux **auth log** and a **process-execution log**.

### The incident-response lifecycle

When a detection becomes a confirmed incident, a *process* takes over so the response is repeatable under
pressure. Two near-identical models dominate:

```
  NIST SP 800-61                         SANS (PICERL)
  ┌─────────────────────────┐           Preparation
  │ 1. Preparation          │           Identification
  │ 2. Detection & Analysis │     ≈     Containment
  │ 3. Containment,         │           Eradication
  │    Eradication &        │           Recovery
  │    Recovery             │           Lessons learned
  │ 4. Post-Incident        │
  │    Activity             │
  └─────────────────────────┘
         ▲___________________________│  (lessons feed back into Preparation)
```

The loop matters: **lessons learned** from one incident become new detections, new hardening and better
preparation for the next. Module 25 walks the lifecycle in full.

### Threat intelligence and threat hunting

- **Threat intelligence (CTI)** is organised knowledge about adversaries: their **TTPs** (Tactics,
  Techniques and Procedures), the **IOCs** (Indicators of Compromise — hashes, IPs, domains) they leave
  behind, and the groups behind them. Good CTI tells a defender *what to look for*.
- **Threat hunting** is the *proactive* search for attackers who slipped past automated detection. A
  hunter starts from a **hypothesis** ("if an attacker brute-forced SSH and logged in, I'd see many
  failures then a success from one IP") and goes looking in the data — exactly the activity in this lab.
  Hunting turns "we had no alert" into "we found them anyway", and every successful hunt becomes a new
  automated detection.

### Digital forensics (intro)

**Digital Forensics and Incident Response (DFIR)** is the discipline of preserving and analysing evidence
to reconstruct an incident: what was accessed, by whom, when, and how. The level-100 points to carry
forward are **order of volatility** (capture the most fleeting evidence — memory, network connections —
before the least), **chain of custody** (documented handling so evidence is trustworthy later), and
**write-blocking / working on copies** (never analyse the only original). Module 25/27 build on this.

### The frameworks a defender thinks in

These four frameworks are the shared language of blue teams. The lab uses the first; recognise all four.

- **MITRE ATT&CK.** A huge, continuously updated knowledge base of real-world adversary behaviour,
  organised as **tactics** (the attacker's goal — e.g. *Credential Access*, *Execution*) and **techniques**
  (how they achieve it), each with an ID like **T1110** (Brute Force) or **T1059** (Command and Scripting
  Interpreter). Defenders **map every detection to an ATT&CK technique** so they can measure coverage
  ("which techniques can we see, and which are blind spots?"). You will do this mapping in the lab.
- **The Pyramid of Pain** (David Bianco). Ranks indicators by how much it *hurts* the adversary when you
  detect on them. Hashes and IPs are trivial for an attacker to change (low pain); their **TTPs** are
  hard to change (maximum pain). The lesson: **detect on behaviour (TTPs), not just on brittle indicators.**

```
            Pyramid of Pain  (detect higher = hurts the attacker more)
                   ╱‾‾‾‾‾‾‾‾‾‾‾‾‾‾╲
                  ╱  TTPs          ╲   ← hardest to change  (TOUGH!)
                 ╱  Tools           ╲
                ╱ Network/Host       ╲
               ╱  artifacts           ╲
              ╱ Domain names           ╲
             ╱ IP addresses             ╲
            ╱ Hash values                ╲ ← trivial to change (easy)
           ╱______________________________╲
```

- **The Cyber Kill Chain** (Lockheed Martin), read from the defender's side. Seven attacker stages —
  Reconnaissance → Weaponization → Delivery → Exploitation → Installation → Command & Control (C2) →
  Actions on Objectives. The defensive value is the same as the host attack flow in Module 20: **break any
  one link and the attack fails**, so map your controls and detections to the stages and find the gaps.
- **MITRE D3FEND.** A newer knowledge graph of *defensive* countermeasures that maps directly onto ATT&CK
  techniques — effectively "for attacker technique X, here are the defensive techniques that counter it".
  It is the blue-team mirror of ATT&CK.

### How defenders consume offensive knowledge

Tie it together. Every offensive technique has a **observable footprint** — processes it spawns, logs it
writes, connections it makes. Detection engineering is the craft of turning that footprint into a rule:

```
  attacker technique  ─►  observable footprint   ─►  detection rule     ─►  ATT&CK mapping
  (e.g. SSH brute      (many "Failed password"     (alert on N failures   (T1110.001 — Password
   force)              lines from one IP, then      then a success from    Guessing)
                       an "Accepted password")      the same IP)
```

Because you learned to *produce* the left-hand side, you can anticipate the middle and build the right.
That is attacker-informed defence, and it is the whole point of doing offence first.

## Technique walkthroughs

> At level 100 these are **defensive** techniques — reading telemetry and writing simple detections. The
> hands-on practice is the lab in `lab/`, which runs entirely on data you generate on your own machine.

### 1. Generate benign attack-like telemetry

You cannot practise detection without something to detect, and you must never practise on real production
logs you do not understand. The defender's trick is to **generate** representative telemetry safely. The
lab ships a Python generator that writes two artefacts a SOC analyst sees constantly:

- an `auth.log` containing a simulated **SSH brute-force burst** (many failed logins from one source,
  then one success), mixed with benign background logins; and
- a `process_events.jsonl` process-execution log containing normal activity plus a couple of **anomalous
  processes** (an encoded command line, a suspicious download).

Running the generator produces deterministic files, so your detections have a known-good answer to check
against. In production the same idea is done with purpose-built tools (e.g. **Atomic Red Team**, which
executes benign, ATT&CK-mapped test behaviours so you can confirm your detections fire).

### 2. Detect a brute-force burst in an auth log

The footprint of SSH password brute-forcing (Module 20's "weak/default credentials" route) is a run of
`Failed password` lines from one source IP, usually against several usernames, followed — if it worked —
by an `Accepted password` from **that same IP**. The detection has two parts:

**Count the failures per source.** Normal users mistype a password once or twice; an attacker generates
dozens. Extract the source IP from every `Failed password` line and count:

```bash
grep "Failed password" auth.log \
  | grep -oE "from [0-9.]+" | awk '{print $2}' \
  | sort | uniq -c | sort -rn
```

The IP at the top with an abnormally high count is your suspect. (This is a classic **anomaly** detection:
a threshold on a count.)

**Find the success after the failures.** The high-signal event is a *successful* login from an IP that was
just hammering you — that is a likely compromise:

```bash
grep "Accepted password" auth.log | grep "203.0.113.66"
```

The username on that line is the **compromised account** — the marker you recover. Maps to **MITRE ATT&CK
T1110 Brute Force** (sub-technique **T1110.001 Password Guessing**); the successful use of the guessed
credential also touches **T1078 Valid Accounts**.

### 3. Identify an anomalous process

Endpoint telemetry (EDR/Sysmon, or here a JSON lines process log) records every process with its command
line. Two behaviours jump out of an otherwise-boring log:

**Encoded / obfuscated command lines.** Attackers base64- or otherwise-encode commands to hide intent and
dodge naive string matching. A command line that pipes a base64 blob into `base64 -d | bash` is a red flag.
Find and *decode* it to recover what it really did:

```bash
# find encoded one-liners
grep -i "base64" process_events.jsonl
# ...then decode the blob you find (stdlib Python or the base64 tool)
echo 'U0VDMTAw...==' | base64 -d
```

Decoding recovers a hidden marker. Maps to **T1027 Obfuscated Files or Information** plus **T1059 Command
and Scripting Interpreter** (sub-technique **T1059.004 Unix Shell**).

**Suspicious downloads ("living off the land").** A trusted binary such as `curl` or `wget` fetching a
file from an unexpected host into a hidden directory is **ingress tool transfer** — maps to **T1105**.
Using `jq` to slice the JSON log makes this quick:

```bash
jq -r 'select(.cmdline | test("curl|wget")) | .cmdline' process_events.jsonl
```

### 4. Map findings to ATT&CK and tell the story

The final defensive skill is **correlation**: individual findings are weak signals; chained together they
tell a story. In the lab, the brute-forced account (T1110/T1078) is the *same* account that then runs the
encoded command (T1027/T1059) — i.e. the attacker guessed a credential and used it to execute code. A SOC
analyst writes exactly this one-paragraph narrative, each claim tagged with its ATT&CK ID, and that becomes
the incident ticket. Mapping to ATT&CK is what lets the team later ask "are we covered against T1110
everywhere, or only on this host?".

## Tools reference

Everything in the lab is stdlib or standard Unix — no agent, no SIEM to install.

| Tool / command | What it does | One-line example |
|---|---|---|
| `grep` | Find lines matching a pattern — the simplest detection | `grep "Failed password" auth.log` |
| `grep -oE` + `awk` | Extract a field (e.g. the source IP) from matching lines | `grep -oE "from [0-9.]+" auth.log` |
| `sort \| uniq -c \| sort -rn` | Count and rank occurrences — the "top talkers" idiom | `... \| sort \| uniq -c \| sort -rn` |
| `jq` | Query/filter JSON (and JSON-lines) logs | `jq -r '.cmdline' process_events.jsonl` |
| `base64 -d` | Decode a base64 blob to reveal an obfuscated command | `echo '...' \| base64 -d` |
| `python3` (stdlib) | Write a few-line detection when grep/jq get awkward | `python3 detect.py` |
| MITRE ATT&CK Navigator (reference) | Visualise which techniques your detections cover | (web reference) |
| Atomic Red Team (reference) | Run benign, ATT&CK-mapped tests to confirm detections fire | (web reference) |

## Common pitfalls

- **Alerting on the raw count, not the context.** "Many failed logins" is noisy (users mistype, scanners
  knock constantly). The high-signal detection is *failures from one IP **followed by a success*** — the
  compromise, not the noise. Always ask "did it work?".
- **Detecting only on IOCs (bottom of the Pyramid of Pain).** Blocking one attacker IP or hash feels like
  a win but the adversary rotates it in seconds. Prefer behaviour (TTP) detections that survive the change.
- **Forgetting to decode.** An encoded command line is *designed* to look harmless. If you skip the decode
  step you miss the whole finding — obfuscation is itself the tell (T1027).
- **No ATT&CK mapping.** A detection with no technique ID can't be measured for coverage or communicated to
  the team. Map every finding.
- **Practising on data you don't control.** Never test detections against logs whose "ground truth" you do
  not know — you can't tell a true positive from a false one. Generate known telemetry (as in this lab).
- **Treating prevention as enough.** Assume-breach: budget for detection and response, not just walls.

## Detection and mitigation

For this introductory module, "detection" *is* the subject, so this section looks at it from the other
direction — how a defender turns the lab's findings into durable controls, and how an organisation stops
the underlying attacks:

- **Brute force (T1110).** *Detect:* alert on `Failed password` bursts per source IP and, higher-signal, a
  success following a burst from that IP. *Mitigate:* enforce MFA, use SSH **keys** not passwords,
  rate-limit/lock accounts (e.g. `fail2ban`), and never expose SSH directly to the internet.
- **Valid-account abuse (T1078).** *Detect:* logins from unusual IPs/geographies, service accounts logging
  in interactively, logins at odd hours. *Mitigate:* least privilege, strong unique credentials, disable
  unused accounts, monitor privileged-account use.
- **Encoded execution (T1027 / T1059).** *Detect:* command lines containing `base64`/`-enc`/long encoded
  blobs; decode and inspect. *Mitigate:* application allowlisting, constrained language modes, and script-
  block logging so the real command is recorded.
- **Ingress tool transfer (T1105).** *Detect:* trusted binaries (`curl`, `wget`, `certutil`) fetching from
  unexpected hosts, writes to hidden/temp directories. *Mitigate:* egress filtering, proxy allowlists, and
  EDR rules on download-then-execute chains.

The through-line: **ship these logs to a SIEM, write the detection, map it to ATT&CK, and feed what you
learn back into prevention** — the loop that the whole defensive block (Modules 24-29) operationalises.

## Key takeaways

- The **blue team's mission** is to preserve the CIA triad by *preventing, detecting and responding*; the
  governing mindsets are **defence-in-depth** (layer controls) and **assume-breach** (detect and evict
  fast, because walls fail).
- A **SOC** runs continuous monitoring in **tiers** (1 triage → 2 investigation → 3 hunting/advanced), and
  performs monitoring, incident response, threat intelligence, threat hunting, vulnerability management and
  forensics — each detailed in Modules 24-29.
- Defenders watch telemetry through a **SIEM**, with **EDR** on endpoints and **IDS/IPS** on the network,
  fed by log sources like `auth.log`, Windows/Sysmon events, DNS, proxy and cloud audit logs.
- **Incident response** follows a repeatable lifecycle (NIST / SANS PICERL) whose *lessons learned* loop
  back into preparation.
- The core frameworks are **MITRE ATT&CK** (map every detection to a technique ID), the **Pyramid of
  Pain** (detect behaviour, not brittle IOCs), the **Cyber Kill Chain** (break any link), and **D3FEND**
  (the defensive mirror of ATT&CK).
- **Attacker-informed defence** is the heart of it: because you can *produce* an attack's footprint, you
  can *generate* telemetry, *write* the detection, and *map* it to ATT&CK — the exact loop you practise in
  the lab and the one the rest of the course builds on.

## Further reading

- MITRE ATT&CK — <https://attack.mitre.org/> (techniques used in the lab: T1110, T1078, T1027, T1059, T1105)
- MITRE D3FEND — <https://d3fend.mitre.org/>
- Lockheed Martin — *Cyber Kill Chain* — <https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html>
- David Bianco — *The Pyramid of Pain* — <https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html>
- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — <https://csrc.nist.gov/pubs/sp/800/61/r2/final>
- SANS — *Incident Handler's Handbook* (PICERL) — <https://www.sans.org/white-papers/33901/>
- Atomic Red Team (benign, ATT&CK-mapped detection tests) — <https://github.com/redcanaryco/atomic-red-team>
- `jq` manual — <https://jqlang.github.io/jq/manual/>
- OffSec SOC-200 (OSDA), the in-depth defensive course this module introduces — <https://www.offsec.com/courses/soc-200/>
