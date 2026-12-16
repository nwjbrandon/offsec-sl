# SOC Management Processes

Course: SEC-100 (Cybersecurity Essentials) · Module 24 · Level 100 (OSCC-SEC)
Previous: Introduction to Defensive Cybersecurity Skills · Next: Defensive Security Processes

Module 23 introduced the *defensive mindset*: logging, telemetry and the idea that defenders win by
making an attacker's activity visible and expensive. This module zooms in on the place where that
defence happens day to day — the **Security Operations Center (SOC)** — and on the **processes** that
keep it running. The question is not "how do I write a detection rule?" (that is detection
engineering, touched on here and taught in depth in SOC-200/OSDA) but "how does a team of analysts
turn a flood of alerts into reliable, measurable defence, shift after shift?"

This is a level-100 overview. You should come away able to *describe* how a SOC is organised, trace an
alert from ingest to closure, name the core metrics and the tech stack, and explain why alert fatigue
and tuning are the central operational problem. The hands-on craft — writing queries, hunting, running
a real incident — lives in **SOC-200 (OSDA)**, **IR-200**, and Module 25 (Defensive Security
Processes) next door. This module points you at that craft and gives you the vocabulary and the
operating model it assumes.

> **Scope note.** "SOC" here means a *Security Operations Center* — the defensive team. Do not confuse
> it with **SOC 2**, which is an unrelated *audit report* about a service provider's controls. Same
> three letters, completely different thing.

## Learning objectives

By the end of this module you should be able to:

1. Explain **what a SOC does** and describe how it is **organised** — Tier 1 triage, Tier 2
   investigation, Tier 3 / threat hunting, detection engineering, and the SOC manager — and how work
   passes between them.
2. Trace the **alert lifecycle** end to end (ingest → triage → investigate → escalate → respond →
   close) and explain the role of **case/ticket management** at each step.
3. Define the core **SOC metrics and SLAs** — MTTD, MTTR, dwell time, alert volume, false-positive
   rate — and compute them from a timeline.
4. Explain **runbooks/playbooks** and **SOAR/automation**, and when to automate versus keep a human in
   the loop.
5. **Triage and prioritise** an alert queue using severity and asset criticality, and explain **alert
   fatigue**, **detection tuning** and how to reduce both.
6. Describe the SOC **tech stack** (SIEM, EDR, SOAR, TIP, case management) and the **governance**
   wrapper around it: escalation, communication and continuous improvement.

## Background

### What a SOC is, and what it is for

A **SOC** is the team (and the room, physical or virtual) responsible for **continuously monitoring an
organisation's systems for signs of attack, deciding what those signs mean, and driving a response**.
Think of it as the organisation's defensive nerve centre. Its single job is to shorten the time
between *something bad starts happening* and *someone competent is doing something about it*.

A SOC typically owns:

- **Monitoring and detection** — watching telemetry from across the estate (endpoints, servers,
  network, cloud, identity, email) for suspicious activity.
- **Triage and investigation** — deciding which alerts are real, how serious they are, and what
  actually happened.
- **Incident response coordination** — containing, escalating and tracking incidents (often handing
  the deep forensic work to a DFIR/IR team — see Module 25).
- **Detection engineering** — building and tuning the rules that generate alerts in the first place.
- **Reporting and improvement** — measuring how well all of the above is working and getting better
  over time.

SOCs come in several shapes: an **in-house** SOC run by the organisation itself; an **MSSP**
(Managed Security Service Provider) or **MDR** (Managed Detection and Response) provider that runs
monitoring for many customers; a **hybrid** or **co-managed** model; and the **"follow-the-sun"**
model, where SOCs in different time zones hand over to each other so coverage is 24×7 without anyone
working night shifts forever. The processes in this module apply to all of them.

### How a SOC is organised (the tier model)

Most SOCs are organised into **tiers** of increasing skill and scope, plus a few specialist and
leadership roles. The tiers are a *triage funnel*: cheap, fast eyes at the front; scarce, expert eyes
at the back. The exact names vary by shop, but the shape is consistent.

```
                         +-----------------------------+
                         |        SOC Manager          |
                         |  staffing, metrics, SLAs,   |
                         |  escalation to leadership    |
                         +--------------+--------------+
                                        |
        +------------------+------------+------------+------------------+
        |                  |                         |                  |
  +-----v------+    +------v-------+          +------v-------+   +------v-------+
  |  Tier 1    |    |   Tier 2     |          |   Tier 3 /   |   |  Detection   |
  |  Triage    | -> | Investigation| -------> | Threat Hunt  |   | Engineering  |
  |            | escalate         | escalate |              |   | (builds the  |
  | fast first |    | deep dive,   |          | proactive,   |   |  rules T1/T2 |
  | pass on    |    | scope the    |          | hypothesis-  |   |  consume)    |
  | the queue  |    | incident     |          | driven hunts |   |              |
  +------------+    +--------------+          +--------------+   +------+-------+
         ^                                                              |
         |                 feedback: tune noisy rules, write new ones    |
         +--------------------------------------------------------------+
```

- **Tier 1 — Triage analyst.** The front line. Works the alert queue in near-real time: looks at each
  alert, gathers quick context, and decides *true positive or false positive*, *how urgent*, and
  *does this need escalating?* A Tier 1 analyst closes the easy and obvious cases and passes the rest
  up. Speed and consistency matter more than depth. This is the classic entry-level SOC role (and one
  of the roles OSCC-SEC is aimed at).
- **Tier 2 — Investigation / incident analyst.** Takes escalations from Tier 1 and does the deep work:
  pivots across data sources, reconstructs *what actually happened*, scopes how far an intrusion has
  spread, and decides whether to declare an incident. More autonomy, more tooling, more judgement.
- **Tier 3 — Senior analyst / threat hunter.** Handles the hardest investigations and does
  **proactive threat hunting**: instead of waiting for an alert, forms a hypothesis ("if an attacker
  were living off the land here, what would it look like?") and goes looking in the data. Also helps
  turn findings into new detections. (Hunting proper is a Module 25 / SOC-200 topic.)
- **Detection engineering.** Builds, tests and **tunes** the detection rules and correlation logic
  that generate alerts. When Tier 1 drowns in false positives, detection engineering is who fixes the
  rule. They *produce* what the tiers *consume* — a crucial feedback loop.
- **SOC Manager (and SOC Lead / shift lead).** Owns staffing, shift coverage, SLAs, metrics, process,
  and the relationship with the rest of the business. Decides when an incident needs leadership or
  legal involved. Not usually hands-on-keyboard during triage.

Work flows **up** the tiers as it gets harder (escalation) and feedback flows **back down** as
detection engineering tunes the noise out. A healthy SOC keeps most volume resolved at Tier 1 and
reserves Tier 2/3 time for things that genuinely need it.

### The SOC tech stack

A SOC runs on a handful of tool *categories*. You should recognise what each does by function — the
vendor names change, the roles do not.

- **SIEM** (Security Information and Event Management) — the central log aggregator and correlation
  engine. Ingests events from everywhere, normalises them, runs detection rules, and raises alerts.
  The SOC's primary "where do I look?" console. (Examples of the category: Splunk, Microsoft Sentinel,
  Elastic Security, Chronicle.)
- **EDR/XDR** (Endpoint / Extended Detection and Response) — agents on endpoints (and beyond) that
  record process, file, network and registry activity, detect malicious behaviour, and allow remote
  response actions like isolating a host or killing a process. (CrowdStrike, Microsoft Defender for
  Endpoint, SentinelOne.)
- **SOAR** (Security Orchestration, Automation and Response) — the automation layer. Runs **playbooks**
  that enrich alerts, open tickets, pull data from other tools, and take routine actions without a
  human doing them by hand.
- **TIP** (Threat Intelligence Platform) — stores and operationalises threat intelligence: known-bad
  indicators (IPs, hashes, domains), adversary TTPs, and context the SOC uses to enrich alerts.
- **Case / ticket management** — the system of record for alerts and incidents: who owns what, the
  timeline, the evidence, the decisions, the status. Sometimes a dedicated incident platform,
  sometimes a module inside the SIEM/SOAR, sometimes a general ticketing tool.

These feed each other: the SIEM raises an alert, SOAR enriches it against the TIP and opens a case,
the analyst investigates in the SIEM and EDR, and every action lands in the case record.

### The alert lifecycle

Everything a SOC does, operationally, is a variation on moving an alert through a fixed lifecycle. Know
this sequence cold — the whole module hangs off it.

```
  INGEST  ->  TRIAGE  ->  INVESTIGATE  ->  ESCALATE  ->  RESPOND  ->  CLOSE
  (log/     (T1: real? (T2: what        (declare       (contain,    (resolve,
   event     how bad?   actually        incident,      eradicate,   document,
   becomes   urgent?)   happened?       bring in IR/   recover)      feed back
   an alert)            scope it)       mgmt/legal)                   the lesson)
```

1. **Ingest.** Telemetry flows into the SIEM; detection rules (and EDR/other tools) turn some of it
   into **alerts**. Not every event is an alert; not every alert is an incident.
2. **Triage.** Tier 1 gives each alert a fast first pass: gather context, decide **true positive vs
   false positive**, assign a **priority** (severity × asset criticality — see below), and either
   close it or push it on.
3. **Investigate.** Tier 2 digs in: pivots across EDR/SIEM/identity data, builds a timeline, and
   determines scope — one host or fifty? credentials stolen? data touched?
4. **Escalate.** If it is a real incident, declare it, open/upgrade the case, and pull in the people
   who need to act — IR, the SOC manager, and (for serious incidents) legal, comms, and leadership.
5. **Respond.** Contain (isolate hosts, disable accounts, block indicators), eradicate the attacker's
   access, and recover affected systems. Detailed IR process is Module 25.
6. **Close.** Resolve the case, document what happened and what was done, and feed the lesson back —
   tune the rule, write a new detection, update the runbook. A case is not "closed" until the
   knowledge is captured.

**Case/ticket management** is the thread that runs through all six steps. Every alert and incident gets
a case with a stable ID, an owner, a timeline, attached evidence, a severity, and a status. The case is
how handovers work, how metrics get calculated, and how, six months later, anyone can answer "what did
we do and why?"

### Metrics and SLAs

A SOC is managed by numbers. These are the ones you must be able to define and, for the lab, compute.
All of them are about **time** or **quality**.

| Metric | What it measures | Why it matters |
|--------|------------------|----------------|
| **MTTD** — Mean Time to Detect | From when malicious activity **starts** to when the SOC **detects** it (alert fires / is acknowledged) | The attacker's head start. Lower is better. |
| **MTTR** — Mean Time to Respond | From **detection** to **containment** (the response action that stops the bleeding) | How fast the SOC acts once it knows. Sometimes "Mean Time to *Resolve*" = detection → full recovery. Say which you mean. |
| **Dwell time** | From initial **compromise** to **eradication/containment** — how long the attacker was *in* | The headline breach metric; combines detection speed and response speed. |
| **Time to acknowledge / triage** | From alert **fired** to analyst **picks it up** | Measures queue backlog and staffing, independent of investigation depth. |
| **Alert volume** | Alerts per analyst per shift | Capacity and fatigue indicator. |
| **False-positive rate** | False positives ÷ total alerts | Detection quality and the main driver of alert fatigue. |
| **Escalation rate** | Fraction of alerts escalated past Tier 1 | Tuning and tier-balance indicator. |

An **SLA** (Service Level Agreement) turns a metric into a promise: e.g. "critical alerts are triaged
within 15 minutes and contained within 1 hour." SLAs are usually tiered by severity — critical alerts
get a tight clock, informational ones a loose one. SLAs are what the SOC manager reports against and
what an MSSP contract is built on.

Beware the trap: **metrics drive behaviour, and the wrong metric drives the wrong behaviour.** If you
reward analysts purely on "alerts closed per hour," they will close things fast, not well. Good SOC
management pairs speed metrics with quality metrics (accuracy, missed detections) so neither gets gamed.

### Runbooks, playbooks and SOAR

- A **runbook** is a documented, repeatable procedure for a recurring situation: "when you see a
  phishing-report alert, do these steps in this order." It makes a junior analyst act like a senior one
  and makes the *next* analyst handle the same thing the *same* way. Runbooks are what make a SOC
  consistent.
- A **playbook** is the same idea, usually a little broader (a whole response flow, with decision
  points), and is the unit **SOAR** automates. Common usage treats "runbook" and "playbook" as near
  synonyms; the important idea is *a pre-agreed, written procedure*.
- **SOAR** executes playbooks with little or no human action: automatically enrich an alert (look the
  IP up in the TIP, pull the user's recent logins, check the hash against the sandbox), open a case,
  and sometimes take a response action (quarantine the email, isolate the host). Automation is how a
  SOC handles growing volume without growing headcount linearly.

**When to automate vs keep a human in the loop:** automate the *repetitive, deterministic, low-risk*
work — enrichment, context-gathering, ticket creation, closing known-benign noise. Keep a human on
*judgement* and *high-impact irreversible* actions. Auto-enriching an alert is safe; auto-isolating a
production domain controller at 3 a.m. on a single medium-confidence signal is not. A good rule:
automate everything *up to* the decision, and let a human make the decision that has consequences.

### Shift handover and on-call

A SOC that runs 24×7 only works if knowledge survives the shift change. The **handover** (or
hand-off) is a short, structured briefing at the end of each shift: open/active incidents and their
state, anything "watch this" (a suspicious pattern not yet an incident), ongoing maintenance or change
windows that will generate benign-but-scary alerts, and any SLA clocks about to breach. A good handover
is written in the case system, not just spoken, so nothing depends on memory. **On-call** covers the
gaps: for SOCs that are not fully staffed overnight, a rota defines who gets paged for a
severity-critical event and how fast they must respond.

### Governance: escalation, communication, improvement

Around all the operational machinery sits a governance layer — the rules of the game:

- **Escalation paths.** Who gets told, and how fast, for each severity. A critical incident might go
  Tier 1 → Tier 2 → SOC manager → CISO → legal/comms within minutes; a low-severity one never leaves
  Tier 1. Pre-defining this removes "who do I call?" from the worst moment to decide it.
- **Communication.** Internal (keeping stakeholders and leadership informed in their language, not
  jargon) and, for serious incidents, external (customers, regulators, law enforcement — usually led by
  legal/comms, not the SOC). Clear, pre-agreed channels and templates matter.
- **Continuous improvement.** The loop that makes a SOC better over time: every incident gets a
  **lessons-learned / post-incident review**, every noisy rule gets tuned, every gap becomes a new
  detection or runbook. Frameworks like **MITRE ATT&CK** are used to measure *coverage* — which
  adversary techniques the SOC can actually see — and to prioritise where to improve next.

## Technique walkthroughs

At level 100 the "techniques" of SOC work are *processes*, not commands. Here is how to actually do the
two you will practise in the lab.

### Walkthrough 1 — Triaging and prioritising an alert queue

**What.** You open your shift to a queue of alerts and must decide, fast, **what to work first**.
**Why it works.** You cannot work everything at once, and not everything matters equally. A simple,
written rubric makes prioritisation *consistent* across analysts and *defensible* when a manager asks
"why did you work that one first?"

A standard rubric combines two dimensions:

1. **Severity** — how bad is the activity if real? (critical / high / medium / low)
2. **Asset criticality** — how important is the thing it is happening to? A beacon from a
   throwaway dev sandbox is not the same as a beacon from a domain controller.

Assign each a weight and multiply (or add — pick one and write it down):

```
  priority score = severity_weight x asset_criticality_weight

  severity:   critical = 4   high = 3   medium = 2   low = 1
  asset tier: Tier0 = 4 (crown jewels: DC, core DB)
              Tier1 = 3 (production servers, identity/SSO, admin hosts)
              Tier2 = 2 (standard user workstations)
              Tier3 = 1 (dev/test sandboxes, guest)

  work the queue in descending score; break ties by higher raw severity,
  then by earliest timestamp (the oldest alert has been bleeding longest).
```

So a **critical** alert on a **Tier 0** asset scores 4×4 = 16 and goes first; a **low** alert on a dev
box scores 1×1 = 1 and goes last. This is exactly what you will do in Lab Exercise 1.

**Expected output.** An ordered worklist — the sequence you would actually click through — with a score
beside each, so the ordering is transparent and reproducible.

### Walkthrough 2 — True positive vs false positive, with justification

**What.** For each alert, decide whether it reflects **real malicious (or genuinely suspicious)
activity** — a **true positive (TP)** — or is **benign activity that tripped a rule** — a **false
positive (FP)**.
**Why it works.** Triage is worthless if you escalate everything; the whole point of Tier 1 is to
*filter*. But a wrong FP call is how breaches get missed, so every call needs a one-line
**justification** grounded in evidence or context.

The method is **cross-reference the alert against context and baselines**:

- Is there a **known-good explanation**? An authorised vulnerability scan from the scanner's IP looks
  exactly like reconnaissance. A declared change-management window explains a burst of service
  restarts. An **EICAR test file** is a deliberately harmless string used to test AV — detecting it
  means the AV works, not that you are under attack.
- Is the signal **corroborated**? One weak indicator is a maybe; two independent ones pointing the same
  way (impossible-travel login *and* a flood of MFA prompts to the same user) is a TP.
- Does the **asset/context fit**? Encoded PowerShell from a random user is suspicious; the same from a
  systems-management server that is *known* to use encoded PowerShell is routine.

A **blocked attack is still a true positive** — the detection correctly spotted malicious activity; it
just also stopped it. Record it as TP (real), low urgency (contained), and move on.

**Expected output.** A TP/FP label per alert plus a one-sentence justification citing the deciding
evidence. You will do this in Lab Exercise 2.

### Walkthrough 3 — Investigation note and escalation decision

**What.** For one escalated alert, write a short **investigation note** and make an **escalation
decision**, using a pre-agreed template.
**Why it works.** A structured note forces you to answer the questions the next person (Tier 2, IR, the
manager) will ask, and makes the case defensible later. The template *is* the runbook for writing it.

A minimal note (the lab gives you a fuller template) answers:

- **What fired, and when** (alert ID, time, source).
- **What you found** (the enrichment and pivots: related events, affected asset, user, indicators).
- **Assessment** (TP/FP, severity, scope, confidence).
- **Decision** (close / escalate to Tier 2 / declare incident) **and why**.
- **Next action and owner** (what happens now and who does it).

**Expected output.** A completed note that a manager could read in 60 seconds and know exactly what is
going on and what you decided. You will do this in Lab Exercise 3.

### Walkthrough 4 — Computing SOC metrics from a timeline

**What.** Given a timeline of an incident, compute MTTD, time-to-acknowledge, MTTR and dwell time; and
from the queue, the false-positive rate.
**Why it works.** These numbers are how the SOC proves (or disproves) that it is improving. Being able
to derive them from raw timestamps is a core analyst skill and a staple of SOC reporting.

The method is just careful subtraction against clearly-defined reference points:

```
  MTTD                = detection_time - compromise_time        (how long the attacker ran unseen)
  time to acknowledge = ack_time       - alert_fired_time       (queue/triage lag)
  MTTR (respond)      = containment_time - detection_time       (speed of acting once detected)
  dwell time          = containment_time - compromise_time      (total attacker presence)
  false-positive rate = false_positives / total_alerts  x 100%  (detection quality / fatigue driver)
```

**Expected output.** Each figure in minutes (and FP rate as a percentage), which the lab's `check.py`
verifies. You will do this in Lab Exercise 4.

## Tools reference

Vendor-neutral categories — know the *function*, not the brand. One-line "what you'd use it for" each.

| Category | Function in the SOC | Example use |
|----------|---------------------|-------------|
| **SIEM** | Central log aggregation, correlation, alerting | "Search all auth logs for this username across every system in the last 24h." |
| **EDR / XDR** | Endpoint telemetry + response actions | "Show the process tree that spawned this PowerShell, then isolate the host." |
| **SOAR** | Playbook automation and orchestration | "On a phishing-report alert, auto-pull the email, detonate the link, open a case." |
| **TIP** | Threat-intel storage and enrichment | "Is this destination IP a known C2? What actor uses it?" |
| **Case / ticket management** | System of record: ownership, timeline, evidence, status | "Open incident INC-1234, assign Tier 2, attach the EDR timeline." |
| **Ticketing / ITSM (adjacent)** | Change records, asset/CMDB context | "Was there an approved change window that explains this reboot?" |
| **MITRE ATT&CK (framework, not a tool)** | Common language for techniques; detection-coverage mapping | "This maps to T1003 (OS Credential Dumping); do we detect it elsewhere?" |

## Common pitfalls

- **Alert fatigue.** The number-one operational failure mode. When analysts face thousands of
  mostly-false alerts, they stop reading them carefully, start bulk-closing, and eventually miss the
  one that mattered. Fatigue is not a discipline problem; it is a *tuning* problem. See Detection and
  mitigation below.
- **Treating every alert as an incident.** Most alerts are false or benign. Escalating everything
  buries the real incidents and burns out Tier 2. The tier model exists precisely to filter.
- **Prioritising by severity alone.** A "critical" alert on a disposable sandbox can wait; a "high" on
  a domain controller cannot. Severity *and* asset criticality, together.
- **No case = no memory.** Work done in someone's head or a chat window does not survive the shift and
  cannot be measured. If it is not in the case, it did not happen.
- **Gaming the metrics.** Optimising "time to close" alone teaches analysts to close fast, not
  correctly. Balance speed metrics with quality metrics.
- **Automating judgement.** SOAR is for repetitive enrichment and low-risk actions, not for
  irreversible high-impact decisions on weak signals. Automate up to the decision; gate the decision.
- **Confusing SOC with SOC 2.** Again: the team vs the audit report. Don't mix them in an interview.

## Detection and mitigation

For a defensive-process module, "detection and mitigation" is really **how to keep the SOC itself
healthy and effective** — because an unhealthy SOC is how attacks get missed. Two things matter most.

### Reducing alert fatigue

Alert fatigue is reduced by *lowering the false-positive rate* and *protecting analyst attention*, not
by telling people to try harder:

- **Tune aggressively.** Every false positive is a bug in a detection rule. Feed Tier 1's FP calls back
  to detection engineering, who refine the rule (tighten conditions, add allowlists for known-good like
  the authorised scanner IP or the management server's encoded PowerShell). A rule that is >90% false
  positive should be fixed or retired, not endured.
- **Suppress and group.** Collapse 500 identical alerts into one case. Suppress known maintenance and
  change-window noise automatically.
- **Automate the boring enrichment.** If analysts spend triage time copy-pasting IPs into lookups,
  SOAR should be doing it before they ever see the alert.
- **Prioritise ruthlessly.** A clear severity × asset-criticality rubric means attention goes to what
  matters first, so the queue backlog does not itself become the threat.
- **Measure fatigue.** Track alerts-per-analyst and FP rate as first-class metrics; a rising FP rate is
  an early warning that detection quality — and analyst attention — is degrading.

### Measuring SOC effectiveness

You cannot improve what you do not measure. A SOC demonstrates effectiveness with a small, honest set
of numbers, reviewed on a regular cadence:

- **Speed:** MTTD, MTTR, dwell time, time-to-acknowledge — trending *down* over time.
- **Quality:** false-positive rate (down), and detections that *fired when they should have* (up).
  Red-team/purple-team exercises test whether known techniques are actually caught.
- **Coverage:** map detections to **MITRE ATT&CK** and track which techniques you can see; the gaps are
  your improvement backlog.
- **The caveat:** every metric can be gamed, and no single number tells the truth. Pair speed with
  quality, review the misses (not just the wins) in post-incident reviews, and treat the metrics as a
  conversation starter, not a scoreboard.

Continuous improvement closes the loop: detections get tuned, runbooks get updated, coverage gaps get
filled, and the next shift inherits a slightly sharper SOC than the last one did.

## Key takeaways

- A **SOC** exists to shorten the time from "attack starts" to "competent response underway," and it is
  run as a **process**, measured by numbers.
- The **tier model** (T1 triage → T2 investigation → T3/hunt, with **detection engineering** feeding
  the rules and a **SOC manager** over it) is a triage funnel: cheap fast eyes up front, scarce expert
  eyes at the back, with a feedback loop that tunes out noise.
- The **alert lifecycle** — ingest → triage → investigate → escalate → respond → close — is the spine
  of all SOC work, and **case/ticket management** is the thread that runs through it and makes it
  measurable.
- Prioritise with **severity × asset criticality**, not severity alone; classify every alert **TP/FP**
  with a justification; a **blocked attack is still a true positive**.
- Know the metrics cold: **MTTD, MTTR, dwell time, false-positive rate**, and the SLAs built on them —
  and remember that the wrong metric drives the wrong behaviour.
- **Runbooks/playbooks + SOAR** make the SOC consistent and scalable; automate the repetitive and
  low-risk, keep a human on judgement and irreversible actions.
- The central operational enemy is **alert fatigue**; you beat it by **tuning** (lowering the FP rate),
  not by willpower. For the hands-on detection, hunting and IR craft this module only names, go to
  **Module 25**, **SOC-200 (OSDA)** and **IR-200**.

## Further reading

Public references only.

- NIST SP 800-61r2, *Computer Security Incident Handling Guide* — the canonical incident-response
  lifecycle a SOC's escalation/response process is built on. https://csrc.nist.gov/pubs/sp/800/61/r2/final
- NIST Cybersecurity Framework (CSF) 2.0 — the Detect and Respond functions frame what a SOC owns.
  https://www.nist.gov/cyberframework
- MITRE ATT&CK — the common language for techniques and the basis of detection-coverage mapping.
  https://attack.mitre.org/
- MITRE D3FEND — defensive technique/countermeasure knowledge base. https://d3fend.mitre.org/
- SANS, *Building and Maintaining a Security Operations Center* and the SANS SOC Survey series — public
  guidance and benchmarks on SOC structure, staffing and metrics. https://www.sans.org/
- FIRST — *Computer Security Incident Response Team (CSIRT) Services Framework* and incident-handling
  resources. https://www.first.org/
- EICAR standard anti-malware test file (what Lab alert A05 is about). https://www.eicar.org/download-anti-malware-testfile/
- OffSec **SOC-200 (OSDA)** and **IR-200** — where the hands-on detection, hunting and incident-response
  craft this foundational module only introduces is actually taught. https://www.offsec.com/courses/soc-200/
