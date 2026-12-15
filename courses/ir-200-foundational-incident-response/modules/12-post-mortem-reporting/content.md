# Post-Mortem Reporting

Course: IR-200, Module 12 · Level 200 (OSIR) · **Final module**

> Official description: *Create technical records of incidents to improve responses to future incidents
> and reinforce the value of information security services.*

This is the last module of the course, and it closes the loop on everything that came before. Modules
06-08 **detected, evidenced and scoped** an incident; Module 09 **contained** it; Module 10 **eradicated
and recovered** from it; Module 11 **assessed its impact**. None of that work pays forward unless someone
writes it down. The **post-incident (lessons-learned) phase** turns one incident into durable
improvement: a technical record that a future responder can learn from, a root-cause finding that drives
real fixes, and metrics that tell leadership whether the security programme is getting better or worse.

The deliverable is the **post-mortem report** (also called the post-incident review, after-action report,
or incident report) and its companion, a **prioritised remediation plan**. Done well, it is the artifact
that most *reinforces the value of information security services* — it is where the invisible work of the
SOC becomes a readable story with numbers, owners and dates. Done badly, it is a file nobody reads, or
worse, a blame exercise that teaches everyone to hide the next incident.

The running example throughout is the same incident the earlier modules handled: **IR-2026-0455**, the
compromise of **WEB01** (the ParcelTrack customer portal at the fictional Calder Shipping Co.) via an
unpatched file-upload flaw, **CVE-2026-48155**. The lab asks you to write its post-mortem from the closed
case's artifacts.

## Learning objectives

By the end of this module you should be able to:

1. **Structure a post-incident report** top-down so a single document serves both a non-technical leader
   (executive summary + metrics) and a technical reader (timeline, root cause, remediation), and know
   what belongs in each section.
2. Perform a **root-cause analysis** with the **5-whys** method, distinguishing the *symptom* from the
   *cause* and following the chain down to the organisational gap behind it.
3. Reconstruct an accurate **incident timeline** and compute the response **metrics** (dwell time, mean
   time to contain, time to recover) that make the report measurable.
4. Run a **blameless** "what worked / what didn't" retrospective, and write a **prioritised remediation
   plan** in which every action has an **owner**, a **priority**, a **category**, and a mapping to the
   finding it fixes — including **detection improvements** built from the incident's own IOCs.
5. Decide the report's **distribution** — who receives which version — and understand how the post-mortem
   feeds back into the start of the lifecycle.

## Background

### Where the post-mortem sits in the lifecycle

```
  NIST SP 800-61 phases                 this module
  ---------------------                 -----------
  Preparation                    ◀── the post-mortem FEEDS this (new detections, controls, playbooks)
  Detection & Analysis  (M06-08)
  Containment, Eradication,
    Recovery            (M09-11)
  Post-Incident Activity (M12) ◀── you are here: the lessons-learned report that closes the loop
```

NIST SP 800-61's fourth phase is *Post-Incident Activity*: the "lessons learned" meeting and report held
after recovery. Its explicit purpose is to improve the next response — which is why the arrow from this
phase loops back to **Preparation**. A post-mortem that produces no change to detections, controls or
playbooks has not done its job; it is a filing exercise. The output of this module is the input to the
*next* incident's preparation.

### The anatomy of a post-mortem report

A good report is written **top-down**, like a news article: the most important, least technical
information first, with depth available to those who read on. The standard sections:

| Section | Audience | Answers |
|---------|----------|---------|
| **Executive summary** | Leadership | What happened, to what, how bad, what now — in one paragraph |
| **Timeline** | Technical + audit | Exactly when each event occurred, oldest-first |
| **Root-cause analysis** | Technical | *Why* it happened — the cause, not the symptom |
| **Impact** | Leadership + legal | What was lost or put at risk (C/I/A + business) |
| **Metrics** | Leadership | Dwell time, time to contain, time to recover — the numbers |
| **What worked / what didn't** | Everyone | An honest, blameless retrospective |
| **Remediation plan** | Owners | Prioritised, owned actions mapped to the findings |
| **Lessons learned** | Everyone | Durable takeaways that outlive this host |
| **Distribution** | Author | Who gets which version |

The executive summary is the most-read and most-skipped-past section: most leaders read *only* it. It must
be self-contained — name the affected asset and what was exploited, give the impact and the current
status, and use no jargon or IOCs.

### Root-cause analysis: symptom vs. cause, and the 5-whys

The single most common failure in incident reporting is **mistaking the symptom for the cause**. "A web
shell was uploaded" is a symptom. So is "the host beaconed to a C2 server." If your remediation deletes
the web shell and stops, the host is re-compromised through the same door minutes after it faces the
internet again. The **root cause** is the reason the compromise was *possible*: here, an
*unauthenticated file-upload vulnerability on an unpatched, un-inventoried internet-facing application*.

The **5-whys** technique forces you past the first answer by asking "why?" repeatedly until you reach
something you can actually fix at the process level:

```
  Symptom : WEB01 is beaconing to 203.0.113.66 and has a web shell in uploads/
     │  why?
     ▼  an attacker got remote code execution and planted persistence
     │  why?
     ▼  they wrote an executable .php into a web-served directory and ran it
     │  why?
     ▼  POST /upload.php accepted it with no type/extension validation (CVE-2026-48155)
     │  why?
     ▼  WEB01 ran ParcelTrack 2.3.1; the fix (2.3.4) was available but not installed
     │  why?
     ▼  the DMZ app was outside the asset/patch inventory — nobody tracked its releases
  ROOT CAUSE : an internet-facing app with a known vuln was left unpatched because it
               was not inventoried or patch-managed
```

Notice the chain bottoms out in an **organisational** gap, not a technical one. That is deliberate: the
technical fix (patch to 2.3.4) fixes *this* host; the process fix (inventory and patch-manage every
internet-facing app) prevents the *class* of incident. A mature root-cause analysis produces both. Other
methods you may see — a fishbone/Ishikawa diagram, a fault tree, Toyota's 5-whys — all serve the same end:
don't stop at the first cause.

### Metrics: making the report measurable

Metrics are what let you compare this incident to the last one and show leadership whether the programme
is improving. The core incident-response metrics:

```
  first malicious activity        detection           containment           restored
  2026-12-11T03:14                2026-12-14T08:40     09:05                 2026-12-16T09:00
  │                               │                   │                     │
  ├────────── DWELL TIME ─────────┤                   │                     │
  │             (~77 h)           ├──── MTTC (25 m) ───┤                     │
  │                               ├────────── TIME TO RECOVER (~48 h) ───────┤
```

- **Dwell time** (a.k.a. time-to-detect): first malicious activity → detection. The headline attacker
  metric — how long they operated unseen.
- **Mean time to contain (MTTC)**: detection → containment. How fast the team reacts *once it sees*.
- **Time to recover**: detection (or containment) → restored to production.

The story these numbers tell IR-2026-0455 is stark and useful: a **77-hour dwell** with a **25-minute
containment** says the responders were fast once the problem was *seen* — the weakness was **detection
speed**. That single comparison points the remediation plan straight at detection coverage, not at the
responders. Metrics turn opinions ("we should be faster") into evidence about *where*.

### Blameless post-mortem culture

A post-mortem is **blameless**: it describes what the system and process allowed to happen, never who to
punish. This is not politeness; it is engineering. The moment a review becomes a search for a culprit,
three things happen: people stop volunteering what they know, the *real* (systemic) causes go unexamined
because a convenient individual "cause" was found, and the next incident gets hidden instead of reported.

The practical discipline is to reframe every finding as a missing control or process:

| Blaming (wrong) | Blameless (right) |
|-----------------|-------------------|
| "The admin forgot to patch ParcelTrack." | "The DMZ app was outside the patch-management inventory, so no one tracked its releases." |
| "The analyst missed the beacon for three days." | "There was no detection for low-and-slow outbound beaconing, so it relied on manual correlation." |
| "Someone left the upload endpoint open." | "Upload handling had no server-side type validation and no WAF policy in front of it." |

The test: if a finding names a person, rewrite it until it names a *system or process gap*. Every one of
those rewrites also happens to point directly at a remediation action — which is the whole point.

### The remediation plan: owned, prioritised, mapped

Findings without actions are just complaints. The remediation plan converts the retrospective into a
tracked list where **every action has a single named owner** (a role: "SOC Lead", "Platform Team"), a
**priority** (P1/P2/P3), a **category**, a **due date**, and a mapping to the **finding it addresses**. An
action with no owner is a wish; an action with no due date never happens; an action not mapped to a
finding is scope creep.

Three categories must be present for the plan to actually close the incident's lessons:

- **Root-cause remediation** — fix the cause (patch ParcelTrack to 2.3.4 fleet-wide; close the inventory
  gap). Without this the incident recurs.
- **Detection improvements** — turn the incident's own IOCs and behaviours into lasting detections (alert
  on the C2 indicators; file-integrity monitoring on web roots, cron and `/etc/ld.so.preload`; egress
  beaconing analytics). This is the single highest-leverage output of most post-mortems: you were blind
  to *this* once; be sure you never are again.
- **Preventive / hardening / process controls** — stop the whole class of problem (a DMZ patch SLA, a WAF
  upload policy, golden images for fast rebuilds).

Detection improvements deserve special emphasis in a defensive course: the IOCs you collected during the
incident (`09_artifact_iocs.csv` in the lab) are perishable intelligence. Deploying them as detections
*before* the host is restored is what underwrites the recurrence watch window — a re-compromise attempt
trips an alert instead of succeeding silently.

### Distribution: who gets which version

One incident often needs several cuts of the same report, because the audiences differ:

- **Leadership (CIO/CISO/board):** the executive summary, the metrics, and the remediation owners and
  dates. One page. No IOCs.
- **Technical teams (SOC, IR, engineering):** the full report — timeline, root-cause analysis, IOCs, and
  the detection logic they must build.
- **Application / platform owners:** the root cause, the impact, and the remediation items assigned to
  them.
- **Legal / compliance (when relevant):** the impact and scope, the evidence/chain-of-custody status, and
  the breach-notification assessment.

Deciding distribution is part of writing the report, not an afterthought: a report that reaches only the
SOC changes nothing at the leadership or application-owner level, which is where most root-cause fixes are
actually funded and owned.

## Technique walkthroughs

The lab gives you a *closed* incident's artifacts and asks you to write its post-mortem as a structured
`postmortem.json`. These walkthroughs are the method you apply to those artifacts.

### Reconstructing the timeline

Work from the authoritative evidence-backed events — here, `01_incident_timeline.csv`, every row sourced
from a disk-image log, netflow or the case record. Put them oldest-first, keep ISO-8601 timestamps, and
make sure the lifecycle milestones are all present: initial access, detection, containment, eradication,
recovery, closure.

```bash
# the incident's events, already evidence-sourced
curl -s http://localhost:8691/intake/01_incident_timeline.csv
```

Expected: a chronological sequence from `2026-12-11T03:14:02Z` (the `POST /upload.php`) through detection
at `2026-12-14T08:40Z`, containment at `09:05Z`, the rebuild, and restoration on `2026-12-16`. The skill
is selecting the *load-bearing* events and ordering them correctly — a timeline out of order, or missing
the detection or containment moment, is unusable for computing metrics.

### Computing the metrics

```bash
# the timestamps and definitions
curl -s http://localhost:8691/intake/05_metrics_inputs.md
```

Dwell time = detection − first activity = `2026-12-14T08:40` − `2026-12-11T03:14` = 3 days + 5 h 26 min ≈
**77.4 hours**. MTTC = containment − detection = `09:05` − `08:40` = **25 minutes**. Report these as
numbers, not adjectives — "fast" means nothing next to "25 minutes, down from 4 hours last quarter".

### Driving the 5-whys to the root cause

```bash
curl -s http://localhost:8691/intake/02_root_cause_evidence.md
```

Start at the symptom (the web shell / the beacon) and ask "why?" until you reach a process gap. Record the
`symptom`, the `whys` ladder, and the `root_cause` separately so a reader can see you did not stop at the
first answer. The root cause must name the **upload flaw** *and* tie it to the **unpatched version**
(CVE-2026-48155 / ParcelTrack 2.3.1 → 2.3.4) — the symptom and the cause are different fields for a
reason.

### Writing the blameless retrospective and remediation plan

```bash
curl -s http://localhost:8691/intake/06_response_log.md   # raw retro notes
curl -s http://localhost:8691/intake/08_postmortem_catalog.md  # controlled vocabulary
```

Turn the retro notes into `what_worked` and `what_didnt` lists, rewriting any individual-blaming note as a
process/system gap. Then turn each gap into a remediation action with an owner, priority, category and the
finding it addresses — making sure you have a root-cause fix, at least one detection improvement, and at
least one preventive/process control.

### Submitting to the review gate

```bash
cp submission.example.json postmortem.json    # fill it in
curl -s http://localhost:8691/grade -H 'Content-Type: application/json' \
  --data-binary @postmortem.json | jq .
```

The grader plays the reviewer who signs off the report before distribution: it checks structure,
timeline accuracy and ordering, the symptom-vs-cause root-cause chain, the metrics, the owned/prioritised
remediation plan, and the blameless retrospective.

## Tools reference

| Tool | Role in post-mortem reporting | One-line example |
|------|-------------------------------|------------------|
| 5-whys | Drive from symptom to root cause | ask "why?" ≥5 times until you reach a process gap |
| Fishbone / Ishikawa | Alternative RCA for multi-factor causes | group candidate causes by people/process/tech/environment |
| Timeline reconstruction | Order evidence-sourced events | one row per event, ISO-8601, oldest-first |
| Dwell / MTTC / MTTR metrics | Make the report measurable | `MTTC = t(contain) − t(detect)` |
| IOC → detection conversion | Turn the incident into lasting coverage | alert on the C2 IP/domain + artifact hashes from the case |
| RACI / owner+due tracking | Make remediation accountable | each action: one owner role, one due date |
| `curl` / `jq` (this lab) | Read artifacts and submit the report | `curl -s localhost:8691/grade --data-binary @postmortem.json` |

## Common pitfalls

- **Symptom as root cause.** Writing "a web shell was uploaded" as the cause and remediating only the
  shell. The host is re-owned through the same unpatched flaw. Drive the 5-whys to the process gap.
- **The report nobody reads.** Burying the one paragraph leadership needs under ten pages of IOCs. Write
  top-down; make the executive summary self-contained.
- **Blame instead of analysis.** Naming a person as the cause. It is factually shallow (people operate
  inside systems) and it poisons the next report. Reframe every finding as a missing control.
- **Unowned remediation.** A list of "we should…" with no owner, priority or date. Nothing happens.
  Assign a single role and a due date to each action.
- **No detection improvement.** Closing the incident without converting its IOCs/behaviours into lasting
  detections — guaranteeing you are blind to the recurrence too.
- **Adjectives instead of metrics.** "We responded quickly" with no numbers. Compute dwell time and MTTC;
  they are what show improvement over time.
- **Fixing the instance, not the class.** Patching the one host and never checking the fleet for other
  vulnerable instances, or never creating the patch SLA that prevents the next one.
- **Letting the lessons die in the document.** A post-mortem whose remediation items are never tracked to
  completion. The loop back to Preparation only closes if the actions actually ship.

## Detection and mitigation

This is a defensive module and the capstone of the course, so "detection and mitigation" here *is* the
deliverable: the post-mortem's job is to produce the forward-looking detections and controls that make the
next incident shorter. For IR-2026-0455 specifically, the report should drive:

- **Detection improvements from the incident's own telemetry:** alerts on the C2 indicators
  (`203.0.113.66`, `cdn-metrics-sync.net`) and the artifact hashes; **egress-beaconing analytics** for
  periodic low-volume outbound to rare destinations (the 77-hour dwell existed because this was missing);
  and **file-integrity monitoring** on web roots, `/etc/cron.d`, `/etc/systemd/system` and
  `/etc/ld.so.preload`, alerting on new executables at write time.
- **Root-cause remediation fleet-wide:** patch all ParcelTrack to 2.3.4, and close the inventory/patch
  gap with a DMZ patch SLA so no internet-facing app sits unmanaged again.
- **Preventive hardening:** refuse PHP execution under upload directories and front the app with a WAF
  upload policy (defence-in-depth against the exploited class).
- **Recovery resilience:** golden images and marked last-known-good backups so the next rebuild is routine
  and fast.

Each of these is tracked in the remediation plan with an owner and a due date, and the detections are
deployed *before* the host is restored, feeding the recurrence watch window.

## Key takeaways

- The post-incident phase closes the lifecycle loop: a post-mortem exists to **improve the next
  response**, and its remediation plan is the input to the next incident's *Preparation*.
- Write **top-down**: a self-contained executive summary for leadership, with timeline, root cause and
  remediation depth beneath it for technical readers.
- Separate **symptom** from **root cause**; use **5-whys** to drive past the first answer to the
  organisational gap, and remediate both the instance and the class.
- Make it **measurable**: dwell time and MTTC turn "we did well" into evidence about *where* to invest —
  for IR-2026-0455, a 77-hour dwell beside a 25-minute containment points squarely at detection.
- Keep it **blameless**: describe system and process gaps, never culprits — it is both more accurate and
  what keeps people reporting honestly.
- Every remediation action has an **owner, priority, category and a mapping to its finding**, and the plan
  always includes a **detection improvement** built from the incident's IOCs.
- Decide **distribution** deliberately: leadership, technical teams, application owners and legal each need
  a different cut of the same report.

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — §3.4 *Post-Incident Activity*
  (lessons-learned meetings, the report, and using collected incident data/metrics).
- NIST SP 800-184, *Guide for Cybersecurity Event Recovery* — recovery metrics and after-action
  improvement.
- SANS *Incident Handler's Handbook* (the PICERL process) — the *Lessons Learned* step.
- Google SRE, *Postmortem Culture: Learning from Failure* (SRE Book, ch. 15) — the canonical treatment of
  the blameless post-mortem and actionable remediation.
- *The 5 Whys* (Toyota Production System) and Ishikawa's cause-and-effect ("fishbone") diagram — root-cause
  analysis methods.
- VERIS / the Verizon DBIR schema, and FIRST's guidance — standard vocabularies for classifying incidents
  and comparing metrics across them.
- MITRE ATT&CK — using mapped techniques (e.g. T1505.003 Web Shell, TA0003 Persistence) as a shared
  language in the timeline and remediation so detection coverage is auditable.
