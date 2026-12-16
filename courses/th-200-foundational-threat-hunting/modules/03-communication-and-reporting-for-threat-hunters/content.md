# Communication and Reporting for Threat Hunters

Course: TH-200, Module 03 · Level 200 (OSTH)

A hunt that is never written down did not happen. Module 01 taught you the hunt
loop (hypothesis -> scope -> collect -> analyze -> conclude) and Module 02 gave
you the threat-actor landscape that feeds your hypotheses. This module covers the
step that turns an hour of querying into a durable asset for the whole security
org: the **hunt report**, the **ATT&CK coverage layer**, and the **hand-off** to
the teams who act on what you found. It also covers how intelligence reaches you
under the **Traffic Light Protocol (TLP)** and how you mark your own output so it
can be shared safely.

This is an applied-writing module. There is no new tooling to install. The skill
is communicating analytic work precisely, to the right audience, with claims that
are supported by evidence and tagged with honest confidence.

## Learning objectives

By the end of this module you will be able to:

1. Produce a structured hunt report with every required field (hypothesis, scope,
   data sources, methodology, findings, confidence, recommendations) and an
   executive summary written for non-analysts.
2. Apply the Traffic Light Protocol (TLP 2.0) correctly, both to intelligence you
   receive and to reports you issue.
3. Map hunt findings to the correct MITRE ATT&CK tactic and technique IDs and
   express them as an ATT&CK Navigator coverage layer.
4. State findings with calibrated analytic confidence using estimative language,
   and separate evidence from inference.
5. Route a finding to the correct consumer: incident response (IR) for active
   compromise, detection engineering for durable coverage, or back to the hunt
   backlog when inconclusive.
6. Define and compute hunt-program metrics (technique coverage, dwell time,
   detections created) and explain what each does and does not tell you.

## Background

### The hunt is not finished when the query returns

New hunters treat the report as paperwork done after the "real" work. That is
backwards. The report is the product. A hunt produces four kinds of durable
output, and all four live in the report or in artifacts the report points to:

1. **Findings** — what you concluded, with the evidence.
2. **Coverage** — which adversary behaviors you looked for, whether or not you
   found them. A clean hunt (no findings) still has high value: it tells the org
   "we looked for ATT&CK T1053.005 persistence across the finance subnet on this
   date and did not see it." That is a documented assurance, not a wasted day.
3. **Detections** — new or improved alerting handed to detection engineering.
4. **Knowledge** — reusable queries, data-gap notes, and tuned hypotheses that
   make the next hunt faster.

If any of these only exists in your head or your terminal history, the hunt
under-delivered. Everything below is in service of capturing them.

### The Traffic Light Protocol (TLP 2.0)

Threat hunters sit between intelligence producers (CTI teams, ISACs, vendors) and
intelligence consumers (SOC, IR, leadership). Most of that intelligence arrives
with a **handling marking**, and your reports carry markings onward. The common
standard is FIRST's Traffic Light Protocol, version 2.0.

| Label | Who you may share with | Typical use |
|-------|------------------------|-------------|
| `TLP:RED` | Named recipients only, in the meeting/thread where it was given. No forwarding. | A specific ongoing incident, source-sensitive detail |
| `TLP:AMBER` | Your organization and its clients, on a need-to-know basis | Most actionable CTI about a threat to your sector |
| `TLP:AMBER+STRICT` | Your organization only (not clients/third parties) | Same, but may not leave the company |
| `TLP:GREEN` | The community/sector, but not public channels | Sector-wide advisories |
| `TLP:CLEAR` | Anyone, publicly | De-sanitized, publishable information |

Two rules a hunter must not get wrong:

- **You cannot up-share.** If a tip arrives `TLP:AMBER+STRICT`, your hunt report
  built on it is at most `TLP:AMBER+STRICT`. A marking only ever becomes more
  restrictive as it is combined, never looser.
- **Mark the report, not just the email.** Put the TLP label in the report header
  and in the footer of every page/section that will be read on its own (an
  executive summary that gets pasted into a deck, for instance).

TLP governs *distribution*. It is separate from *confidence* (how sure you are the
finding is true) and from *severity* (how bad it is if true). Keep the three
distinct; they are three different columns in a mature report.

### Anatomy of a hunt report

A hunt report has a fixed skeleton. Fixed structure is a feature: readers learn
where to look, and nothing load-bearing gets forgotten. The required fields:

```
Header         Title, hunt ID, date, author, TLP marking, status
Executive      3-6 sentences for a non-analyst: what we hunted, what we found,
  summary      what we need you to do. No jargon, no query syntax.
Hypothesis     The testable statement the hunt set out to prove or disprove,
               and where it came from (CTI tip, incident, framework gap, anomaly).
Scope          Hosts/subnets/users/time window examined. What was explicitly
               out of scope. The data date range.
Data sources   Each telemetry source used, its retention, and known gaps
               ("no command-line auditing on FIN-WS-04 before 10 Nov").
Methodology    How you tested the hypothesis: the logic of the queries, the
               pivots, the enrichment. Enough that a peer could reproduce it.
Findings       Each finding: title, ATT&CK ID(s), affected assets, the evidence,
               confidence, severity, and the recommended consumer (IR / DE).
Coverage       The ATT&CK techniques hunted, found vs not-found vs data-gap.
Recommendations Prioritized, actionable, and addressed to a named owner.
Appendix       Raw queries, IOCs, full evidence excerpts, data-gap register.
```

The body of this module walks each field. The lab has you fill the whole
skeleton from a dataset.

### Separating evidence from inference, and calibrating confidence

The single most common reporting failure is stating an inference as if it were an
observation. Discipline: write what the telemetry *shows*, then, separately, what
you *infer* from it.

> **Observed:** On 2026-11-18 at 14:02 UTC, `FIN-WS-04` ran
> `schtasks.exe /create /tn "MsEdgeUpdateX" /tr "regsvr32 /s /u /i:http://..."`
> (Sysmon EID 1, parent `cmd.exe`, user `svc_backup`).
> **Inferred:** This is adversary persistence (ATT&CK T1053.005) using a
> masquerading task name. Confidence: **high** — the task name imitates a real
> product, the action is a LOLBin download-and-execute, and `svc_backup` has no
> legitimate reason to create scheduled tasks.

Confidence should use consistent, defined language rather than ad-hoc adjectives.
A simple, defensible scale (adapted from estimative-probability practice):

| Confidence | Meaning | Rough likelihood the finding is true |
|------------|---------|--------------------------------------|
| High | Multiple independent evidence sources agree; benign explanation effectively ruled out | ~80-95% |
| Moderate | Evidence is consistent with the finding but a benign explanation is not fully excluded | ~45-75% |
| Low | Single weak signal, or evidence fits several explanations | ~15-40% |
| Inconclusive | Could not test — data gap or insufficient telemetry | not a probability; a coverage gap |

Never write "100%" and never write "0%". Reserve `inconclusive` for things you
could not test (a data gap), not for things you tested and found absent. "Tested
and absent" is a *coverage* result and belongs in the coverage section, not as a
weak finding.

### Writing for different audiences

One hunt, three readers, three registers. The facts are the same; the framing is
not.

```mermaid
flowchart LR
  H[Completed hunt] --> E[Executive summary\nfor management]
  H --> O[Findings + hand-off\nfor SOC / IR]
  H --> D[Detection logic\nfor detection engineering]
  E -->|risk, cost, decision| MGMT[Leadership]
  O -->|who/what/where, act now| SOCIR[SOC / IR]
  D -->|query, data source, FP rate| DE[Detection engineering]
```

- **Management / leadership.** Answer three questions in plain language: *Are we
  compromised? What is the business risk? What do you need to decide or fund?*
  No ATT&CK IDs in the first sentence, no query syntax, no tool names they do not
  recognize. Lead with the conclusion; put certainty in words ("we assess with
  high confidence") not percentages they will over-read.
- **SOC / IR.** They need to act. Give the affected assets, the timeline, the
  IOCs, the containment-relevant facts, and a clear statement of whether this is
  *live* (needs an incident opened now) or *historical* (contained/closed). Be
  precise and terse; they will pivot from your artifacts.
- **Detection engineering.** They turn your finding into a standing control. Give
  the behavior, the exact telemetry field(s) that caught it, a candidate detection
  logic, the expected false-positive sources, and the validation data. A finding
  with no path to a detection is a finding that will recur.

### Metrics for a hunt program

Leadership funds what it can measure. Three metric families, with honest caveats:

- **Coverage** — what fraction of relevant adversary behavior you have hunted
  and/or have detections for. Usually expressed against the ATT&CK matrix: a count
  or heatmap of techniques with a hunt and/or a detection, scoped to techniques
  relevant to your environment and threat model. *Caveat:* a technique marked
  "covered" by one narrow query is not fully covered. Coverage is a prompt for
  conversation, not a score to maximize. Counting raw technique tiles rewards
  breadth over depth.
- **Dwell time** — the interval between initial compromise and detection. A
  hunting program's job is to drive it down by finding intrusions before alerts
  do. *Caveat:* you can only measure dwell time for intrusions you eventually
  found; it says nothing about those still undetected. Report it as a trend, with
  the sample size, not as a single headline number.
- **Detections created / improved** — the count (and quality) of standing
  detections that came out of hunts. This is the clearest evidence that hunting
  pays forward. Pair it with how many have fired on true positives since.

Supporting operational metrics: hunts run per period, mean hypothesis-to-report
time, data gaps discovered and closed, findings handed to IR. Avoid vanity
metrics (hours logged, queries run) that reward activity over outcome.

### ATT&CK Navigator for coverage communication

MITRE ATT&CK Navigator is a web tool that renders the ATT&CK matrix and lets you
color techniques and attach scores/comments, saved as a JSON **layer** file. It is
the lingua franca for showing coverage because the audience already knows the
matrix.

For a hunt report you typically produce a layer where each technique you hunted is
scored and colored:

- found (confirmed malicious activity),
- hunted-not-found (looked, telemetry present, nothing seen — a documented
  assurance),
- data-gap (could not hunt — no telemetry), and
- not-in-scope.

A single hunt's layer is narrow (a handful of techniques). A *program* layer is
the union of many hunts and is what leadership sees. The layer file is plain JSON;
you can hand-build a small one. The lab includes a minimal layer you extend. The
key fields per technique are `techniqueID`, `score` or `color`, `comment`, and
`enabled`.

### Knowledge management

The last job of the report is to make the next hunt cheaper. Capture, somewhere
durable and searchable (a wiki, a hunt repo, a case system):

- the **hypothesis and its outcome**, so nobody re-runs a disproved hunt blindly;
- the **queries**, parameterized and reusable;
- the **data-gap register** — every "we could not see X" becomes a telemetry
  engineering ticket; and
- **tuning notes** — the false positives you ruled out, so the next analyst does
  not re-investigate the backup service account that legitimately touches LSASS.

A consistent hunt ID scheme (e.g. `HUNT-2026-018`) threads the report, the
Navigator layer, the detection tickets, and the IR case together.

## Technique walkthroughs

Each "technique" here is a reporting/communication move. For each: what it is, why
it works, and a worked snippet.

### Writing the hypothesis and scope

**What.** State a single, falsifiable claim and bound it. Source the hypothesis.

**Why.** A vague hypothesis ("look for bad stuff on finance boxes") cannot be
proved, disproved, or scoped, so it can never be reported as covered. A bounded
hypothesis tells the reader exactly what the hunt does and does not assure.

**Snippet.**

```
Hypothesis (H1): A ransomware affiliate matching the TLP:AMBER advisory
  "CRIMSON TARPON" (2026-11-15) has established scheduled-task persistence
  that executes a LOLBin downloader on hosts in the finance subnet.
Source: CTI tip ref CTI-2026-204 (TLP:AMBER).
Scope: 10.20.5.0/24 (finance workstations + FIN-FS-01), 2026-11-11 to
  2026-11-18. Out of scope: servers in 10.20.6.0/24, user web browsing.
```

### Documenting data sources and gaps

**What.** List each source, its coverage window, and what it cannot see.

**Why.** A finding is only as strong as the telemetry behind it, and a *non*-finding
is meaningless without knowing whether you could have seen the thing. The data-gap
line is where "inconclusive" findings come from, and it is the raw material for
telemetry-engineering tickets.

**Snippet.**

```
Sysmon (EID 1,3,22)  EDR fleet   full subnet, 90-day retention   OK
Windows Security 4688               FIN-WS-04 only after 10 Nov   GAP: no
                                                                  cmdline
                                                                  auditing
                                                                  before
Zeek dns.log         network sensor  subnet egress, 30-day        OK
```

### Writing a finding: evidence then inference

**What.** Title, ATT&CK ID(s), assets, observed evidence (quoted/trimmed),
inferred meaning, confidence, severity, recommended consumer.

**Why.** Separating the two halves lets a reviewer check your logic and lets a
reader at any level stop where they need to. The ATT&CK ID makes the finding
comparable and routable.

**Snippet.** (full example in the answer key)

```
F1  Scheduled-task persistence via LOLBin downloader
    ATT&CK: T1053.005 (Scheduled Task), T1218.010 (Regsvr32)
    Assets: FIN-WS-04 (10.20.5.44), user context svc_backup
    Observed: schtasks /create "MsEdgeUpdateX" -> regsvr32 /i:http://...
              (Sysmon EID 1, 2026-11-18 14:02 UTC); matching outbound
              (Sysmon EID 3) to 198.51.100.77:443.
    Inferred: adversary persistence + staging; task name masquerades.
    Confidence: HIGH   Severity: HIGH   -> IR (live)
```

### Assigning calibrated confidence

**What.** Pick from the defined scale; justify in one clause.

**Why.** "Suspicious" means different things to the author and the reader.
Calibrated words with a shared definition remove the ambiguity and force you to
notice when you only have one weak signal.

**Rule of thumb.** If you can name a plausible benign cause you did not rule out,
you are at **moderate** at best. If you only have one data source, you are rarely
above moderate. If you could not test it, it is **inconclusive** and belongs in
coverage/gaps, not findings.

### Writing the executive summary

**What.** 3-6 sentences, conclusion first, no jargon, ends with the decision/ask.

**Why.** Leadership reads this and nothing else. It must be self-contained
(someone will paste it into a deck) and carry its own TLP marking.

**Snippet.**

```
TLP:AMBER
We hunted the finance workstation subnet for the persistence technique
described in this week's "CRIMSON TARPON" ransomware advisory. We found one
compromised workstation (FIN-WS-04) with active attacker persistence and
confirmed outbound communication to an attacker-controlled server; we assess
with high confidence this is a live intrusion and have opened incident
IR-2026-061. Two other hosts showed a related but unconfirmed signal we are
still checking. We need: approval to isolate FIN-WS-04 now, and a decision on
notifying the finance business owner.
```

### Mapping findings to ATT&CK

**What.** For each finding, assign the most specific technique/sub-technique IDs
that match the *observed behavior* (not your guess at intent).

**Why.** ATT&CK IDs make findings comparable across hunts, feed the coverage
layer, and let detection engineering find existing analytics (e.g. in detection
rule libraries keyed by technique). Mapping to the wrong tactic breaks the
coverage picture.

**How, briefly.** Match on behavior. `regsvr32 /i:` loading a remote scriptlet is
T1218.010 regardless of what it ultimately does. The *scheduled task* that launches
it is T1053.005. A single finding often carries two or three IDs across tactics
(Persistence + Defense Evasion + C2). Prefer the sub-technique when the evidence
supports it; fall back to the parent technique when it does not.

### Building an ATT&CK Navigator coverage layer

**What.** Produce/extend a layer JSON scoring each hunted technique.

**Why.** It turns the findings and non-findings into the picture leadership and
peers already read. "Hunted-not-found" tiles are coverage you can point to.

**Snippet** (one technique in a layer; see `lab/attack-navigator-layer.json`):

```json
{ "techniqueID": "T1053.005", "score": 3,
  "comment": "HUNT-2026-018 F1: confirmed on FIN-WS-04",
  "enabled": true, "color": "" }
```

A simple scoring convention: `3` = found/confirmed, `2` = hunted, not found,
`1` = data gap / could not hunt. Document your convention in the layer's
`description` so the colors mean the same thing to every reader.

### Handing off: IR vs detection engineering vs backlog

**What.** Every finding gets a route.

**Why.** A finding sitting in a report nobody actions is the same as no finding.

```mermaid
flowchart TD
  F[Finding] --> Q1{Active / live<br/>compromise?}
  Q1 -->|Yes| IR[Open IR case<br/>hand evidence + timeline]
  Q1 -->|No| Q2{Repeatable<br/>detectable behavior?}
  Q2 -->|Yes| DE[Detection engineering<br/>candidate rule + FP notes]
  Q2 -->|No / inconclusive| BK[Hunt backlog<br/>+ telemetry gap ticket]
  IR --> DE
```

- **To IR** when there is active or recent compromise: lead with timeline,
  affected assets, and the facts needed to scope and contain. Keep hunting; do not
  start remediating yourself unless that is your role — document and escalate.
- **To detection engineering** when the behavior is repeatable and detectable:
  provide the behavior, the catching telemetry field, a candidate rule, and the
  false-positive sources you already know (this is your tuning gift to them).
- **To the backlog** when inconclusive: pair with a telemetry-gap ticket so next
  time it *is* testable.

A finding frequently goes to IR *and* detection engineering: contain it now, and
make sure it is caught automatically next time.

## Tools reference

| Tool / standard | What it is | One-line example / key fields |
|-----------------|-----------|--------------------------------|
| MITRE ATT&CK | Behavior taxonomy; the shared vocabulary for findings and coverage | Cite `T1053.005`, `T1071.004` — tactic + technique + sub-technique |
| ATT&CK Navigator | Web tool rendering the matrix; saves coverage as a JSON layer | Layer fields: `techniqueID`, `score`, `color`, `comment`, `enabled` |
| Traffic Light Protocol 2.0 | Distribution marking for intel and reports | `TLP:AMBER+STRICT` = your org only; never up-share |
| Estimative language | Defined confidence scale | high / moderate / low / inconclusive, each with a written definition |
| Report template (Markdown) | Fixed skeleton so nothing is dropped | See `lab/hunt-report-template.md` |
| Hunt ID scheme | Threads report, layer, detection tickets, IR case | `HUNT-2026-018` |
| Ticketing / case system | Where hand-offs and backlog live | One ticket per recommendation, named owner |
| Wiki / hunt repo | Knowledge management; reusable queries, gap register | Searchable by hypothesis, technique, data source |

## Common pitfalls

- **Inference stated as observation.** "The attacker exfiltrated data" when the
  telemetry only shows an outbound connection. Write the connection; infer the
  exfil separately with its confidence.
- **Up-sharing intel.** Building a `TLP:CLEAR` summary on a `TLP:AMBER` tip, or
  forwarding `TLP:RED` detail into a wider report. The report inherits the most
  restrictive marking of its inputs.
- **Confidence inflation.** Everything is "high" because the author is convinced.
  If you cannot name the benign explanation you ruled out, you are not at high.
- **No executive summary, or one full of jargon.** Leadership bounces off ATT&CK
  IDs and query syntax; the decision ask never lands.
- **Wrong or missing ATT&CK IDs.** Mapping to intent instead of observed behavior,
  or using a parent technique when the evidence clearly supports a sub-technique.
  This corrupts the coverage picture downstream.
- **Treating a clean hunt as a failure.** "Found nothing" with documented scope
  and data sources is a valuable assurance; report it as hunted-not-found coverage.
- **Findings with no hand-off.** No owner, no route, no ticket. It will recur.
- **Coverage as a vanity score.** Painting the matrix green by counting shallow
  queries. Coverage prompts a depth conversation; it is not a target to max out.
- **Lost knowledge.** Queries and tuning decisions that live only in terminal
  history, so the next analyst re-derives them.

## Detection and mitigation

For a defensive/reporting module, "detection and mitigation" means closing the
loop: turning what you reported into durable detections and feeding the program so
the next hunt is better.

**From finding to durable detection.** Every confirmed, repeatable finding should
leave the hunt as a detection-engineering candidate, not just a paragraph:

1. Isolate the **behavioral invariant** — the part an attacker cannot trivially
   change. For F1 above, the invariant is `regsvr32.exe` with an `/i:` argument
   pointing at an `http`/`https` URL (a remote scriptlet load), not the specific
   task name `MsEdgeUpdateX` (trivially randomized).
2. Name the **telemetry field** that carries it (Sysmon EID 1 `CommandLine`,
   parent/child process), so the rule is written against data you know exists.
3. Draft **candidate logic** and list the **false-positive sources** you already
   ruled out during the hunt (e.g. a specific software updater). Handing over the
   known FPs is what makes the rule deployable instead of noisy.
4. State the **validation data**: the exact events that should trigger it, so DE
   can test before deploying.

**Feedback loops that improve the program.**

- **Data-gap register -> telemetry engineering.** Each "could not hunt / data gap"
  becomes a ticket to add logging. Enabling command-line auditing on `FIN-WS-04`
  turns a future `inconclusive` into a testable hypothesis.
- **Disproved hypotheses -> refined backlog.** Record what you ruled out so it is
  not blindly re-run, and so a *changed* environment prompts a deliberate re-hunt.
- **Detections created -> coverage layer -> next hypothesis.** Techniques now
  covered by a standing detection drop down the hunt priority list; the gaps that
  remain drive the next hypotheses. The Navigator layer is the artifact that makes
  this visible.
- **Dwell-time trend -> program direction.** If the hunts that find things keep
  surfacing the same tactic late, that tactic needs earlier telemetry or a new
  detection — the metric points at where to invest.

The mitigation a hunter *delivers* is rarely the host fix (that is IR/ops). It is
the standing detection and the closed telemetry gap that mean the behavior is
caught automatically next time. A hunt program is healthy when its output is
measured in detections shipped and gaps closed, not pages written.

## Key takeaways

- The report is the product of the hunt, not its paperwork. It captures findings,
  coverage, detections, and knowledge — all four or the hunt under-delivered.
- Use the fixed report skeleton; fill every field. A clean hunt still reports
  scope, data sources, and hunted-not-found coverage.
- Keep three things separate: **TLP** (who may see it), **confidence** (how sure
  you are), and **severity** (how bad if true). Never up-share a TLP marking.
- Write observation and inference as two separate statements. Tag confidence with
  defined words, never 0% or 100%.
- One hunt, three registers: decision-focused for leadership, action-focused for
  SOC/IR, detection-focused for engineering.
- Map findings to the most specific ATT&CK ID the *observed behavior* supports;
  express coverage as a Navigator layer, including hunted-not-found and data gaps.
- Route every finding: IR for live compromise, detection engineering for
  repeatable behavior, backlog + telemetry ticket for inconclusive.
- Measure coverage, dwell time, and detections created — as trends and prompts,
  never as vanity scores.

## Further reading

Public references only.

- MITRE ATT&CK — https://attack.mitre.org/ (techniques, tactics, data sources)
- MITRE ATT&CK Navigator — https://mitre-attack.github.io/attack-navigator/ and
  layer format docs in the project repo
- FIRST — Traffic Light Protocol (TLP) Version 2.0 — https://www.first.org/tlp/
- CISA — Traffic Light Protocol (TLP) Definitions and Usage —
  https://www.cisa.gov/tlp
- MITRE — TTP-Based Hunting (MITRE technical report / threat-hunting guidance)
- SANS — "The Who, What, Where, When, Why and How of Effective Threat Hunting"
  and SANS Threat Hunting reading-room papers
- Office of the Director of National Intelligence — ICD 203, *Analytic Standards*
  (for estimative/analytic-confidence language principles)
- MITRE ATT&CK data sources and the ATT&CK sub-technique model documentation
- ATT&CK IDs referenced in this module: T1053.005 (Scheduled Task), T1218.010
  (Regsvr32), T1071.004 (DNS C2), T1572 (Protocol Tunneling), T1003.001 (LSASS
  Memory), T1059.001 (PowerShell)
