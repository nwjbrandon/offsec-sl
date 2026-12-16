# Threat Hunting Concepts and Practices

Course: TH-200, Module 01 · Level 200 (OSTH) · This is the course's foundation module. It has no
prerequisite module inside TH-200; it establishes the vocabulary, the mindset and the repeatable
process that Modules 02-06 (threat-actor landscape, reporting/TLP, network hunting with Suricata,
endpoint hunting, and hunting without IoCs) all assume. Everything here is method. The later modules
plug specific data sources and tools (Splunk, Suricata, CrowdStrike Falcon) into the loop you learn
now.

**This is a defensive course.** A threat hunter does not attack. Per the course spec, the lab ships
**synthetic, benign telemetry** containing a *representative* intrusion buried in ordinary activity;
your job is to form a hypothesis, query that telemetry, and confirm or deny the hypothesis — the
output is a **structured hunt write-up**, not an exploit.

> **Scope and honesty.** The lab runs entirely against the fabricated logs in `lab/telemetry/`
> (reproducible with `lab/scripts/gen_telemetry.py`, seed 200). All internal hosts are **RFC1918**
> (`10.10.20.0/24`), all "external" hosts are **RFC5737 TEST-NET** (`198.51.100.0/24`,
> `203.0.113.0/24`) and resolve to nothing, and all domains are **RFC 2606** reserved names
> (`.example`, `example.com`). **No malware, implant, or C2 tool is shipped** — the "attack" is a set
> of log lines shaped like the real artefacts (an Office app spawning PowerShell, a `certutil`
> download, a scheduled-task registration, a low-jitter HTTPS beacon). Some things a real hunt relies
> on — a live EDR console, enterprise-scale data volume, analyst intuition built over months — cannot
> be reproduced in a tiny offline lab. Where that matters, the text says so.

## Learning objectives

By the end of this module you should be able to:

1. Define threat hunting as a **proactive, hypothesis-driven** activity and distinguish it from
   **alert triage**, **incident response**, and **detection engineering** — and say when each is the
   right tool.
2. Run the **hunt loop** end to end: frame a testable hypothesis, identify the data that would prove
   or disprove it, analyse that data, record findings, and feed the result back into detections and
   future hypotheses.
3. Choose the right **hunt type** for a situation — intelligence-driven, analytics/anomaly-driven, or
   situational/crown-jewels — and explain what each needs as input.
4. Place a hunt on the **Hunting Maturity Model (HMM)** and use the **Pyramid of Pain** to decide
   whether a given indicator is worth hunting for and how durable a detection built on it will be.
5. Map observed activity to **MITRE ATT&CK** tactics and techniques, and state the **data source**
   and field that each technique leaves evidence in (ATT&CK data sources / components).
6. Turn a confirmed hunt into a **durable detection** and a documented, repeatable procedure, and
   express a hunt's data needs so a SOC can tell whether it is even possible.

## Background

### What threat hunting is — and what it is not

A Security Operations Center spends most of its time **reacting**: a tool fires an alert, an analyst
triages it, and if it is real, incident response takes over. That loop is essential, but it has a
blind spot by construction — **it can only catch what someone already wrote a rule for.** An adversary
who stays below every existing signature can live inside a network for weeks. Industry dwell-time
reports have for years measured median attacker dwell time in *weeks*, and a large share of intrusions
are still first reported by an outside party rather than the victim's own tooling. Threat hunting
exists to shrink that gap.

**Threat hunting is the proactive, hypothesis-driven search for adversary activity that existing
automated detections have missed.** Unpack that definition:

- **Proactive** — the hunt starts from the hunter's initiative (a hypothesis, a new intel report, a
  freshly understood technique), not from an alert. You go looking *before* anything tells you to.
- **Hypothesis-driven** — a hunt is not "let's stare at logs and see what jumps out." It begins with a
  specific, testable statement — *"an adversary is using an Office macro to spawn PowerShell on a
  user workstation"* — that the available data can **confirm or deny**. "Deny" is a real, valuable
  outcome: a well-run hunt that finds nothing still produces coverage knowledge and often a new
  detection.
- **Assumes a breach** — the hunter works from "assume compromise": the question is not *if* something
  slipped past, but *where*. This is why hunting is a human-led complement to automation, not a
  replacement for it.

How it relates to the neighbours:

| Activity | Trigger | Who/what starts it | Primary output |
|----------|---------|--------------------|----------------|
| **Alert triage** | A rule fired | The tooling | Alert dispositioned (true/false positive) |
| **Incident response (IR)** | A confirmed incident | A detection or a hunt | Containment, eradication, recovery |
| **Detection engineering** | A known technique / gap | Engineer | A deployed, maintained rule |
| **Threat hunting** | A **hypothesis** | The **hunter** | Confirm/deny + **new detections** + coverage knowledge |

The relationship is a cycle, not a hierarchy. A hunt that confirms activity **hands off to IR**. A hunt
that is hard to run because the data isn't there **hands a requirement to detection/logging
engineering**. A hunt that finds a repeatable pattern **hands a new rule to the SOC**, which converts
future instances back into cheap, automated alerts. The whole point of hunting is to **keep feeding the
automated pipeline** so the hunter's scarce time is always spent on what the machines cannot yet see.

### The Hunting Maturity Model (HMM)

Sqrrl's Hunting Maturity Model is the standard yardstick for how capable a hunting program is. It runs
from HM0 to HM4 and is driven by two things: the quality of the data a team collects, and how
repeatably it can hunt.

```
HM0  Initial     Relies entirely on automated alerts. No hunting. Little routine data collection.
HM1  Minimal     Collects some data; hunts mostly by following indicators from threat-intel feeds.
HM2  Procedural  Follows and applies hunt procedures others have published; high, routine data collection.
HM3  Innovative  Creates its own new hunt procedures; analysts drive analysis techniques.
HM4  Leading     Automates the successful hunts it has created, freeing analysts to innovate again.
```

The ladder matters for one practical reason: **the arrow from HM3/HM4 back to the SOC.** Maturity is
not "we hunt more"; it is "every hunt that works becomes an automated detection, so we never pay for it
by hand twice." A hunt you cannot operationalise is a hunt you will re-run forever.

### The hunt loop

Every hunt in this course — and the lab — follows the same loop. Learn it as a ritual; the later
modules just change what plugs into each box.

```mermaid
flowchart LR
    A[1. Hypothesis\nspecific, testable] --> B[2. Data\nwhich sources/fields?]
    B --> C[3. Analysis\nquery, pivot, separate\nsignal from noise]
    C --> D[4. Findings\nconfirm / deny\nscope the activity]
    D --> E[5. Feedback\nnew detections,\nnew hypotheses, gaps]
    E -.-> A
    D -.->|if malicious| IR[Hand off to Incident Response]
```

1. **Hypothesis.** A single sentence a dataset can settle. Good: *"a user-opened document on a
   workstation spawned a command shell that then beaconed to an external host."* Bad: *"are we
   hacked?"* (untestable) or *"is there PowerShell?"* (true everywhere; not adversary-specific).
2. **Data.** Name the sources and the exact fields that would hold the evidence *before* you query.
   For the hypothesis above: process-creation events (parent image, child image, command line) and
   network connection logs (destination, port, timing, byte volume). If the data doesn't exist, the
   hunt stops here and becomes a logging requirement — that is itself a finding.
3. **Analysis.** Query, filter, pivot, and — crucially — **separate signal from the benign activity
   that looks like it.** Most of the skill is here: PowerShell is everywhere; an *Office app that is
   the parent of PowerShell* is rare.
4. **Findings.** Confirm or deny the hypothesis, and if confirmed, **scope** it: which host, which
   user, when it started, what else that host did. Document it even when you find nothing.
5. **Feedback.** Convert the result into value: a new detection rule, a refined or new hypothesis, a
   data-collection gap to fix, and an entry in the hunt log so the next hunter does not repeat you.

### Three ways to start a hunt (hunt types)

A hunt is defined by where its hypothesis comes from.

- **Intelligence-driven.** The hypothesis comes from a threat-intel report: a named actor, campaign,
  or TTP relevant to your sector. *"Group X stages payloads with `certutil` — do we see that?"* Input:
  a current CTI report, mapped to ATT&CK. Strength: focused and timely. Weakness: only as good, and as
  current, as the intel — and it inherits whatever the report missed.
- **Analytics-/anomaly-driven.** The hypothesis comes from the data's own shape: statistics, stacking
  (frequency analysis — "show me the *least* common parent/child process pairs"), outliers,
  machine-assisted baselining. *"Which egress channels are suspiciously regular?"* Input: broad,
  well-normalised data and the ability to compute over it. Strength: can find the unknown-unknown.
  Weakness: noisy; demands good baselines and statistical care.
- **Situational / crown-jewels.** The hypothesis comes from the business and its risk model: a
  specific high-value asset, a recent change, a crown-jewel system. *"The finance file server is our
  highest risk — hunt for staging and exfiltration touching it."* Input: knowledge of what matters.
  Strength: aligns effort with impact. Weakness: narrow by design; misses what isn't near the asset.

These are not exclusive. A mature hunt often chains them: intel names a technique, analytics surface
the anomaly, and the crown-jewels lens decides what to scope first. The lab exercises walk you through
all three on the same dataset.

### MITRE ATT&CK as the shared map

ATT&CK is the common language that lets intel, hunters, detection engineers and IR talk about the same
behaviour. Two levels matter for hunting:

- **Tactics** — the adversary's *goal* at a step (the "why"): Initial Access, Execution, Persistence,
  Privilege Escalation, Discovery, Command and Control, Exfiltration, Impact, etc.
- **Techniques / sub-techniques** — *how* they achieve it (e.g. `T1059.001` PowerShell, `T1053.005`
  Scheduled Task, `T1071.001` Web Protocols for C2).

For a hunter, ATT&CK's most underused feature is **data sources and data components**: each technique
is annotated with the telemetry that reveals it (e.g. *Process: Process Creation*, *Network Traffic:
Network Connection Creation*, *Command: Command Execution*). That annotation is your step-2 shortcut:
it tells you *which log* to query for a given hypothesis, and — read in reverse — **which techniques you
are blind to because you are not collecting the matching data**. A coverage map of "techniques I can
see vs. data I have" is one of the most valuable artefacts a hunting program produces.

### The Pyramid of Pain

David Bianco's Pyramid of Pain ranks indicator types by how much pain it causes the adversary when you
deny them that indicator — which is the same as how **durable** a detection built on it will be.

```
            ^  more pain to the adversary / more durable detection
            |
      ┌───────────────┐
      │     TTPs      │   Tough!      behaviours; attacker must re-tool to evade
      ├───────────────┤
      │ Tools         │   Challenging  the attacker's toolkit
      ├───────────────┤
      │ Network/Host  │   Annoying     artefacts: named pipes, service names, URI patterns
      │ Artifacts     │
      ├───────────────┤
      │ Domain Names  │   Simple       registered, but cost something to change
      ├───────────────┤
      │ IP Addresses  │   Easy         rotated in seconds
      ├───────────────┤
      │ Hash Values   │   Trivial      one byte changes the hash
      └───────────────┘
```

The lesson for hunt design: **the higher you aim, the longer your result lasts.** A hunt that finds a
specific C2 **IP** (`198.51.100.77`) is true today and worthless next week. A hunt that finds the
**behaviour** — *an Office document's child process beaconing on a fixed, low-jitter interval* — keeps
working after the adversary changes IPs, domains, and payload hashes, because evading it forces them to
change *how they operate*. Intel-driven hunts often start low on the pyramid (that's what feeds give
you); the craft is to **pivot upward** — from the IoC the feed gave you to the TTP that produced it —
so the detection you leave behind sits as high as possible. Hashes and IPs still have a place (fast,
cheap blocklists), but they are not where lasting detections live.

## Technique walkthroughs

These are the *methods* of hunting. Each maps to a step of the loop and is exactly what you perform in
the lab against `lab/telemetry/`.

### Walkthrough 1 — Writing a testable hypothesis from intel

**What:** turn a sentence of threat intel into a statement the data can settle.

**Why it works:** a hypothesis that names (a) an actor behaviour, (b) a place it would appear, and (c)
an observable makes step 2 (data) and step 3 (analysis) mechanical. Vague hypotheses produce vague
hunts.

Take an intel snippet: *"Commodity loaders are delivered via macro-enabled Office documents; the macro
launches PowerShell to pull a second stage."* Rewrite it as a hunt hypothesis with an ATT&CK anchor:

> **H1:** On a user workstation in the hunt window, a Microsoft Office application (`WINWORD.EXE`,
> `EXCEL.EXE`, `OUTLOOK.EXE`) is the **parent process** of a script host or shell
> (`powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`). — ATT&CK **T1566** (Phishing) →
> **T1204.002** (User Execution: Malicious File) → **T1059.001** (PowerShell).

Note what makes it testable: it names the data (process-creation events), the exact fields
(`parent_image`, `image`), and a decision rule (Office-parent + shell-child). You can now say in
advance *exactly what a confirming row looks like.*

### Walkthrough 2 — Parent/child process analysis (endpoint)

**What:** query process-creation telemetry for the parent→child relationship, not just the child.

**Why it works:** `powershell.exe` runs legitimately thousands of times a day — admins, logon scripts,
software. Filtering on `image = powershell.exe` alone drowns you in false positives (the lab's
`WIN-ALOPEZ` runs a perfectly benign `Get-Service`). The *parent* is the discriminator: a user-facing
Office app has no legitimate reason to spawn a shell. This is the single most important idea in
endpoint hunting — **hunt the relationship and the context, not the lone indicator.**

Command (over the lab's Sysmon-style log; fields are tab-separated with a `#fields` header):

```bash
# every process whose parent is an Office app (field 6 = parent_image, field 7 = image)
awk -F'\t' 'NR>3 && $6 ~ /Office16/ {print $1, $2, $6, "->", $7}' \
    lab/telemetry/process_creation.log
```

Expected shape of a confirming result (one row, on one host):

```
2026-11-18T13:12:13Z  WIN-JSMITH  ...\WINWORD.EXE -> ...\powershell.exe
```

That single row is the pivot point for the whole intrusion. The helper does the same with a built-in
flag rule: `python3 -I lab/scripts/hunt_helpers.py parents lab/telemetry/process_creation.log`.

### Walkthrough 3 — Pivoting a confirmed lead (building the chain)

**What:** once one event confirms the hypothesis, pivot on its identifiers to reconstruct what
happened before and after.

**Why it works:** a hunt finding is a *thread*, not a verdict. The confirming PowerShell has a `pid`
(5180). Every process whose `ppid` is 5180 is a child of that shell; the shell's own `ppid` (5120)
names its parent. Walking the `pid`/`ppid` and the timeline on that host turns one anomalous row into
an ordered **kill chain** you can map to ATT&CK tactic by tactic.

```bash
# children of the suspicious PowerShell (pid 5180) on patient zero
awk -F'\t' 'NR>3 && $5=="5180" {print $1, $7, $8}' lab/telemetry/process_creation.log
```

You will recover, in order: the `certutil` download (`T1105`), the scheduled-task registration
(`T1053.005`), and the `whoami /groups` + `net group "Domain Admins"` discovery (`T1033`,
`T1087.002`). Each is a new, higher-confidence sub-hypothesis you confirm the same way.

### Walkthrough 4 — Analytics-driven hunting: beacon detection by regularity

**What:** rank egress channels by the *regularity* of their inter-arrival times, not by destination
reputation.

**Why it works:** automated C2 check-ins ("beacons") happen on a timer, so their inter-arrival gaps are
far more uniform than human-driven traffic. The measure is the **coefficient of variation**
(cv = standard deviation ÷ mean) of the gaps: near zero means metronomic. The catch — and the reason
this is step-3 craft, not a one-liner — is that **some benign traffic is also periodic** (NTP, update
pollers). So low cv is *necessary but not sufficient*; you combine it with context: destination
reputation, byte volume and symmetry, and whether the service is a known periodic one.

```bash
python3 -I lab/scripts/hunt_helpers.py beacons lab/telemetry/network_conn.log
```

In the lab this ranks the C2 channel (`198.51.100.77:443`, ~60 s period, **cv ≈ 0.017**, 24
connections, small ~300-byte symmetric payloads) as `BEACON?`, while NTP (cv ≈ 0.005) is flagged
`periodic-but-known` and ordinary web browsing to the CDN shows a high cv (irregular). The maths finds
the regularity; **the context tells you which regular thing is malicious.**

### Walkthrough 5 — Correlating endpoint and network into one story

**What:** join the endpoint finding and the network finding on host + time to produce a single
narrative.

**Why it works:** neither log alone is conclusive. The beacon is "just" regular HTTPS from a
workstation; the Office→PowerShell event is "just" one odd process. Together, with the DNS lookup of
`cdn-health-check.example → 198.51.100.77` at 13:12:16 sitting between them, they are an intrusion:
*document → shell → download → persistence + discovery → beacon*, all on `WIN-JSMITH` /
`10.10.20.52` within the same four minutes. Correlation across data sources is what separates a hunt
finding from a coincidence, and it is the core of the write-up you deliver.

## Tools reference

This foundation module keeps tooling deliberately minimal — the method matters more than any product,
and the later modules introduce Splunk, Suricata and CrowdStrike Falcon. Everything in the lab runs
with a shell and Python 3.

| Tool | Version (pinned) | Use in a hunt | One-line example |
|------|------------------|---------------|------------------|
| `grep` / `awk` | system (BSD/GNU) | field-level triage of flat logs | `awk -F'\t' '$6 ~ /Office16/' process_creation.log` |
| `sort` / `uniq -c` | system | **stacking** (frequency analysis) to find rare events | `awk -F'\t' 'NR>3{print $6"->"$7}' f.log \| sort \| uniq -c \| sort -n` |
| Python | CPython **3.12.7** | compute statistics (cv) and pivots the shell can't | `python3 -I hunt_helpers.py beacons network_conn.log` |
| `lab/scripts/gen_telemetry.py` | ships with lab (seed 200) | regenerate the synthetic dataset deterministically | `python3 -I gen_telemetry.py --seed 200` |
| `lab/scripts/hunt_helpers.py` | ships with lab | read-only parent/child + beacon analysis | `python3 -I hunt_helpers.py parents process_creation.log` |
| MITRE ATT&CK Navigator | web (v4.x layers) | record and visualise technique coverage of a hunt | export a layer JSON from your mapped techniques |
| Docker (optional) | `python:3.12.7-alpine3.20` | run the Python helpers in a pinned offline box | `docker run --rm -v "$PWD":/lab -w /lab python:3.12.7-alpine3.20 python3 -I scripts/hunt_helpers.py ...` |

Run the Python helpers with `-I` (isolated mode) so they cannot import anything from the telemetry
directory — the logs are untrusted data.

## Common pitfalls

- **Hunting without a hypothesis.** "Let's look at the SIEM" is not a hunt; it has no success
  condition and no end. If you cannot state what a confirming result looks like *before* you query,
  you are not hunting yet.
- **Treating "found nothing" as failure.** A disproven hypothesis is a result: it documents coverage
  and often exposes a logging gap or yields a baseline. Record it.
- **Indicator tunnel vision (bottom of the pyramid).** Hunting only for the IPs/hashes in a feed gives
  you a detection that dies the moment the adversary rotates them. Always pivot to the TTP.
- **The lone-indicator false positive.** Alerting on `powershell.exe`, or on "periodic traffic", in
  isolation buries you in benign hits (the lab's benign admin PowerShell and NTP exist to prove this).
  Hunt the *relationship* and the *context*.
- **Skipping step 2 (data).** Querying before you have named the required source and fields leads to
  "the data wasn't there" halfway through. Confirm the telemetry exists first; if it doesn't, that is
  your finding.
- **Not operationalising.** A brilliant hunt you never turn into a detection or a documented procedure
  is a hunt you will pay for by hand again and again. Maturity is the feedback arrow.
- **Confirmation bias and scope creep.** Looking only for evidence that fits your hypothesis (and
  ignoring the benign explanation), or chasing every interesting-but-unrelated thing you trip over.
  Note side-leads for later; finish the hunt you started.
- **Clock skew and un-normalised data.** Correlating endpoint and network events falls apart if
  timestamps aren't in a common timezone/format. Normalise to UTC (the lab already does) and verify it.

## Detection and mitigation

For a defensive course, "detection and mitigation" means the **output half of the loop**: turning a
confirmed hunt into something durable. A hunt that ends at "we found it on `WIN-JSMITH`" has done half
its job.

**1. Turn the finding into a durable detection — aim high on the pyramid.** The lab's intrusion gives
you several candidate detections; prefer the behavioural ones:

- *Behavioural (TTP — durable):* alert when an Office application
  (`WINWORD/EXCEL/POWERPNT/OUTLOOK.EXE`) is the parent of a script host or shell
  (`powershell/cmd/wscript/cscript/mshta.exe`). As a Sigma-style rule:

  ```yaml
  title: Office application spawns script host or shell
  logsource: { category: process_creation, product: windows }
  detection:
    selection:
      ParentImage|endswith: ['\WINWORD.EXE','\EXCEL.EXE','\POWERPNT.EXE','\OUTLOOK.EXE']
      Image|endswith: ['\powershell.exe','\cmd.exe','\wscript.exe','\cscript.exe','\mshta.exe']
    condition: selection
  level: high            # ATT&CK: T1566 -> T1204.002 -> T1059.001
  ```

- *Behavioural (TTP — durable):* flag outbound channels whose inter-arrival cv is below a threshold
  **and** whose destination is not an allow-listed periodic service (NTP, known update hosts) — the
  beacon logic from Walkthrough 4. Survives IP/domain rotation.
- *Artefact (annoying — medium durability):* alert on `schtasks /create` whose task action launches
  from `%TEMP%`/`%APPDATA%`, or on `certutil` with `-urlcache`/`-split` downloading over HTTP.
- *Atomic (easy/trivial — low durability, but cheap):* blocklist the C2 IP `198.51.100.77`, the domain
  `cdn-health-check.example`, and the payload hash. Deploy them, but know they expire the moment the
  adversary re-tools — that is exactly what the Pyramid of Pain predicts.

**2. Mitigate the underlying weakness.** Detection is not prevention. The same chain argues for:
disabling or signing Office macros (and blocking macro-enabled docs from the internet zone), application
control to stop Office spawning shells, constrained-language mode / script-block logging for PowerShell,
and egress filtering so workstations cannot talk directly to arbitrary internet hosts on 443.

**3. Operationalise and document.** File the detection with the SOC, record the hunt in the hunt log
(hypothesis, data sources, queries, result, ATT&CK IDs, date, analyst), and note any **data gap** you
hit (e.g. "we had no DNS logging on segment X") as a requirement. Express the hunt's **data
requirements** so another team can judge whether it is even runnable where they are: this hunt needs
process-creation events *with parent image and command line*, and network connection logs *with
timestamp, destination, and byte counts* — without those fields, the hypothesis cannot be tested and
that itself is the finding.

## Key takeaways

- Threat hunting is **proactive and hypothesis-driven**; it complements alerting and IR by finding what
  no existing rule catches, and it pays for itself by **feeding new detections back** into automation.
- The **hunt loop** — hypothesis → data → analysis → findings → feedback — is the whole method. Name
  your data and your confirming-result *before* you query.
- Pick the hunt type to fit the trigger: **intelligence-driven** (a report), **analytics-driven** (the
  data's shape), or **situational/crown-jewels** (the business risk).
- The **HMM** measures maturity by data quality and repeatability; the goal is to **automate every hunt
  that works**.
- Use **ATT&CK** as the shared map and, especially, its **data-source annotations** to know which log
  answers a hypothesis — and where you are blind.
- The **Pyramid of Pain** says: hunt for and detect **behaviours (TTPs)**, not just IPs and hashes, so
  your detections outlive the adversary's next rotation.
- A disproven hypothesis is a valid result; an un-operationalised hunt is wasted work.

## Further reading

Public references only.

- MITRE ATT&CK — Enterprise matrix, and the Techniques used in the lab: `T1566`, `T1204.002`,
  `T1059.001`, `T1105`, `T1053.005`, `T1071.001`, `T1033`, `T1087.002`. See the "Data Sources" section
  of each technique page. <https://attack.mitre.org/>
- MITRE ATT&CK Data Sources / Data Components model. <https://attack.mitre.org/datasources/>
- David J. Bianco, "The Pyramid of Pain" (Enterprise Detection & Response, 2013/2014 update).
- Sqrrl, "A Framework for Cyber Threat Hunting" and the "Hunting Maturity Model" (HMM) papers.
- MITRE, "TTP-Based Hunting" (MITRE technical report / CTID).
- The ThreatHunting Project — community hunt procedures (<https://www.threathunting.net/>).
- MITRE ATT&CK Navigator — for building hunt/coverage layers. <https://mitre-attack.github.io/attack-navigator/>
- CISA, "Proactive Threat Hunting" guidance and joint advisories (public, vendor-neutral).
- RFC 1918 (private address space), RFC 5737 (documentation/TEST-NET addresses), RFC 2606 (reserved
  example domains) — the ranges this lab's telemetry uses.
