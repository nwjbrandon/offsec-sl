# Incident Response Overview

Course: IR-200, Module 01 · Level 200 (OSIR)

This is the opening module of IR-200. Before you can run forensics, contain a host, or write a
post-mortem, you need a shared vocabulary and a shared process for what an "incident" even is and
how an organisation moves through it. This module builds that foundation on **NIST Special
Publication 800-61** — the reference the rest of the course (and the OSIR exam) leans on. Later
modules go deep: Module 02 covers response teams and competing frameworks (CREST, SANS, NIST),
Module 03 dissects each lifecycle phase, and Modules 05-12 drill the hands-on technique. Here you
learn to *speak the language and read the process*: event vs. incident, the four-phase lifecycle,
attack vectors, and how an incident is prioritised.

The course is defensive, so the lab inverts the usual offensive exercise: you are handed the
**telemetry an attack leaves behind** — authentication logs, web logs, endpoint (Sysmon) events,
a phishing email, and firewall records — and you perform the first job of every responder: triage.
You decide what is noise and what is an incident, classify each incident the way NIST does, rate
its impact, and reconstruct the timeline. That is the overview skill: not fixing the problem yet,
but correctly *framing* it so the right process starts.

## Learning objectives

By the end of this module you should be able to:

1. Distinguish a security **event** from a security **incident** using the NIST SP 800-61
   definitions, and explain why the distinction drives everything that follows.
2. Describe the **four phases** of the NIST incident response lifecycle and place a given responder
   action in the correct phase.
3. Classify an incident by its **attack vector** using the NIST SP 800-61 categories.
4. Rate an incident using the three NIST impact dimensions — **functional impact, information
   impact, and recoverability effort** — and use them to prioritise.
5. Differentiate **precursors** from **indicators** and reconstruct an incident timeline from mixed
   telemetry, identifying the true earliest indicator rather than the first alert seen.

## Background

### Events, alerts, and incidents

The single most important definition in this course is the difference between an event and an
incident, because it decides whether your IR process spins up at all.

- **Event** — *any observable occurrence in a system or network.* A user logs in, a packet is
  routed, a file is written. Most events are benign. NIST calls an event with a negative
  consequence an **adverse event** (a crash, a dropped connection, malware execution).
- **Alert** — a notification, usually from a security tool (SIEM, EDR, IDS), that an event or
  pattern matched a rule. An alert is a *claim* that something may matter; it is not yet a verdict.
- **Incident** — NIST SP 800-61 defines a computer security incident as *a violation or imminent
  threat of violation of computer security policies, acceptable use policies, or standard security
  practices.* In plain terms: a confirmed event (or set of events) that harms, or is about to harm,
  the **confidentiality, integrity, or availability (CIA)** of information or systems.

Triage is the work of turning a stream of events and alerts into a correct event-or-incident
verdict. Get it wrong one way and you waste an on-call team on a mistyped password; get it wrong
the other way and an attacker exfiltrates data for a week while the alert sits unread.

```
   EVENTS (everything observable)
   └── ADVERSE EVENTS (negative consequence)
       └── ALERTS (a tool flagged it)
           └── INCIDENTS (confirmed policy/security violation, CIA at risk)
               └── MAJOR / DECLARED INCIDENTS (threshold crossed -> formal response)
```

A useful rule of thumb while triaging: an incident almost always answers *yes* to "is a security
policy being violated, and is CIA at risk, right now or imminently?" A single failed login does
not; 220 failed logins in a minute followed by a success does.

### The NIST SP 800-61 lifecycle

NIST SP 800-61 ("Computer Security Incident Handling Guide") organises response into **four
phases**. They are a cycle, not a straight line — you loop between detection and containment as new
evidence appears, and the final phase feeds back into the first.

```
        +------------------------------------------------------+
        |                                                      |
        v                                                      |
  +--------------+     +------------------------+     +-------------------------------+
  | Preparation  | --> | Detection & Analysis   | --> | Containment, Eradication &    |
  |              |     |                        |     | Recovery                      |
  +--------------+     +------------------------+     +-------------------------------+
        ^                        |   ^                          |
        |                        +---+  (loop as scope grows)   |
        |                                                       v
        |                        +-------------------------------+
        +----------------------- | Post-Incident Activity        |
         (lessons feed prep)     | (lessons learned)             |
                                 +-------------------------------+
```

1. **Preparation.** Everything you do *before* an incident so you can respond: asset inventories,
   logging and monitoring (deploying Sysmon, shipping logs to a SIEM), an IR plan and contact
   list, a jump kit, playbooks, training and tabletop exercises. Preparation is the phase most
   organisations under-invest in and the one that most determines how the other three go.
2. **Detection & Analysis.** Noticing something is wrong and working out what. This is where triage
   lives: ingesting alerts, separating events from incidents, scoping (which hosts, which accounts,
   which data), and determining the attack vector and impact. The lab exercises you do here are
   almost entirely this phase.
3. **Containment, Eradication & Recovery.** Stop the bleeding (isolate a host, block a C2 address),
   remove the threat (kill persistence, reimage, reset credentials), and restore normal operations
   (bring systems back from known-good backups, validate, monitor). NIST groups these together
   because in practice they interleave.
4. **Post-Incident Activity.** The "lessons learned" phase: a timeline and report, a meeting while
   memory is fresh, metrics, and concrete improvements fed back into Preparation (new detection
   rules, policy changes, closed gaps). Skipping this phase guarantees you relive the same incident.

> Note on versions: NIST released **SP 800-61 Revision 3 (2025)**, which re-frames incident
> response around the NIST Cybersecurity Framework 2.0 functions (Govern, Identify, Protect,
> Detect, Respond, Recover) rather than naming four fixed phases. IR-200 and the OSIR exam are
> built on the long-standing **Revision 2** four-phase model, so that is what this course uses. The
> underlying activities are identical; only the grouping differs. Knowing both is worth a sentence
> in an interview.

### Classifying an incident: attack vectors

Once you confirm an incident, NIST asks you to record *how* the attacker got in — the **attack
vector**. Consistent vectors let an organisation count and trend incidents and pick the right
playbook. SP 800-61r2 uses these categories (Appendix on incident-handling data):

| Vector | Meaning | Example in this course |
|--------|---------|------------------------|
| **External/Removable Media** | Attack from removable media (USB, CD) or a peripheral | Malicious USB dropped in a lobby |
| **Attrition** | Brute force to compromise, degrade, or destroy (credential stuffing, DoS) | 220 SSH failures then a success |
| **Web** | Attack from a website or web application | SQL injection, uploaded web shell |
| **Email** | Attack via an email message or attachment | Phishing with a macro-laden spreadsheet |
| **Impersonation** | Replacing something legitimate with malicious (spoofing, MITM, rogue AP) | Evil-twin Wi-Fi, typosquat login page |
| **Improper Usage** | Violation of acceptable-use policy by an authorised user (no attacker needed) | Insider copying data to a personal drive |
| **Loss or Theft of Equipment** | A device is lost or stolen | A stolen laptop with unencrypted disk |
| **Other** | Does not fit the above | — |

The vector is about the *initial access method of that incident*, not every later action. When a
phishing email leads to malware, a C2 channel, and exfiltration, the whole chain is one incident
with the **Email** vector — the later steps are the kill chain, not new vectors.

### Prioritising: the three impact dimensions

You will rarely have one incident at a time, and you cannot work them all at once. NIST SP 800-61r2
replaces vague "severity" labels with three concrete dimensions. Rate each, then prioritise by the
combination.

- **Functional impact** — effect on the business's ability to operate: `None` → `Low` (minimal, all
  critical services up) → `Medium` (lost ability to provide a critical service to a subset of
  users) → `High` (no longer able to provide critical services to any users).
- **Information impact** — effect on confidentiality/integrity of data: `None` → `Privacy Breach`
  (PII exfiltrated) → `Proprietary Breach` (unclassified proprietary/business data exfiltrated) →
  `Integrity Loss` (sensitive data was changed or deleted).
- **Recoverability effort** — how hard it will be to recover: `Regular` (predictable time with
  existing resources) → `Supplemented` (needs extra resources) → `Extended` (not recoverable with
  current resources; outside help needed) → `Not Recoverable` (recovery impossible; launch an
  investigation).

Prioritisation is not a single score — it is judgement informed by these three plus the *trajectory*
of the incident. An incident with active, ongoing data exfiltration outranks a contained one with
higher past impact, because the information impact is still growing. "What is getting worse right
now?" is the question that orders your worklist.

### Precursors vs. indicators, and the timeline trap

NIST distinguishes two kinds of signal in the Detection & Analysis phase:

- A **precursor** is a sign that an incident *may happen in the future* — a vuln scanner sweeping
  your perimeter, a public exploit released for software you run, a threat-intel warning. Precursors
  are rare and precious; most teams only get indicators.
- An **indicator** is a sign that an incident *may be happening now or already happened* — an EDR
  malware alert, log entries for an impossible-travel login, a spike in outbound traffic, a file
  integrity change.

Two habits separate good triage from bad. First, **correlate across sources**: a single indicator
is a lead; the same event confirmed in two independent logs (e.g. a Sysmon network-connect *and* a
firewall allow to the same IP) is near-certainty. Second, **do not assume the first alert is
time-zero**. Alerts fire when a rule matches, not when the attack started. The earliest *indicator*
in your evidence — often a quiet log line hours before the noisy alert — is where your timeline
begins. Reconstructing that true timeline is the deliverable that makes every later phase possible.

## Technique walkthroughs

The "technique" of this module is disciplined triage. Each walkthrough is a step you will perform
in the lab against the provided telemetry. Commands assume the sample logs are on disk under
`lab/data/` (they are also served by the lab container).

### Walkthrough 1 — Separate events from incidents

Read every observation with its evidence, and ask the two triage questions (policy violation? CIA
at risk?). Pull the raw lines the observation points at:

```bash
# brute force burst: count failures from one source in a tight window
grep "Failed password" lab/data/auth.log | grep 203.0.113.45 | wc -l
# the success that follows it — this is what turns noise into an incident
grep "Accepted password for svc_deploy from 203.0.113.45" lab/data/auth.log
```

Expected: hundreds of failures then one `Accepted password` from the same hostile IP. A lone failed
login (e.g. `m.smith` mistyping once from an internal host) is a benign **event**; the burst +
success is an **incident**. Benign-but-adverse-looking events (a scheduled AV update, a nightly
backup) are the distractors you must *not* escalate — recognising them is as important as catching
the real thing.

### Walkthrough 2 — Determine the attack vector

For each confirmed incident, find the *initial access method*:

```bash
# web app attack: scanner UA, SQLi payloads, web-shell upload + command exec
grep -E "gobuster|UNION SELECT|cmd=" lab/data/apache_access.log
# email-borne malware: lookalike sender, failed SPF/DKIM/DMARC, macro attachment
grep -E "spf=|dkim=|dmarc=|Auto_Open|acc0unts" lab/data/email_headers.txt
```

Map each to a NIST category: the SSH brute force is **Attrition**, the web shell is **Web**, the
phishing chain (email → PowerShell → C2 → exfil) is a single **Email** incident.

### Walkthrough 3 — Correlate across sources to confirm C2

Take one endpoint indicator and confirm it on the network:

```bash
# endpoint: Office spawns hidden encoded PowerShell, then a network connect
grep -E "powershell|NetworkConnect|198.51.100.77" lab/data/sysmon_win-fin01.jsonl
# network: same host, same destination, regular beacon then a huge transfer
grep 198.51.100.77 lab/data/firewall.log
```

Expected: `powershell.exe` on `WIN-FIN01` connects to `198.51.100.77:443` (endpoint view), and the
firewall shows the same host beaconing to that IP every ten minutes, then a ~2.3 GB outbound
transfer. Two independent sources agreeing turns a suspicion into a confirmed incident with an
**information impact**.

### Walkthrough 4 — Rate impact and prioritise

With the full picture, assign the three NIST dimensions. A finance workstation compromised and a
public web server breached, while the business still runs → **functional impact = Medium**. ~2.3 GB
of business data exfiltrated → **information impact = Proprietary Breach**. Recovery needs reimaging
and a credential reset beyond routine effort → **recoverability = Supplemented**. The host with
*active, ongoing* exfiltration (`WIN-FIN01`) is your highest priority, even though the web server
was also compromised, because its information impact is still growing.

### Walkthrough 5 — Build the timeline and find time-zero

Sort every incident observation by the timestamp of its *earliest* evidence, not by when you
noticed it:

```bash
# the phishing email was delivered at 02:14 — hours before any noisy endpoint alert
grep -E "Received:|Date:" lab/data/email_headers.txt | head
```

The loud endpoint alert fires at 08:47, but the true earliest indicator is the 02:14 email delivery.
Ordering the six incident observations by first-seen timestamp yields the attack narrative you hand
to the next phase.

## Tools reference

Module 01 is deliberately tool-light — the skill is reading telemetry, not running a platform. The
heavier tooling (SIEM, Velociraptor, IRIS) arrives in later modules.

| Tool | Use here | One-line example |
|------|----------|------------------|
| `grep` / `grep -E` | Pull and count matching log lines | `grep -c "Failed password" lab/data/auth.log` |
| `jq` | Parse the JSONL Sysmon events | `jq -r 'select(.type=="NetworkConnect") \| .dest_ip' lab/data/sysmon_win-fin01.jsonl` |
| `sort` / `uniq -c` | Frequency and ordering | `grep Failed lab/data/auth.log \| awk '{print $NF}' \| sort \| uniq -c` |
| `curl` | Talk to the lab grader and fetch served telemetry | `curl -s localhost:8610/observations \| jq .` |
| `docker compose` | Bring the triage lab up/down | `docker compose up --build -d` |

## Common pitfalls

- **Escalating every alert.** Treating a nightly backup, an AV signature update, or one mistyped
  password as an incident burns out a team and trains it to ignore alerts. Benign-adverse events
  are the norm; confirm before you declare.
- **Under-triaging the quiet lines.** The opposite failure: dismissing a single `Accepted password`
  because it is one line, when the 220 failures above it make it the crux of the incident.
- **Confusing the attack vector with the kill chain.** A phishing email that leads to malware, C2
  and exfil is *one* Email incident, not four incidents. The vector is the initial access, recorded
  once.
- **Trusting the first alert as time-zero.** Alerts fire on rule matches, not attack starts. Always
  hunt for the earliest indicator; it reframes the whole timeline.
- **Scoring severity by gut.** "Critical/High/Medium/Low" with no definition is unreproducible. Use
  the three NIST dimensions so two analysts reach the same rating.
- **Declaring without correlating.** A single indicator can be a false positive. Confirm across two
  independent sources before you spin up containment.

## Detection and mitigation

This is a defensive course, so framing detection is the point rather than an afterthought. Each
incident in the lab maps to a concrete control and signal:

- **Attrition (SSH brute force):** rate-limit and lock accounts (`fail2ban`), enforce key-based auth
  and MFA on remote access, and alert on *N failures followed by a success* from one source IP.
- **Web (SQLi + web-shell upload):** parameterised queries and a WAF; disallow executable
  extensions in upload directories; alert on new executable files under web roots and on `?cmd=`
  style access patterns.
- **Email (phishing → macro → C2):** enforce DMARC `reject` so lookalike domains fail delivery;
  block/sandbox macro-enabled Office attachments; detect Office applications spawning
  `powershell.exe`/`rundll32.exe` (a classic EDR rule); monitor outbound volume for exfil spikes.

The generalisable mitigation is Preparation itself: an asset inventory tells you which hosts matter,
centralised logging makes correlation possible, and tuned detections turn quiet indicators into
timely alerts. Every lesson from Post-Incident Activity should become one of these controls.

## Key takeaways

- An **event** is anything observable; an **incident** is a confirmed violation that puts CIA at
  risk. Triage is the discipline of telling them apart, and it gates the entire response.
- NIST SP 800-61r2 defines a **four-phase lifecycle** — Preparation; Detection & Analysis;
  Containment, Eradication & Recovery; Post-Incident Activity — that loops and feeds back on itself.
- Classify every incident by one **attack vector** (its initial access method), not by each step of
  the kill chain.
- Prioritise with the three NIST impact dimensions — **functional, information, recoverability** —
  plus the trajectory: what is getting worse right now wins.
- The first alert is rarely time-zero. Find the earliest **indicator**, correlate across independent
  sources, and build the timeline before you act.

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* (2012) — the four-phase model
  this module and the OSIR exam use.
- NIST SP 800-61 Rev. 3 (2025) — the CSF 2.0-aligned revision; read it to see how the same
  activities map onto Govern/Identify/Protect/Detect/Respond/Recover.
- NIST Cybersecurity Framework (CSF) 2.0 (2024) — the function model Rev. 3 builds on.
- SANS *Incident Handler's Handbook* — the widely cited six-step (PICERL) alternative framing;
  useful contrast, covered further in Module 02.
- MITRE ATT&CK — technique taxonomy for labelling the kill-chain steps you will meet in Module 05
  (e.g. T1110 Brute Force, T1566 Phishing, T1059.001 PowerShell, T1041 Exfiltration over C2).
