# Defensive Security Processes

Course: SEC-100 (Cybersecurity Essentials) · Module 25 · Level 100 (OSCC-SEC)
Previous: SOC Management Processes · Next: Vulnerability Management

Module 24 described *who* sits in a Security Operations Centre and how it is organised. This module is
about *what they actually do* when something goes wrong — and how they get ready for it beforehand. It
covers the **repeatable processes** of defensive security: the **incident response (IR) lifecycle**,
**detection engineering**, **log management**, **digital forensics basics**, **threat hunting**, and
**continuous improvement** through purple teaming and detection validation. Where Module 24 was about
structure, this one is about *motion* — the loop of prepare, detect, respond, and learn.

This is a level-100 overview. The goal is that you can name each process, explain why it exists, put the
steps in order, and do a small, realistic version of each on telemetry we hand you. The deep craft —
full-scale IR on a live enterprise, authoring hundreds of detections — lives in OffSec's SOC-200 (OSDA),
IR-200, and TH-200. This module makes you literate in the vocabulary and the shape of the work.

> **Scope note.** Everything here is *defensive*. The lab gives you pre-recorded, **benign, simulated**
> logs of a fictional intrusion and asks you to reconstruct and respond to it. You never attack anything.
> All of it runs locally with Python's standard library — no containers, no network, no third parties.

## Learning objectives

By the end of this module you should be able to:

1. List the six phases of the **incident response lifecycle** (NIST SP 800-61 / SANS "PICERL") in order
   and say what happens in each.
2. Explain what **detection engineering** is: turning attacker TTPs into detections, the idea of
   **detection-as-code**, and the detection lifecycle of build → test → deploy → tune → retire.
3. Name the key **log data sources** (endpoint, network, authentication, cloud, application) and explain
   why **centralised logging** matters.
4. Apply **digital-forensics basics**: the **order of volatility** and **chain of custody**.
5. Form a **threat-hunting hypothesis** and state how you would prove or disprove it from logs.
6. Map defensive activities and observed events to **MITRE ATT&CK** and the **Cyber Kill Chain**.
7. Describe **continuous improvement** through **purple teaming** and **detection validation**.

## Background

### The defensive loop

Defence is not a wall; it is a loop. You prepare, you watch, you react, and you feed what you learned
back into preparation. Almost every defensive process in this module is one arc of that loop.

```
          +-----------------------------------------------+
          |                                               |
          v                                               |
   PREPARATION  -->  DETECTION  -->  RESPONSE  -->  LESSONS LEARNED
  (logging, tools,   (find the      (contain,       (tune detections,
   playbooks,         evil in the    eradicate,      fix gaps, update
   detections)        telemetry)     recover)        playbooks) --------+
```

Keep that loop in mind: incident response is the *response* arc, detection engineering builds the
*detection* arc, threat hunting is proactive detection, and purple teaming closes the loop back into
preparation.

### Two maps every defender uses

Defenders constantly describe attacks using two shared "maps". You met them briefly on the offensive
side; here they are the labels you hang on evidence.

- **The Cyber Kill Chain** (Lockheed Martin) — a *linear* model of an intrusion in seven stages:
  Reconnaissance → Weaponisation → Delivery → Exploitation → Installation → Command & Control (C2) →
  Actions on Objectives. It is coarse but great for explaining "how far did they get?"
- **MITRE ATT&CK** — a large, living *matrix* of **tactics** (the attacker's goal, e.g. *Credential
  Access*, *Persistence*) and **techniques** (how they achieve it, each with an ID like `T1110`). It is
  granular and is the lingua franca of detection engineering. You will tag events with technique IDs.

The kill chain tells you *the stage*; ATT&CK tells you *the specific move*. A brute-force login is kill
chain "Exploitation/Delivery" and ATT&CK **T1110 (Brute Force)** under the *Credential Access* tactic.

### The incident response lifecycle

An **incident** is an event (or chain of events) that actually or potentially harms the confidentiality,
integrity, or availability of a system — as opposed to a mere *event* (anything that happens) or an
*alert* (a signal that something *might* be an incident). The industry uses two near-identical models:

| NIST SP 800-61 phase        | SANS "PICERL" phase | What you do |
|-----------------------------|---------------------|-------------|
| 1. Preparation              | Preparation         | Build the ability to respond *before* you need it: logging, tooling, playbooks, contacts, trained people, detections. |
| 2. Detection & Analysis     | Identification      | Notice something is wrong, confirm it is a real incident, and work out **what, where, when, how far**. |
| 3. Containment              | Containment         | Stop the damage spreading *without* destroying evidence. Short-term (isolate a host) then durable. |
| 3. Eradication *(NIST folds eradication & recovery into one phase; SANS splits them)* | Eradication | Remove the attacker's footholds: malware, persistence, bad accounts. |
| 3. Recovery                 | Recovery            | Return systems to known-good service and watch them closely. |
| 4. Post-Incident Activity   | Lessons Learned     | Hold a blameless review; feed fixes and **new detections** back into Preparation. |

NIST groups containment/eradication/recovery into one middle phase; SANS lists six. The content is the
same. The order matters: you **preserve evidence before you eradicate**, and you **do not skip Lessons
Learned** — that is the step that makes next time faster.

### Detection engineering

A SOC can only respond to what it can *see*. **Detection engineering** is the discipline of turning
knowledge about attacker behaviour (TTPs — Tactics, Techniques and Procedures) into reliable, tested
**detections** (rules, queries, analytics) that fire when that behaviour appears in your telemetry.

Key ideas:

- **From TTP to detection.** Start with an ATT&CK technique (say T1110, Brute Force). Ask: *what trace
  does this leave in which log?* (many "Failed password" lines from one source, then an "Accepted").
  Write a rule that matches that trace. That is a detection.
- **Detection-as-code.** Treat detection rules like software: store them in version control, review
  changes, test them against sample data, and deploy them through a pipeline. A common portable format
  is **Sigma** (a YAML schema that compiles to many SIEM query languages). Writing detections *as code*
  makes them reviewable, testable, and repeatable instead of clicked-together-and-forgotten.
- **The detection lifecycle.** build → **test** (against known-bad *and* known-good data) → deploy →
  **tune** → retire. Tuning is continuous: you adjust thresholds and add exceptions to balance **false
  positives** (crying wolf — alert fatigue) against **false negatives** (missing the real thing).
- **Precision vs. recall.** A rule that fires on *every* failed login is noisy (low precision); one that
  requires 50 failures might miss a slow attack (low recall). Good detections pick a defensible middle
  and are documented with their assumptions.

### Log management and data sources

Detections and investigations are only as good as the logs behind them. The core sources:

| Source | Examples | What it tells you (ATT&CK-ish) |
|--------|----------|-------------------------------|
| **Endpoint** | process creation, Windows Event Logs, Sysmon, EDR, auditd | execution, persistence, privilege escalation on a host |
| **Network** | firewall, NetFlow, DNS, proxy, IDS/IDS (Zeek/Suricata) | lateral movement, C2 beacons, exfiltration |
| **Authentication** | SSH/`auth.log`, Windows 4624/4625, IdP (Okta/Entra) logs | brute force, valid-account abuse, MFA events |
| **Cloud** | AWS CloudTrail, Azure Activity, GCP Audit Logs | control-plane API calls, new IAM users, key creation |
| **Application** | web server access logs, app audit logs, database logs | data access, injection attempts, business-logic abuse |

**Centralised logging** ships all of these to one place — a **SIEM** (Security Information and Event
Management) or a log lake — so you can **correlate across sources** (an auth event + a process event +
a data-access event tell a story none tells alone), **retain** logs beyond a host's own rotation, and
**protect** them from an attacker who tampers with local logs. Three practical pillars: **time
synchronisation** (NTP, UTC everywhere — you cannot build a timeline if clocks disagree), **normalisation**
(parsing raw lines into consistent fields), and **retention** (keeping logs long enough to investigate a
breach you discover months later).

### Digital forensics and evidence handling (basics)

When an incident may lead to discipline, legal action, or insurance/regulatory claims, *how* you handle
evidence matters as much as what you find. Two foundational rules:

- **Order of volatility.** Collect the most *fleeting* evidence first, because it disappears soonest.
  Rough order (most to least volatile): **CPU registers & cache → RAM (running processes, network
  connections) → disk → remote logs/archives → physical backups**. If you pull the power to "contain" a
  host, you lose everything in RAM — which may be exactly where the malware lives.
- **Chain of custody.** A documented, unbroken record of **who collected what, when, from where, and who
  held it since** — often with cryptographic **hashes** (e.g. SHA-256) of the evidence so you can prove
  it was not altered. If the chain breaks, the evidence may be worthless in a dispute.

At this level you need the *principles*: preserve before you eradicate, work on copies, hash everything,
and write down every hand-off. The deep tooling (memory capture, disk imaging) comes later.

### Threat hunting

Detection waits for a rule to fire. **Threat hunting** is the opposite: a human *proactively* looks for
intrusions that no alert caught, driven by a **hypothesis**. A good hypothesis is specific and testable:

> *"If an attacker used a cron job for persistence (T1053.003), I would see entries in user crontabs
> pointing at binaries in world-writable or hidden directories like `/tmp`."*

You then go to the data, try to prove or disprove it, and — crucially — **whatever you find, you feed it
back**: a confirmed finding becomes an incident; a hunt that found nothing but was *useful* becomes a
**new detection** so a machine watches for it next time. Hunts are often framed around ATT&CK techniques
("hunt for T1053.003 this sprint") or around a threat-intel report about a specific adversary.

### Continuous improvement: purple teaming and detection validation

The loop only improves if you test it. Two practices do that:

- **Purple teaming.** Red (offence) and Blue (defence) work *together*: red safely emulates a specific
  ATT&CK technique in a controlled environment while blue watches to see whether their logging captured
  it and their detection fired. Gaps found become new log sources or new detections. (Tools like **Atomic
  Red Team** or **CALDERA** script the safe emulation.)
- **Detection validation.** Periodically re-run known-bad activity to confirm your detections *still*
  work — rules silently break when log formats change, an agent stops reporting, or a field is renamed.
  "We have a rule for that" is a belief; **a test that fires the rule** is a fact. This is the detection
  equivalent of a unit test.

## Technique walkthroughs

Each "technique" here is a *defensive process* applied to the lab telemetry. The lab ships five small
log files describing one fictional intrusion on a host called `webserver`.

### 1. Reconstructing an incident timeline

**What:** turn scattered log lines into one ordered story. **Why it works:** every action leaves a
timestamped trace in *some* log; sorting all sources by time (in one timezone) reveals the sequence.

The fastest first pass is simply to pull the timestamped lines together and read them in order. For the
SSH authentication log:

```bash
grep -E "Failed password|Accepted password" telemetry/auth.log
```

Expected (abridged): a burst of `Failed password for webadmin from 203.0.113.37`, then one
`Accepted password for webadmin from 203.0.113.37`. That single pattern — many failures then a success
from the same source — *is* the brute-force story in two lines.

Now widen to the other sources. Process creation after the login:

```bash
grep "2088\|/tmp/" telemetry/process.log      # pid 2088 was the attacker's session
```

Expected: `curl ... -o /tmp/.cache/update`, then `chmod +x`, then the file is executed. Then the cron
record in `syslog` (`crontab ... REPLACE`) and the data read in `app_access.log`
(`download resource=/srv/app/data/customers.csv`). Sorted by timestamp, those become your timeline.

### 2. Classifying events to ATT&CK and an IR phase

**What:** label each event with the ATT&CK technique it evidences and the IR phase a responder deals
with it in. **Why it works:** labels turn raw events into a shared, actionable vocabulary — "we have
T1053.003 persistence to eradicate" is instantly understood by any SOC.

Worked example for one event: the burst of failed-then-successful logins is **T1110 (Brute Force)** under
*Credential Access*; it is the *indicator you detect*, so it belongs to **Detection & Analysis**. The
successful login reusing a valid account is **T1078 (Valid Accounts)** — the attacker's live foothold you
must cut, so **Containment**. The implant in `/tmp` is **T1059 (Command and Scripting Interpreter)**, an
artifact to **eradicate**; the crontab entry is **T1053.003 (Scheduled Task/Job: Cron)**, also
**eradication**; the customer-data download is **T1005 (Data from Local System)**, an impact you scope
during **Detection & Analysis**.

### 3. Writing the containment / eradication plan

**What:** fill in `ir_playbook_template.md` for this incident. **Why it works:** a playbook forces order
— preserve evidence, then contain, then eradicate, then recover — so nothing is skipped under pressure.

The key judgement calls: **contain before you eradicate** (disable the `webadmin` account / kill the
session to stop ongoing access), **preserve before you change** (hash and copy the logs and the `/tmp`
implant before deleting), then **eradicate every foothold** (the implant *and* the cron entry — removing
one without the other means the attacker returns), then **recover** (reset the credential, restore from
known-good, watch closely), and finally record a **new detection** in Lessons Learned.

### 4. Building and tuning a detection

**What:** write one detection that catches the brute force, and tune it so it does *not* fire on normal
failed logins. **Why it works:** the brute force has a distinctive shape — *many* failures from *one*
source IP, then a success — that normal activity lacks.

A grep-level first cut just counts failures per source:

```bash
grep "Failed password" telemetry/auth.log \
  | grep -oE "from [0-9.]+" | sort | uniq -c | sort -rn
```

Expected: `203.0.113.37` dominates with far more failures than any legitimate source. That is your
signal. A real detection adds a **threshold** and the **follow-on success**. The lab grader lets you
express the match as a Python regex and tests it for you:

```bash
python3 check.py detect --regex 'Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)' --threshold 5
```

Expected: it tallies failures per IP, confirms the attacker IP crossed the threshold *and* later logged
in successfully, and prints a recovered marker. **Tuning lesson:** set the threshold too high (say 20)
and the detection misses this attack (false negative); set it to 1 and it screams at every fat-fingered
password (false positive). The defensible middle — "N failures from one source within a short window,
followed by a success" — is the detection you keep.

### 5. Threat-hunting from a hypothesis

**What:** without any alert, hunt for persistence. **Why it works:** persistence must live *somewhere*
durable, and hidden/`/tmp` paths in a scheduled job are abnormal.

```bash
grep -vE "^\s*#" telemetry/webadmin.crontab        # non-comment crontab lines
```

Hypothesis: *"a cron job runs a binary from a hidden or temporary directory."* The output shows
`*/10 * * * * /tmp/.cache/update` — hypothesis confirmed, and it matches the implant from the timeline.
In a real hunt this finding would both open an incident *and* become a standing detection for "cron
entries pointing at `/tmp` or hidden dirs".

## Tools reference

At this level the "tools" are the ones already on any Unix-like host plus Python's standard library —
deliberately, so you understand the mechanics before a SIEM hides them.

| Tool | What it does here | One-line example |
|------|-------------------|------------------|
| `grep` / `grep -E` | find and filter log lines by pattern | `grep -E "Failed\|Accepted" auth.log` |
| `grep -oE` + `sort`/`uniq -c` | count occurrences (e.g. failures per IP) | `grep -oE "from [0-9.]+" auth.log \| sort \| uniq -c \| sort -rn` |
| `awk` | pull or compare fields (timestamps, users) | `awk '{print $1,$2,$3}' auth.log` |
| Python `re` | express a detection as a precise, testable regex | `re.search(r"Failed password .* from (?P<ip>[0-9.]+)", line)` |
| `sha256sum` / `shasum -a 256` | hash evidence for chain of custody | `sha256sum telemetry/*.log > evidence.sha256` |
| `gen_telemetry.py` | regenerate the (deterministic) lab telemetry | `python3 gen_telemetry.py` |
| `check.py` | self-grade timeline, mappings, and detection | `python3 check.py timeline E3,E1,E5,E4,E2,E6` |
| **Sigma** *(concept)* | portable detection-as-code YAML that compiles to many SIEMs | — |
| **ATT&CK Navigator** *(concept)* | visualise which techniques you detect / have gaps on | — |

## Common pitfalls

- **Pulling the plug to "contain".** Powering off a host destroys everything in RAM — often the best
  evidence. Isolate the network instead, and capture volatile data first (order of volatility).
- **Eradicating before preserving.** Deleting the malware feels productive but can destroy the only copy
  of the evidence. Hash and copy first.
- **Removing one foothold, not all.** Deleting the implant but leaving the cron entry (or the abused
  account) lets the attacker walk straight back in. Eradication must cover *every* technique you found.
- **Mismatched clocks.** If your sources disagree on time (or mix timezones), your timeline is fiction.
  Normalise everything to UTC and run NTP.
- **Over-tuned or under-tuned detections.** A rule nobody can stand (too noisy) gets muted; a rule that
  never fires (too strict) gives false comfort. Tune against *both* known-good and known-bad data.
- **Skipping Lessons Learned.** An incident you do not learn from is an incident you will repeat. The
  deliverable of a response is not just a clean host — it is a new or improved detection.
- **Confusing an alert with an incident.** Not every alert is an incident, and not every incident started
  with an alert (that is why you also hunt). Triage decides which is which.

## Detection and mitigation

Because this *is* the defensive module, detection and mitigation are the whole subject — but to close the
loop on the specific intrusion in the lab:

- **Brute force (T1110):** detect with "N failed auths from one source then a success"; mitigate with
  account lockout/back-off, MFA, key-only SSH, and `fail2ban`-style blocking.
- **Valid-account abuse (T1078):** detect impossible-travel / new-source logins; mitigate with MFA and
  conditional access.
- **Malicious execution from `/tmp` (T1059, T1105):** detect process-creation from world-writable or
  hidden paths; mitigate with execution allow-listing and `noexec` mounts on `/tmp`.
- **Cron persistence (T1053.003):** detect new/modified crontab entries pointing at odd paths; mitigate
  with file-integrity monitoring on cron directories and least privilege.
- **Data access (T1005):** detect unusual downloads of sensitive files; mitigate with access controls and
  data-access auditing.

The meta-mitigation is the loop itself: good preparation (logging + tested detections) turns a silent
breach into a short, well-documented incident.

## Key takeaways

- Defence is a **loop**: prepare → detect → respond → learn → prepare. Every process in this module is
  one arc of that loop.
- The **IR lifecycle** has a fixed order for a reason: **Preparation, Detection & Analysis, Containment,
  Eradication, Recovery, Lessons Learned**. Preserve evidence before you eradicate; never skip the review.
- **Detection engineering** turns ATT&CK techniques into tested, version-controlled rules
  (**detection-as-code**) and keeps them honest through **tuning** and **validation**.
- You can only detect what you **log**. Centralise endpoint, network, auth, cloud, and application logs;
  sync clocks to UTC; retain long enough to investigate late-discovered breaches.
- **Forensics basics** are about trust: collect by **order of volatility** and keep an unbroken **chain of
  custody** with hashes.
- **Threat hunting** is proactive, hypothesis-driven detection; **purple teaming** and **detection
  validation** feed its findings — and every incident's lessons — back into preparation.
- Tag everything with **ATT&CK** techniques and **kill-chain** stages so the whole team shares one
  language.

## Further reading

Public references only.

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — the canonical IR lifecycle.
- NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response* — order of volatility,
  evidence handling.
- SANS, *Incident Handler's Handbook* (PICERL) and the SANS Incident Response process.
- MITRE ATT&CK — <https://attack.mitre.org/> (techniques used here: T1110, T1078, T1059, T1105,
  T1053.003, T1005).
- Lockheed Martin, *Cyber Kill Chain* — <https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html>.
- SigmaHQ — generic detection-as-code format and rule repository — <https://github.com/SigmaHQ/sigma>.
- MITRE ATT&CK Navigator — <https://github.com/mitre-attack/attack-navigator>.
- Atomic Red Team (<https://github.com/redcanaryco/atomic-red-team>) and MITRE CALDERA
  (<https://github.com/mitre/caldera>) — safe adversary emulation for purple teaming and detection
  validation.
- RFC 5737 (IPv4 documentation address ranges) and RFC 3849 (IPv6) — the non-routable ranges used in the
  lab telemetry.
