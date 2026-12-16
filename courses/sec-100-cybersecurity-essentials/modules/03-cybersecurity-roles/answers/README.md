# Answers: Cybersecurity Roles

Course: SEC-100 (Cybersecurity Essentials) · Module 03 · Level 100 (OSCC-SEC)

These are the worked solutions for the lab. Try every exercise first and use `check.py` before you
read here. For each item the reasoning matters more than the token — the goal is that you can
*explain why*, not memorise a mapping.

## Exercise 1 — Assign the work (Part A)

| Task | Owner | Why this role, and why not a neighbour |
|------|-------|----------------------------------------|
| T01 Fill in a SOC 2 questionnaire with MFA evidence | `grc` | Compliance evidence and customer assurance is governance work. Note the trap: "SOC 2" is an *audit report*, nothing to do with a Security Operations Center. |
| T02 Write a rule so this behaviour alerts next time | `detection-engineering` | The deliverable is a durable detection rule — a build artefact. A SOC analyst *consumes* the alert; the engineer *creates* it. |
| T03 First to see a 02:00 alert; triage it | `soc` | Shift-based alert triage is the defining SOC-analyst (Tier 1/2) activity. |
| T04 Image memory/disk, build a timeline | `dfir` | Forensic acquisition and timeline reconstruction is digital forensics / incident response. |
| T05 Two-week scoped "find and exploit everything" | `pentest` | Scoped, time-boxed, report-everything = penetration test. Not `red-team`, which is stealthy and goal-oriented (see T06). |
| T06 Six weeks, quiet, reach crown jewels to test detection | `red-team` | Goal-oriented, stealthy, measures the blue team's detection/response — the red-team hallmark. |
| T07 Scan the estate, prioritise, chase patches to SLA | `vuln-management` | Continuous, programmatic handling of *known* weaknesses. Different from a pentest, which is a point-in-time project. |
| T08 Track an active crew, publish IOCs | `threat-intel` | Turning adversary activity into actionable intelligence (IOCs/TTPs) is cyber threat intelligence. |
| T09 Hypothesis-driven search with no alert prompting it | `threat-hunting` | The absence of a triggering alert and the "hypothesis → query the data" method define hunting, not SOC triage. |
| T10 Threat-model a feature and review code pre-release | `appsec` | Securing software the company *builds*, inside the SDLC, is application/product security. |
| T11 Decide where controls sit in new cloud accounts; write the standard | `security-architecture` | Designing *where* controls go and setting standards is architecture, distinct from building/running them (`security-engineering`). |
| T12 Brief the board; decide to fund an EDR | `ciso` | Board-level risk communication and budget decisions are security leadership. |

If you want to practise the `security-engineering` vs `security-architecture` line: *building and
running* the logging pipeline in T11 would be engineering; *deciding it must exist and writing the
standard* is architecture.

## Exercise 2 — Sort the lanes (Part B)

| Role | Lane | Reasoning |
|------|------|-----------|
| `soc` | operational | Reacts to alerts in real time; shift-based. |
| `dfir` | operational | Reacts to confirmed incidents; clock is minutes to days. |
| `threat-hunting` | operational | Recurring, hands-on-the-data pursuit of active threats. |
| `detection-engineering` | engineering | Builds and tunes durable rules used by operations. |
| `appsec` | engineering | Builds security into software across the SDLC. |
| `security-engineering` | engineering | Builds and runs the defensive tooling itself. |
| `grc` | governance | Sets policy, maps to frameworks, proves compliance. |
| `ciso` | governance | Owns the programme, budget, and risk decisions. |
| `risk-management` | governance | Scores, tracks, and decides how to treat risk. |

Key idea: the **lane** (what the day feels like) predicts the job better than the offence/defence
colour. A detection engineer and a SOC analyst are both "blue," but one builds and one runs.

## Exercise 3 — Trace an incident (Part C)

The six **core responders** the checker scores, in the order they typically engage:

1. `soc` — detects the anomalous foreign login and the mass file-encryption alert, triages, raises
   the incident.
2. `dfir` — takes over the confirmed incident: isolates hosts, images memory/disk, scopes the blast
   radius, contains and begins recovery, writes the after-action report.
3. `threat-intel` — identifies the ransomware crew and its TTPs, supplies IOCs to hunt for other
   footholds, and warns about likely follow-on activity.
4. `detection-engineering` — turns the lessons learned into new detections so the same technique
   fires an alert earlier next time (the "prevent recurrence, detection side" step).
5. `grc` — drives the breach-notification obligations (regulators, customers, possibly cyber
   insurance) and updates the risk register.
6. `ciso` — leads, approves containment that affects the business, and handles board/exec and
   external communications.

Other **plausible** contributors the checker accepts without penalty: `vuln-management` and `appsec`
(if the initial foothold exploited an unpatched or vulnerable app), `security-engineering` (rebuild
and re-harden), and `threat-hunting` (sweep for other compromised accounts). The point of the
exercise is to see that a single incident pulls in operational, engineering, *and* governance lanes
— no role handles it alone.

## Exercise 4 — Tell the confusing pairs apart (Part D)

Model answers (yours need not be word-for-word; they must capture the distinction):

1. **Pentest vs vulnerability management.** A penetration test is a scoped, point-in-time *project*
   that demonstrates which weaknesses are actually exploitable; vulnerability management is a
   continuous *programme* that discovers, prioritises, fixes, and verifies known weaknesses at scale.
   One is a loud, deep snapshot; the other is a steady treadmill.
2. **Red team vs pentest.** A pentest aims to find as many exploitable flaws as possible and is
   usually overt; a red team pursues one objective quietly, and its real product is a verdict on
   whether the blue team *detected and responded* — it tests the defenders, not just the systems.
3. **SOC analyst vs detection engineer.** The SOC analyst *consumes* alerts and triages them in real
   time (operational); the detection engineer *builds and tunes* the rules that generate those
   alerts (engineering). One runs the smoke detector; the other designs it.
4. **GRC vs security architecture.** GRC decides *what* "secure enough" means and proves it to
   outsiders (policy, frameworks, audit evidence); architecture decides *where* and *how* the
   technical controls are designed into systems. GRC governs; architecture designs.

## Exercise 5 — Map yourself (Part E)

There is no single correct answer, but a **consistent** one links role → skills → cert path → CSF
function. Three worked examples of the kind of consistency the rubric looks for:

- **SOC analyst (operational, Detect).** Skills: reading logs, a SIEM (Splunk/Sentinel) with its
  query language, MITRE ATT&CK. Cert path: CompTIA Security+ now → **OSDA (SOC-200)** later. CSF
  function: Detect. *Consistent.*
- **Penetration tester (operational/engineering blend, Protect via findings).** Skills: Kali, Burp
  Suite, Nmap, scripting in Python. Cert path: eJPT or Security+ now → **OSCP (PEN-200)**, then
  **OSWA/OSWE** for web depth. CSF function: Identify/Protect. *Consistent.*
- **GRC analyst (governance, Govern).** Skills: NIST CSF and ISO 27001, risk scoring, clear writing,
  a GRC platform. Cert path: Security+ for baseline literacy now → CISA or ISO 27001 Lead Implementer
  later. CSF function: Govern/Identify. *Consistent.*

A common **inconsistent** answer: "I want to do GRC, so I'll get the OSCP." The OSCP is a hands-on
exploitation exam and signals offensive capability — it does little for a governance role. Fixing the
inconsistency (swap to CISA/ISO 27001) is the whole learning point of the exercise.

## Self-check quiz

1. What are the three *lanes*, and what does each one's clock (reaction time) look like?
2. Which colour team's success is measured partly by how well it *helps* the other colour improve?
3. A friend says "cybersecurity means being a hacker." Give two common first roles that prove this
   wrong.
4. What is the difference between a red team engagement and a penetration test?
5. Which role *creates* an alert rule, and which role *triages* the resulting alert?
6. Name the role that owns each: (a) a customer's SOC 2 questionnaire, (b) imaging a compromised
   server's memory, (c) publishing IOCs for a ransomware crew.
7. Where does the **OSCP** point on the role map, and where does the **OSDA**?
8. Why is "SOC 2" in task T01 *not* about a Security Operations Center?
9. Give one role in each lane (operational, engineering, governance).
10. Map these NIST CSF functions to a lane: Detect, Govern, Protect.

### Answers

1. **Operational** (minutes-to-days, reacts to now), **engineering** (days-to-months, builds durable
   artefacts), **governance** (quarters-to-years, sets policy and proves compliance).
2. The **red team** — a good red teamer is judged partly by how much the blue team improves afterward
   (and purple teaming formalises that feedback loop).
3. Any two of: **SOC analyst (Tier 1)**, **IT/help-desk with security duties**, **GRC/compliance
   analyst**, **junior security/cloud engineer**. Most people do *not* start as pentesters.
4. A **pentest** finds as many exploitable flaws as possible, usually overtly, in a fixed scope; a
   **red team** pursues one objective stealthily to test whether defenders detect and respond.
5. The **detection engineer** creates the rule; the **SOC analyst** triages the alert it produces.
6. (a) `grc`, (b) `dfir`, (c) `threat-intel`.
7. **OSCP** → network/host **penetration testing** (offensive, operational/engineering). **OSDA** →
   **defensive** operations: SOC analysis, incident response, threat hunting (operational/blue).
8. "SOC 2" is a **compliance audit report** (a Service Organization Control report); it shares only
   an acronym with a Security **Operations Center**. The task is governance (GRC), not alert triage.
9. For example: operational → `soc`; engineering → `detection-engineering`; governance → `grc`.
10. **Detect** → operational (SOC / hunting / detection eng). **Govern** → governance (GRC / CISO).
    **Protect** → engineering (security engineering / AppSec / architecture).

## Files

- `../lab/check.py` — the offline checker (stdlib only). It stores expected answers as salted
  SHA-256 hashes, so reading the script does not reveal the solutions; it only confirms matches.
- `../lab/scenario.md` — the task set and incident.
- `../lab/answers_template.txt` — the template learners copy to `answers.txt`.
