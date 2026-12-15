# Fundamentals of Incident Response

Course: IR-200 · Module 02 · Level 200 (OSIR)

Module 01 established *what* an incident is (NIST SP 800-61 events-vs-incidents, attack
vectors, impact rating and the four-phase lifecycle). This module is about *who* runs the
response and *which framework* structures it. It assumes you already know the NIST lifecycle
phases from Module 01 and does not re-teach them; here they become one column in a
cross-framework map, and the actions inside them get owners.

## Learning objectives

By the end of this module you should be able to:

1. Describe the three mainstream incident-response frameworks — NIST SP 800-61, SANS PICERL
   and the CREST Cyber Security Incident Response cycle — and build a crosswalk that aligns
   their phases.
2. Distinguish security incident response from ITIL-style IT incident management, and state
   why conflating the two breaks evidence handling.
3. Select an appropriate CSIRT *team model* (central, distributed, coordinating) and
   *staffing model* (in-house, partially outsourced, fully outsourced) for a given org.
4. Assign the core CSIRT roles and build a RACI matrix so every response task has exactly one
   accountable owner.
5. Map concrete responder actions to the correct framework phase and to the role responsible
   for executing them.
6. Identify which role holds decision authority at each escalation point (declaration,
   business-disruptive containment, breach notification, external communications).

## Background

### Why frameworks at all

A framework does three things under pressure: it gives the team a shared vocabulary so "we're
in containment" means the same thing to everyone, it imposes an order of operations so steps
are not skipped (you do not eradicate before you have scoped), and it creates checkpoints
where a decision-maker signs off before the response moves on. The specific framework matters
less than picking one and drilling it. All three mainstream frameworks describe the same arc;
they differ mainly in how finely they slice it.

### The three frameworks and how they line up

```
NIST SP 800-61r2 (4)      SANS PICERL (6)        CREST (3)
--------------------      ----------------        ---------
Preparation            -> Preparation         -> Prepare
Detection & Analysis   -> Identification      -> Respond
                          Containment         -> Respond
Containment,           -> Eradication         -> Respond
 Eradication &            Recovery            -> Respond
 Recovery
Post-Incident Activity -> Lessons Learned     -> Follow Up
```

- **NIST SP 800-61** (Computer Security Incident Handling Guide). Four phases. Rev. 2 is the
  classic reference used across the industry; Rev. 3 (2025) re-expresses the same work against
  the NIST Cybersecurity Framework 2.0 functions (Govern, Identify, Protect, Detect, Respond,
  Recover) but the four-phase mental model from Rev. 2 is still the one most teams speak.
- **SANS PICERL** (from the SANS Incident Handler's Handbook). Six steps —
  **P**reparation, **I**dentification, **C**ontainment, **E**radication, **R**ecovery,
  **L**essons Learned. It is NIST's third phase ("Containment, Eradication & Recovery") split
  into three separate steps, which is useful on an operational runbook because each step has a
  different exit criterion.
- **CREST** Cyber Security Incident Response cycle. Three top-level phases — **Prepare**,
  **Respond**, **Follow Up** — each decomposed into sub-steps. CREST (the accreditation body)
  folds all the active work into a single "Respond" phase, which suits a retainer/consultancy
  model where the client declares and the responder arrives to "respond".

The key skill is the **crosswalk**: given an action, you can name its phase in whichever
framework the organisation has adopted. SANS "Identification" and NIST "Detection & Analysis"
are the same work; SANS splits Containment/Eradication/Recovery where NIST groups them; CREST
collapses everything between Prepare and Follow Up into Respond.

### Incident response is not ITIL incident management

IR-200 references ITIL because the course treats IR as an enterprise process. Watch the
collision of terms: in **ITIL**, an *incident* is "an unplanned interruption to a service," and
incident management optimises for **fast service restoration** — reboot it, fail over, restore
from backup, close the ticket. In **security IR**, the same words mean a confirmed or suspected
compromise, and the priority is **not** to restore fast but to scope, preserve evidence and
eradicate before recovery. An over-eager service desk that reimages a compromised host to
"restore service" destroys the forensic evidence and may leave the attacker's persistence on
the restored image. The two processes must hand off cleanly: the service desk routes anything
that looks security-relevant to the CSIRT instead of resolving it.

### Team models (NIST SP 800-61r2 §2.4.1)

```
CENTRAL                DISTRIBUTED                   COORDINATING
+-----------+          +-----+  +-----+  +-----+     +-------------------+
| one team  |          |team |  |team |  |team |     | coordinating body |
| serves    |          | EU  |  | US  |  | APAC|     +---------+---------+
| whole org |          +--+--+  +--+--+  +--+--+          |    |    |
+-----------+             +--------+--------+         +----+  +-+  +----+
                      one logical team, many          |team| |team| |team|
                      locations, shared process       +----+ +----+ +----+
                                                   advises/correlates, does not
                                                   command the member teams
```

- **Central team** — a single team handles incidents for the whole organisation. Fits a
  single site or a modest, well-connected enterprise.
- **Distributed teams** — multiple teams (per region, division or facility) that are one
  *logical* team: common plan, shared tooling, a single escalation chain. Fits a large or
  geographically spread org.
- **Coordinating team** — a body that advises and correlates across other teams (a national
  CERT, or a parent company's team over subsidiaries) but has no direct authority over them.

### Staffing models

- **Fully in-house (employees)** — all functions are internal staff.
- **Partially outsourced** — the common enterprise pattern: internal triage/SOC plus an
  MSSP or DFIR firm on retainer for 24×7 monitoring, deep forensics or malware reverse
  engineering.
- **Fully outsourced** — a provider runs the whole function; the organisation keeps a
  small management interface and decision authority (you can outsource the work, never the
  accountability).

### Roles on a CSIRT, and RACI

Core roles the labs use:

| Role | Does |
|------|------|
| Incident manager / commander | Owns the incident end-to-end, declares, coordinates, reports up |
| SOC / triage analyst | Monitors, triages alerts, confirms true positives, tunes detections |
| Forensic analyst | Acquires and analyses evidence, builds the timeline, finds persistence |
| Malware / threat-intel analyst | Analyses samples, enriches IOCs, attributes TTPs |
| IT / system & network admin | Executes the mechanical changes: disable accounts, block, isolate, restore |
| Legal counsel | Owns regulatory/breach-notification and evidentiary decisions |
| Communications / PR lead | Owns all internal and external messaging |
| Executive sponsor | Authorises business-disruptive action and carries business risk |

A **RACI** matrix assigns, per task, who is **R**esponsible (does the work), **A**ccountable
(single owner who answers for it), **C**onsulted (two-way input) and **I**nformed (one-way
notice). The discipline that matters: **exactly one A per task**. If two people are
accountable, no one is.

## Technique walkthroughs

The lab ships a scenario (Vega Dynamics, a mid-size manufacturer) as a set of artifacts: a
SIEM alert feed, an incident ticket, a responder-action list, an org profile and a stakeholder
roster. A local grader checks each mapping. Everything below is the method the grader rewards.

### Walkthrough 1 — Build the framework crosswalk

**What:** given the six SANS PICERL steps, name the NIST phase and the CREST phase each one
falls under.

**Why it works:** organisations standardise on one framework but talk to partners who use
another (your MSSP reports in CREST phases; your runbook is in PICERL; your regulator cites
NIST). Being able to translate on the fly keeps everyone synchronised.

**Method:** collapse SANS into NIST by grouping C/E/R, and into CREST by folding everything
between Prepare and Follow Up into Respond:

```
SANS step        NIST phase                           CREST phase
preparation   -> preparation                       -> prepare
identification-> detection_and_analysis             -> respond
containment   -> containment_eradication_recovery   -> respond
eradication   -> containment_eradication_recovery   -> respond
recovery      -> containment_eradication_recovery   -> respond
lessons_learned-> post_incident_activity            -> follow_up
```

### Walkthrough 2 — Map responder actions to phase (PICERL)

**What:** the ticket lists the actions the team took. Tag each with its PICERL step.

**Why it works:** this is how you audit a response after the fact and how you spot a skipped
step (e.g. recovery actions taken while eradication is still open — a classic re-infection
cause).

**Method:** read the *intent* of each action, not its tool:

- Keeping the plan/retainer current, running tabletops → **preparation** (before any alert).
- Triaging the alert, confirming true positive, building the timeline → **identification**.
- Disabling the account, blocking the forwarding rule → **containment** (stop the bleeding).
- Removing the malicious OAuth app / persistence everywhere → **eradication**.
- Re-enabling with forced reset + fresh MFA, restoring rules, watching for recurrence →
  **recovery**.
- Post-incident review and tuning detections so it is caught sooner next time →
  **lessons_learned**.

### Walkthrough 3 — Assign roles (RACI, the Responsible owner)

**What:** for each action, name the role that *executes* it (the R).

**Why it works:** an action with no named owner does not happen under pressure. The RACI is
the single source of truth for "whose job is this right now."

**Method:**

| Action | Responsible role |
|--------|------------------|
| Maintain plan / retainer, run tabletops | incident_manager |
| Triage the SIEM alert, confirm TP | soc_analyst |
| Pull mailbox audit logs, build timeline | forensic_analyst |
| Disable account, block forwarding rule | system_admin |
| Remove malicious OAuth app / persistence | forensic_analyst |
| Re-enable account, forced reset, restore | system_admin |
| Write the post-incident report | incident_manager |
| Tune the detection content | soc_analyst |

Note two patterns: *analysis* work (timeline, persistence hunting) sits with the forensic
analyst even though it spans containment and eradication, and *mechanical change* (disable,
restore) sits with IT/system admin even though the SOC may trigger it. The person who decides
is rarely the person who clicks.

### Walkthrough 4 — Choose team and staffing model

**What:** read the org profile and pick the NIST team model and the staffing model.

**Why it works:** the model dictates the escalation chain and the retainer you need before an
incident — not something to invent at 2 a.m.

**Method:** count the *teams* and the *source of the people*:

- One team covering all sites, even sites in different cities → **central** (distributed
  requires multiple logical teams; a single team serving remote offices is still central).
- Internal SOC + an outside DFIR/forensics retainer → **partially outsourced**.

For Vega Dynamics (one 4-person internal SOC covering HQ and three small sales offices, deep
forensics and malware RE on an MSSP retainer, legal and PR in-house) the answer is **central /
partially outsourced**.

### Walkthrough 5 — Locate decision authority at each escalation point

**What:** for four decisions, name the role that *owns* the call.

**Why it works:** escalation fails when the person doing the work tries to make a decision that
is not theirs (a SOC analyst does not get to take the ERP offline; legal, not the engineer,
owns the breach-notification call).

**Method:**

| Decision | Owner |
|----------|-------|
| Formally declare a major incident / activate the team | incident_manager |
| Approve containment that takes production ERP offline | executive_sponsor |
| Decide on external breach notification to customers/regulators | legal_counsel |
| Own all media and customer-facing messaging | comms_lead |

And the regulatory trigger: customer PII for EU data subjects was exposed, so under GDPR a
**regulator notification is required** within **72 hours** of becoming aware. That clock is a
legal deadline, not an engineering one — which is exactly why legal owns it.

### Walkthrough 6 — Produce the activation decision (capstone)

Combine the above into a one-page activation: declare, name the incident commander
(incident_manager), state the team model (central) and name the single **Accountable** role for
the whole incident (incident_manager — the A in RACI sits with the person who answers for the
outcome, regardless of who does each task).

## Tools reference

This is a methodology module; the "tools" are lightweight and free.

| Tool | Use | One-liner |
|------|-----|-----------|
| `docker compose` | Stand up the local grader + artifacts | `docker compose up -d --build` |
| `curl` | Read the scenario artifacts and submit answers | `curl -s localhost:8620/incident` |
| `jq` | Pretty-print and filter the JSON artifacts | `curl -s localhost:8620/actions \| jq .` |
| RACI matrix (spreadsheet or Markdown table) | One row per task, one column per role; exactly one A per row | — |
| NIST SP 800-61 / SANS PICERL / CREST guides | The source frameworks | read before the lab |
| MITRE ATT&CK Navigator | Optional: map the scenario TTPs for the brief | layer per incident |

## Common pitfalls

- **Treating a security incident like an ITIL ticket.** "Restore the service" reimages the
  evidence. Route security-relevant tickets to the CSIRT; do not auto-resolve them.
- **Two accountable owners (or none).** Every task needs exactly one A. "The team owns it" is
  not an owner.
- **Confusing distributed with central.** Remote offices served by one team is *central*;
  distributed means multiple logical teams with their own staff and a shared process.
- **Outsourcing accountability.** You can put forensics on a retainer; you cannot put the
  decision to notify a regulator on a retainer. Accountability stays in-house.
- **Recovering before eradication is closed.** Re-enabling an account while the malicious OAuth
  grant still exists just hands it back to the attacker.
- **Letting the engineer make the business call.** Taking the ERP offline is an executive
  decision; breach notification is a legal decision. The responder recommends; the owner
  decides.
- **Framework purism.** Arguing NIST vs SANS vs CREST wastes incident time. They map onto each
  other; translate and move on.

## Detection and mitigation

IR-200 is a defensive course, so the scenario's *attack* is given to you as telemetry to
interpret — a credential-phishing-driven mailbox compromise (business email compromise):
a malicious OAuth consent grant, attacker-created inbox forwarding/hiding rules, and anomalous
sign-ins. In ATT&CK terms: Phishing (T1566), OAuth / application-consent abuse and valid-account
access (T1078 / T1528), and Email Collection via inbox rules (T1114 / T1564.008).

The organisational mitigations this module is really about:

- **Have the plan and the retainer *before* the incident** (SANS/NIST Preparation): a current IR
  plan, a signed DFIR/MSSP retainer, a stakeholder roster with legal and PR, and tested
  tabletops.
- **A published RACI and escalation chain** so declaration, disruptive-containment approval,
  breach notification and comms each have a pre-agreed owner and nobody improvises authority.
- **Service-desk routing rules** that send security-relevant tickets to the CSIRT instead of
  resolving them, protecting evidence.
- **A detection feedback loop** (Lessons Learned → tuned content) so the next instance is
  caught in triage, not after exfiltration.

Technical detections for this BEC pattern (useful context, developed further in Modules 05-06):
alert on new OAuth app-consent grants, on inbox rules that auto-forward externally or move mail
to RSS/Deleted Items, and on impossible-travel / new-ASN sign-ins to privileged mailboxes.

## Key takeaways

- NIST (4), SANS PICERL (6) and CREST (3) describe the same arc at different resolutions; the
  deliverable skill is the crosswalk, not allegiance to one.
- Security IR ≠ ITIL incident management; restoring service too fast destroys evidence.
- Pick a team model (central / distributed / coordinating) and a staffing model (in-house /
  partial / full) deliberately, before an incident.
- Every task gets exactly one Accountable owner; the RACI is the contract.
- The person who does the work is usually not the person who owns the decision — know where
  each escalation decision lives.
- You can outsource the work; you can never outsource the accountability.

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* (team models §2.4).
- NIST SP 800-61 Rev. 3 (2025), the CSF 2.0-aligned revision.
- SANS, *Incident Handler's Handbook* (the PICERL six-step model).
- CREST, *Cyber Security Incident Response Guide* (Prepare / Respond / Follow Up).
- ISO/IEC 27035-1:2023, *Information security incident management — Principles and process*.
- FIRST, *CSIRT Services Framework* (role/service taxonomy).
- MITRE ATT&CK: T1566 (Phishing), T1078 (Valid Accounts), T1528 (Steal Application Access
  Token), T1114 / T1564.008 (Email Collection / Email Hiding Rules).
