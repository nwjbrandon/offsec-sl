# Initial Impact Assessment

Course: IR-200, Module 11 · Level 200 (OSIR)

> Official description: *Develop assessments to evaluate the effects a security incident has or
> could have on an organization.*

By the time you reach this module in the lifecycle you can detect an incident (Module 06), preserve
and analyse its evidence (Modules 07-08), contain it (Module 09) and eradicate and recover from it
(Module 10). What you have not yet done is answer the question every executive, lawyer and regulator
asks first: **how bad is it?** The initial impact assessment is the artifact that answers it. It is
the hinge between the technical investigation and the business/legal response — the document that
decides whether this is a Tier-1 analyst's afternoon or a board-level crisis, who gets woken up, and
which regulatory clocks start ticking tonight.

An impact assessment is not the same as the forensic timeline or the severity "gut feel" that
triage produced. It is a **structured, defensible** statement of *who and what is affected, what
data is exposed, how severe it is, and what obligations that triggers* — produced **early and under
uncertainty**, because the organisation cannot wait for the investigation to be complete before it
decides whether it has to notify a supervisory authority within 72 hours. The discipline of this
module is making a scoping and severity judgement that is **conservative about timing but precise
about facts**: you start the regulatory clocks on what you have confirmed, without inflating the
confirmed scope beyond what the evidence supports.

This module is methodology, not tooling. The hard part is judgement: telling *accessed* from
*exposed*, *regulated* from *de-identified*, *blocked* from *compromised*, and *confirmed* from
*suspected* — and turning those distinctions into a severity rating and a notification decision that
will survive scrutiny from legal, from a regulator, and from the post-mortem (Module 12).

## Learning objectives

By the end of this module you should be able to:

1. **Scope an incident's affected assets, users and data** from mixed and incomplete telemetry,
   distinguishing systems that were *accessed* from those merely *probed* or *blocked*, and data
   that was *exposed* from data that was merely *present*.
2. **Classify the exposed data** by sensitivity (PHI, cardholder data, PII, employee PII,
   de-identified) and map each class to the **regulatory frameworks** it brings into scope.
3. **Rate confidentiality, integrity and availability impact** against evidence, and compute a
   **severity score and priority band** with a repeatable rubric.
4. **Estimate blast radius under uncertainty** — separate confirmed from suspected scope, reason
   about missing-telemetry gaps, and decide how uncertainty affects the assessment without
   over- or under-scoping.
5. **Determine which notification/escalation obligations are triggered** (HIPAA, GDPR Art. 33/34,
   US state breach laws, PCI/card-brand, contractual) and drive the escalation decision the
   assessment implies.

## Background

### Where the impact assessment sits in the lifecycle

```
  NIST SP 800-61 phase            what the impact assessment consumes / produces
  --------------------            ----------------------------------------------
  Detection & Analysis (M06-08)   detections, evidence, a reconstructed story  --+
  Containment          (M09)      scope of what was isolated                     |  inputs
  Eradication/Recovery (M10)      confirmed footholds / what was touched       --+
                                                                                 v
  INITIAL IMPACT ASSESSMENT (M11) ---> affected scope + data exposure + CIA +
                                       severity band + notification triggers
                                                 |
                                                 +--> escalation (who to wake)
                                                 +--> regulatory clocks (72h, etc.)
                                                 +--> feeds Post-Mortem (M12)
```

Impact assessment is often drawn as a step *inside* Detection & Analysis (NIST calls it
"incident prioritization" and makes it the most critical decision point in handling). In practice
it runs continuously: a first-cut assessment at triage drives the initial escalation, and it is
**refined** as containment and analysis produce facts. This module treats the *initial* assessment —
the one produced once you have enough confirmed facts to scope, but while the picture is still
incomplete.

### Accessed vs. exposed vs. compromised

The single most common scoping error is conflating three different things:

- **Accessed** — the attacker reached a system and could interact with it. Evidence: a session, a
  query, a login.
- **Exposed / compromised data** — sensitive data was actually read, copied or exfiltrated.
  Accessing a database is not exposure if what was read was de-identified, or if the connection was
  refused before any data returned.
- **Probed / attempted** — the attacker tried but did not get in: a port scan, a blocked
  connection, a failed authentication. This is evidence of *intent*, not of compromise.

A system can be accessed without data being exposed (reading a de-identified table), and a system
can be targeted without being accessed at all (a blocked connection or a bare probe). Your scope
must separate these, because each drives a different obligation. Over-scoping — declaring a breach
of data that was never exposed — triggers expensive, reputation-damaging notifications that may not
be required and can even be legally counter-productive (a false breach report to a card brand or
regulator has real cost). Under-scoping hides a reportable breach and invites fines and loss of
trust. Precision is the whole job.

### Data classification and regulatory scope

What data was exposed decides which law applies. You cannot assess regulatory impact without a
**data inventory** that tells you, per store, the classification and the frameworks it falls under.

| Class | Examples | Typical framework(s) |
|-------|----------|----------------------|
| PHI (protected health information) | diagnoses, test results tied to an identity | HIPAA (US); GDPR special category (EU) |
| Cardholder data (CHD/PAN) | primary account numbers, card data | PCI-DSS + card-brand rules |
| Regulated PII | SSN, financial account, government ID | US state breach laws; GDPR |
| Ordinary PII | name, email, address | US state laws (with a protected element); GDPR |
| Employee PII | payroll, SSN, bank details | US state laws; GDPR (employment) |
| De-identified / aggregate | cohort counts with identifiers stripped + cell suppression | **none** — not PHI, not personal data |

Two traps live in this table. **De-identified data is out of scope**: properly de-identified data is
neither PHI under HIPAA nor personal data under GDPR, so accessing it is not a reportable breach.
And **tokenized/segmented cardholder data**: if PANs live in a separate vault the attacker never
reached, the exposure of tokens is not the exposure of cardholder data — which is exactly why PCI
scope reduction via tokenization and segmentation exists.

### The CIA impact triad

Severity rests on the classic triad, rated on the *actual* impact the evidence supports:

- **Confidentiality** — was data disclosed to an unauthorised party? Driven by the sensitivity and
  volume of what was exposed. A large-volume PHI exfiltration is maximal confidentiality impact.
- **Integrity** — was data or a system altered, deleted or planted? Read-only access with no
  evidence of modification is *low* integrity impact — but not *none*, because the absence of proof
  of change is not proof of absence of change, especially where telemetry has gaps.
- **Availability** — was a service degraded or taken down? Ransomware and wiper incidents max this
  out; a quiet data theft may have zero availability impact.

An incident rarely maxes all three. A data breach is a confidentiality event with little integrity
or availability impact; a ransomware event is an availability (and often integrity) event. This is
why a naive "average the three" severity model is wrong — see the scoring model below.

### Severity scoring and prioritisation

NIST SP 800-61r2 recommends prioritising on **functional impact**, **information impact** and
**recoverability**, and warns against a single simplistic scale. The rubric this module uses
(and the lab grades against) turns that into a repeatable number:

```
  severity_score = 2 * max(C, I, A)  +  1.5 * data_sensitivity  +  1.5 * scope_factor
                   \______________/     \____________________/     \_______________/
                    worst single          highest class             how many
                    impact dimension        exposed (0-4)            individuals (0-4)
```

- Each of C, I, A is rated 0-4. Using **`max`** (not the sum or the average) means a severe breach
  of a *single* dimension drives severity — a catastrophic confidentiality breach with no outage is
  still catastrophic.
- `data_sensitivity` (0-4) is the single highest class actually exposed (health/PAN = 4).
- `scope_factor` (0-4) is the count of affected individuals/records (>=10,000 = 4).
- Bands: **0-5 Low (Sev-4)**, **6-10 Medium (Sev-3)**, **11-15 High (Sev-2)**, **16-20 Critical
  (Sev-1)**.

The point of a written rubric is not that the number is sacred — it is that the number is
**reproducible and defensible**. Two analysts given the same evidence should land in the same band,
and the band should be explainable to an executive in one line.

### Blast-radius estimation under uncertainty

You will never have complete telemetry when you need the assessment. A log rotates away, an audit
gap swallows a window, an inventory is stale. The professional move is to make the uncertainty
**explicit and bounded**, not to pretend it away in either direction:

```
            confirmed              suspected / possible            ruled out
            (evidence supports)    (cannot exclude)                (evidence excludes)
  scope  -> count THIS as          note as residual risk;          do not count
            affected; it drives     widen monitoring; do NOT         (blocked / probed /
            the severity + clocks   inflate confirmed scope          de-identified)
```

- Keep **confirmed scope** to what evidence supports — do not let a missing log inflate the
  affected-record count beyond what you can defend.
- Treat a telemetry gap as **residual uncertainty**: it keeps integrity off "none", it widens your
  monitoring, and it is recorded in the assessment — but it does not, by itself, manufacture a
  larger confirmed breach.
- Be **conservative on timing**: once confirmed exposure exists, start the regulatory clocks now;
  uncertainty elsewhere is not a reason to delay a clock that is already running.

### From assessment to escalation and obligations

The assessment is useless if it does not drive action. Its outputs map directly to:

- **Escalation** — the severity band decides whether a major incident is declared and who is woken
  (executive, legal, privacy officer/DPO, affected business units).
- **Regulatory notification clocks** — the exposed data classes decide which obligations fire and
  when:

| Obligation | Trigger | Clock |
|------------|---------|-------|
| HIPAA Breach Notification (45 CFR 164.400-414) | unsecured PHI acquired/accessed | individuals + HHS "without unreasonable delay", <= 60 days |
| HIPAA media notice | 500+ residents of one state/jurisdiction | prominent media in that jurisdiction |
| GDPR Art. 33 | personal-data breach risking EU subjects' rights | notify supervisory authority within **72 hours of awareness** |
| GDPR Art. 34 | breach likely **high risk** (e.g. special-category) | communicate to data subjects "without undue delay" |
| US state breach laws | PII of state residents breached | per-state (often "most expedient time") |
| PCI-DSS / card brand | cardholder data compromise reasonably believed | notify brands/acquirer per their rules |
| Contractual (BAA/DPA) | processor/business-associate breach of customer data | per contract, usually "without undue delay" |

The 72-hour GDPR clock is the one that forces impact assessment to be *fast*: you must decide
whether EU personal data was likely breached, and at what risk, within three days of becoming aware
— long before the full investigation is done.

## Technique walkthroughs

The lab gives you the incident as flat telemetry (intake brief, detection timeline, asset and data
inventories, access evidence, data-flow notes, a severity rubric and a notification matrix). You
produce a structured `impact_assessment.json`. The techniques below are the method you apply to it.

### Scoping: correlate detections against access evidence

A detection firing on a host is a *lead*, not a conclusion. Join the detection timeline to the
access evidence and keep only systems with evidence of actual access:

```
for each host with a detection:
    look up its access-evidence rows
    classify the outcome:
        success  + data returned      -> ACCESSED (candidate for exposure)
        success  but de-identified    -> ACCESSED, not a data exposure
        blocked / denied / no session -> NOT accessed (intent only)
        bare probe / scan, no auth    -> NOT accessed (recon only)
        reviewed false positive       -> drop
```

Expected result: three systems *accessed* (the web front end, the patient DB, the analytics DB),
but only **one** store with confirmed sensitive-data exposure (the patient DB). The billing DB
(connection blocked), the HR server (bare probe) and the noise detections drop out of scope. This
is the accessed-vs-exposed-vs-probed distinction in practice.

### Quantifying the data exposure

For the one store with confirmed exposure, read the **data inventory** and the **data-flow notes**
to get the facts the obligations depend on:

- **Record count** — cross-check it against corroborating evidence. Here, a bulk `SELECT` plus a
  ~5.1 GB egress consistent with a full-table export supports treating all 42,000 records as
  exfiltrated.
- **Data elements and classification** — patient records carry identifiers (PII) *and* clinical
  data (PHI / GDPR special category).
- **Jurisdiction split** — how many are EU data subjects (drives GDPR) vs US residents across how
  many states (drives HIPAA's 500-per-jurisdiction media test and state laws).

### Rating CIA and computing severity

Rate each dimension against evidence, then apply the rubric:

```
  C = 4   large-volume special-category PHI confirmed exfiltrated
  I = 1   read-only access, no evidence of modification; audit gap keeps it off 0
  A = 1   services stayed up; no outage observed
  data_sensitivity S = 4   (PHI / special category is the highest class exposed)
  scope_factor     N = 4   (42,000 >= 10,000 affected)

  severity = 2*max(4,1,1) + 1.5*4 + 1.5*4 = 8 + 6 + 6 = 20  ->  CRITICAL (Sev-1)
```

Note how `max(C,I,A)` carries the severity: integrity and availability are low, but a maximal
confidentiality breach of special-category data at scale is correctly Critical. An "average" model
would have diluted this to a mid-band score — which is exactly the failure a good rubric avoids.

### Determining the triggered obligations

Walk the notification matrix row by row against the **confirmed** exposure:

- PHI of identifiable individuals exfiltrated -> **HIPAA breach notification** fires; 42,000 across
  11 states guarantees 500+ in at least one, so the **media notice** fires too.
- 6,500 EU data subjects, special-category data -> **GDPR Art. 33** (72h to the authority) and
  **Art. 34** (high risk -> notify the data subjects) both fire.
- US residents' personal information -> **state breach laws** fire.
- No cardholder-data store was accessed (billing DB blocked, PAN vault never reached) -> **PCI /
  card brand does NOT fire**. This is the discipline of not over-triggering.
- Lumina is a processor/business associate for enterprise customers whose patients are in the
  breached store -> **contractual customer notice** fires.

### Driving escalation

A Critical, confirmed PHI/GDPR breach is a **major incident**: declare it, wake the executive,
legal and the privacy officer/DPO, start the **GDPR 72-hour clock from the awareness timestamp**,
and record a one-paragraph justification that names the severity driver, the confirmed-vs-suspected
scope, and how the missing-log gap was handled. The grader is the stand-in for that review board.

## Tools reference

Impact assessment is a judgement task; the "tools" are the structured inputs and the method.

| Tool / artifact | Role in the assessment | One-line example |
|-----------------|------------------------|------------------|
| Asset inventory | Map hosts to role, segment, criticality, data-store flag | `grep -i data_store 02_asset_inventory.csv` |
| Data inventory | Per-store classification, frameworks, record counts, EU subjects | the sensitivity + scope inputs to the rubric |
| Access evidence | Separate accessed / blocked / probed; confirm exfil volume | correlate bytes_out against record counts |
| Detection timeline | Correlate alerts to access; drop false positives/noise | a detection is a lead, not a conclusion |
| Severity rubric | Turn CIA + sensitivity + scope into a defensible band | `2*max(C,I,A)+1.5*S+1.5*N` |
| Notification matrix | Map confirmed exposure to triggered obligations | one boolean per obligation row |
| `jq` / a text editor | Read telemetry; build `impact_assessment.json` | `jq . 03_data_inventory.csv` (via the grader's JSON) |
| Flask grader (this lab) | Deterministically scores your assessment | `curl -s localhost:8691/grade --data-binary @impact_assessment.json` |

## Common pitfalls

- **Conflating accessed with exposed.** The attacker read a de-identified analytics table — that is
  access, not a reportable data exposure. Counting it inflates scope and can trigger a notification
  that is not required.
- **Treating a probe or a blocked connection as compromise.** A port scan with no authentication,
  or a connection the segmentation ACL denied, is *intent*, not access. Scoping those systems in is
  the classic over-reaction.
- **Over-triggering obligations "to be safe".** Declaring a PCI/card-brand breach when no
  cardholder-data store was reached is not caution — a false breach report to a regulator or card
  brand has real legal and financial cost. Trigger what the evidence supports.
- **Under-scoping a reportable breach.** The opposite failure: dismissing a confirmed PHI
  exfiltration as "just a web server compromise" and missing the HIPAA/GDPR clocks.
- **Averaging the CIA triad.** A quiet, massive confidentiality breach has low integrity and
  availability impact; averaging buries a Critical event in the mid-band. Severity is driven by the
  *worst* dimension, not the mean.
- **Letting a telemetry gap inflate confirmed scope — or paralyse the assessment.** A missing-log
  window is residual uncertainty: note it, widen monitoring, keep integrity off "none" — but do not
  invent a larger confirmed breach, and do not stall a clock that confirmed exposure has already
  started.
- **Starting the regulatory clock from the wrong moment.** GDPR's 72 hours runs from **awareness**,
  not from the intrusion's start or from the end of the investigation.
- **Producing a number with no rationale.** A severity band or a notification decision that is not
  explained in a sentence will not survive legal review or the post-mortem.

## Detection and mitigation

This is a defensive module: the lab hands you the telemetry of a real-feeling breach and asks you to
assess it correctly. The forward-looking controls that make the *next* assessment faster, more
accurate, and more defensible are:

- **A maintained data inventory and data-flow map.** You cannot assess information impact without
  knowing, per store, the classification, the regulated frameworks, the record counts and the
  jurisdiction split. This is the single highest-leverage preparation for impact assessment.
- **An asset inventory with criticality and segmentation recorded**, so scoping can distinguish a
  DMZ web host from a critical data store and reason about which segments the attacker could reach.
- **Complete, tamper-evident audit logging on sensitive data stores** (and alerting on gaps), so the
  missing-log window that forced an uncertainty call in this incident does not recur.
- **A written severity rubric and a notification matrix agreed with legal in advance**, so the
  assessment is reproducible under pressure and the obligations are pre-mapped rather than
  researched at 2 a.m.
- **Data-protection controls that reduce breach scope** — tokenization, segmentation and
  de-identification — which, as this incident shows, directly shrink what is exposed and therefore
  which obligations fire.
- **Pre-drafted notification templates and contacts** (HHS OCR portal, the relevant EU supervisory
  authority, state AGs, card brands, customer BAA/DPA contacts) so a started clock can actually be
  met.

## Key takeaways

- The initial impact assessment is the **hinge between the technical investigation and the
  business/legal response**: it decides severity, escalation and which notification clocks start.
- Scope precisely: separate **accessed** from **exposed** from **probed/blocked**, and **confirmed**
  from **suspected**. Over-scoping and under-scoping are both failures with real cost.
- Information impact depends on the **data classification**: PHI/CHD/PII trigger specific laws;
  de-identified and un-reached/tokenized data do not.
- Rate CIA on evidence and compute severity with a **repeatable rubric driven by the worst
  dimension** (`max(C,I,A)`), not an average — and record the one-line rationale.
- Estimate blast radius **under uncertainty**: make gaps explicit, keep confirmed scope defensible,
  be conservative on timing (start clocks now), precise on facts.
- The assessment must **drive action**: declare the major incident, wake the right people, and
  start the regulatory clocks (GDPR's 72 hours runs from **awareness**).

## Further reading

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* — §3.2.6 "Incident
  Prioritization" (functional impact, information impact, recoverability) and the prioritisation
  tables.
- NIST SP 800-61 Rev. 3 (2025) and the NIST Cybersecurity Framework 2.0 *Respond* function —
  incident analysis and prioritisation in the current framing.
- HIPAA Breach Notification Rule, 45 CFR §§ 164.400-414 (individual, HHS and media notice;
  the 500-individual threshold) and the HHS "4-factor" risk-of-compromise assessment.
- GDPR Articles 33 (notification to the supervisory authority within 72 hours) and 34
  (communication to the data subject); EDPB *Guidelines 9/2022 on personal data breach
  notification*; Recital 85-88.
- PCI-DSS v4.0 — scope, segmentation and tokenization as scope-reduction; card-brand incident
  reporting requirements.
- NCSC / US-CERT severity schemas and the FIRST *Information Exchange Policy* severity concepts, as
  examples of published incident severity matrices.
- MITRE ATT&CK tactic **TA0010 Exfiltration** and **T1041** (Exfiltration Over C2 Channel) — the
  behaviour whose impact this module assesses.
