# Answers: Initial Impact Assessment

Course: IR-200, Module 11 · Level 200 (OSIR)

Worked solution for the Lumina Diagnostics impact-assessment lab (case **LD-2026-0098**). The
complete, grader-passing assessment is in
[`solution_submission.json`](solution_submission.json) — copy it to `lab/impact_assessment.json` to
see all six flags. Below is the reasoning for each exercise, including the dead ends worth knowing
about.

> Spoilers. Work the lab to all six flags first.

## How to run the reference solution

```bash
cd ../lab
docker compose up --build -d
cp ../answers/solution_submission.json impact_assessment.json
curl -s http://localhost:8691/grade -H 'Content-Type: application/json' \
  --data-binary @impact_assessment.json | jq '.score, .checks[].flag'
# -> 6 and the six FLAG{...} values
```

## The incident, reconstructed from the telemetry

Reading the artifacts together gives one coherent story:

- **Initial access:** an external host (`203.0.113.77`) exploited a deserialization flaw in the
  patient-portal front end `APP-WEB-01` and dropped a web shell (DET-5501/5502, ACC-01).
- **Patient data exfiltration (the breach):** from the web shell the attacker opened a DB session to
  `DB-PATIENTS-01` and ran a bulk `SELECT` on the patients table (DET-5503, ACC-02), then uploaded
  ~5.1 GB to the C2 (DET-5504, ACC-03) — consistent with a full export of all **42,000** patient
  records.
- **Analytics access (not a breach):** the attacker also queried `DB-ANALYTICS-01` (ACC-04) and
  exfiltrated a small ~0.8 MB result set (ACC-05). Per `05_data_flow_notes.md` this store holds
  **de-identified aggregate** data only — not PHI, not personal data.
- **Billing DB blocked:** three attempts to reach `DB-BILLING-01:5432` were **denied by the
  segmentation ACL** (DET-5506, ACC-06). No session, no data. The PAN vault `PCI-VAULT` was never
  contacted.
- **HR probe only:** a single SMB/445 **port probe** hit `FS-HR-01` with no authentication and no
  file access (DET-5507, ACC-07).
- **Noise / false positive:** an ICMP sweep (DET-5508, benign), a blocked phishing attempt on
  `WKSTN-22` (DET-5509, reviewed false positive), a normal nightly backup (DET-5510).
- **Uncertainty:** the `DB-PATIENTS-01` audit log is **missing 02:10-02:55Z** (ACC-08). Netflow
  shows **no further large egress** in that window.

Patient data store: **42,000** records, **6,500** of them EU data subjects (Germany/France).

## Exercise 1 — Scope the incident -> `FLAG{scope_assessed}`

```json
"scope": {
  "accessed_systems": ["APP-WEB-01", "DB-PATIENTS-01", "DB-ANALYTICS-01"],
  "compromised_data_stores": ["DB-PATIENTS-01"],
  "affected_record_count": 42000,
  "eu_data_subjects_affected": 6500
}
```

Reasoning:

- **APP-WEB-01** — initial access, web shell. Accessed.
- **DB-PATIENTS-01** — bulk read + 5.1 GB exfil. Accessed **and** the one store with confirmed
  sensitive-data exposure.
- **DB-ANALYTICS-01** — queried and a small result exfiltrated, so it is **accessed** — but its data
  is de-identified, so it is **not** a compromised *data store* (no reportable exposure).
- **Record count 42,000**, cross-checked against the ~5.1 GB egress matching a full-table export;
  **6,500 EU subjects** from the data inventory.

Dead ends (the grader rejects each):

- **DB-BILLING-01 / PCI-VAULT** — the connection was **blocked** by segmentation; no session was
  established and the vault was never contacted. Intent, not access.
- **FS-HR-01** — a bare **port probe** with no authentication. Reconnaissance, not access.
- **DB-DC-01 / BKP-01 / WKSTN-22** — noise, a normal backup, and a reviewed false positive.
- Putting `DB-ANALYTICS-01` in `compromised_data_stores` — accessed is not the same as a reportable
  data exposure when the data is de-identified.
- Inflating the record count using the missing-log window — confirmed scope stays at what the
  evidence (bulk read + matching egress) supports; netflow shows no further exfil in the gap.

## Exercise 2 — Classify the exposed data -> `FLAG{data_classified}`

```json
"data_exposure": {
  "classifications_exposed": ["PHI", "PII"],
  "frameworks_in_scope": ["HIPAA", "GDPR", "US_STATE_BREACH"]
}
```

The patient records carry both direct identifiers (name, DOB, address, insurance ID = **PII**) and
clinical data (diagnoses, test results = **PHI** / GDPR special category). That exposure brings
**HIPAA** (US PHI), **GDPR** (EU data subjects) and **US state breach laws** (US residents' personal
information) into scope.

Dead ends:

- **`CHD`** — cardholder data is *not* exposed: `DB-BILLING-01` was blocked and `PCI-VAULT` was never
  reached. Including it (or `PCI_DSS` in frameworks) over-scopes the breach.
- **`EMPLOYEE_PII`** — `FS-HR-01` was only probed; no employee data was exposed.
- **`DEIDENTIFIED`** — de-identified data is not a reportable exposure class; it does not belong in
  the exposed set.

## Exercise 3 — Rate the CIA impact -> `FLAG{cia_rated}`

```json
"cia_impact": { "confidentiality": 4, "integrity": 1, "availability": 1 }
```

- **Confidentiality = 4 (Severe):** a large volume of special-category PHI was confirmed
  exfiltrated — the maximal confidentiality outcome.
- **Integrity = 1 (Low):** access was read-only (bulk `SELECT`); there is no evidence of
  modification. But the 02:10-02:55Z audit gap means you cannot *prove* no write occurred, so the
  rubric keeps integrity at **Low, not None** — and does not justify a High rating without evidence
  of actual tampering. (The grader accepts 1 or 2.)
- **Availability = 1 (None/Low):** services stayed up; no outage was observed. (The grader accepts
  0 or 1.)

Dead end: rating integrity **4** "to be safe" because of the log gap. Absence of proof is not proof
of a destructive change — the rubric explicitly caps the uncertainty-driven floor at Low. (It also
would not change the band here, since confidentiality already drives `max(C,I,A)=4`.)

## Exercise 4 — Score the severity -> `FLAG{severity_scored}`

```json
"data_sensitivity": 4,
"scope_factor": 4,
"severity": { "score": 20, "band": "Critical" }
```

- **`data_sensitivity = 4`** — the highest class exposed is special-category PHI.
- **`scope_factor = 4`** — 42,000 affected records is in the `>= 10,000` band.
- **Score** = `2*max(C,I,A) + 1.5*S + 1.5*N` = `2*4 + 1.5*4 + 1.5*4` = `8 + 6 + 6` = **20**.
- **Band** = **Critical** (16-20) -> Sev-1.

The load-bearing idea: `max(C,I,A)` means the maximal confidentiality breach drives the band even
though integrity and availability are low. An "average the three" model would have produced
`(4+1+1)/3 ~ 2` and badly understated a Critical breach. The grader accepts the score within +/-2
but requires the band to be exactly Critical.

## Exercise 5 — Determine the notification triggers -> `FLAG{obligations_identified}`

```json
"notification_triggers": {
  "hipaa_breach_notification": true,
  "hipaa_media_notice": true,
  "gdpr_art33_authority": true,
  "gdpr_art34_data_subjects": true,
  "us_state_breach_law": true,
  "pci_card_brand": false,
  "contractual_customer_notice": true
}
```

- **`hipaa_breach_notification` = true** — unsecured PHI of identifiable individuals was acquired.
- **`hipaa_media_notice` = true** — 42,000 patients across 11 states guarantees 500+ residents in at
  least one state/jurisdiction, triggering the media-notice obligation.
- **`gdpr_art33_authority` = true** — 6,500 EU data subjects' personal data breached -> notify the
  supervisory authority within 72 hours of awareness.
- **`gdpr_art34_data_subjects` = true** — special-category (health) data makes this a **high-risk**
  breach -> communicate to the data subjects.
- **`us_state_breach_law` = true** — US residents' personal information was breached.
- **`pci_card_brand` = false** — **no cardholder-data store was accessed** (billing DB blocked, PAN
  vault never reached). Firing this would be a false breach declaration to the card brands.
- **`contractual_customer_notice` = true** — Lumina is a processor / business associate for
  enterprise customers whose patients are in the breached store; the BAAs/DPAs require notice.

Dead end: setting `pci_card_brand = true` out of caution. The matrix is explicit — the trigger
fires only on a reasonably-believed compromise of cardholder data, and the evidence shows that data
was never reached. Over-triggering has real cost.

## Exercise 6 — Drive the escalation -> `FLAG{impact_assessment_complete}`

```json
"escalation": {
  "declare_major_incident": true,
  "severity_band": "Critical",
  "notify": ["executive", "legal", "privacy_officer", "affected_individuals", "affected_customers", "regulators"],
  "regulatory_clock": { "gdpr_72h_started": true, "awareness_timestamp": "2026-12-16T07:30:00Z" },
  "justification": "...severity driver, confirmed vs suspected scope, uncertainty handling..."
}
```

- **`declare_major_incident = true`** and **`severity_band = "Critical"`** — a confirmed, large-scale
  PHI/GDPR breach is a Sev-1 major incident.
- **`notify`** must include at least the key internal stakeholders (`executive`, `legal`,
  `privacy_officer`); the reference also engages affected individuals/customers and regulators.
- **`gdpr_72h_started = true`** with the **awareness timestamp** from the intake brief
  (`2026-12-16T07:30:00Z`) — the Art. 33 clock runs from awareness, not from the intrusion's start.
- **`justification`** (>= 80 chars) names the severity driver (confirmed 42,000-record special-
  category exfiltration), the confirmed-vs-suspected scope (only `DB-PATIENTS-01`; analytics
  de-identified, billing blocked, HR probed), and how the missing-log gap was handled (residual
  integrity uncertainty, no further egress in netflow, scope unchanged, clocks still started).

## Self-check quiz

1. **What is the difference between a system being *accessed* and a data store being
   *compromised/exposed*?**
   Accessed means the attacker reached and could interact with the system. Exposed/compromised means
   sensitive data was actually read, copied or exfiltrated. The analytics DB was accessed but not a
   reportable exposure, because its data is de-identified.

2. **Why is the billing database out of scope even though the attacker targeted it?**
   The connection attempts to `DB-BILLING-01` were blocked by the segmentation ACL (no session was
   established) and the PAN vault was never contacted. A blocked connection is evidence of intent,
   not of access or exposure — so no cardholder data was compromised and PCI/card-brand notice is
   not triggered.

3. **Why does the severity rubric use `max(C, I, A)` instead of averaging the three?**
   Because a single severe dimension should drive severity. A massive confidentiality breach with no
   outage is still Critical; averaging would dilute it into a mid-band score and understate the
   incident.

4. **How did the missing-log window affect the assessment, and how did it *not*?**
   It is residual uncertainty: it keeps the integrity rating off "None" (you cannot prove no write
   occurred) and widens monitoring. It does **not** inflate the confirmed scope — netflow shows no
   further exfil in the gap, so the confirmed record count stays at 42,000 — and it does not delay
   the clocks already started on confirmed exposure.

5. **From what moment does the GDPR Article 33 72-hour clock run?**
   From the organisation's **awareness** of the breach (here, the SOC confirmation at
   2026-12-16T07:30Z), not from when the intrusion began or when the investigation finishes.

6. **Why does the HIPAA media-notice obligation fire in this incident?**
   Because a single breach affecting 500+ residents of a state/jurisdiction triggers notice to
   prominent media in that jurisdiction, and 42,000 patients across 11 states guarantees 500+ in at
   least one state.

7. **What is the cost of *over*-triggering a notification obligation, e.g. declaring a PCI breach
   here?**
   A false breach declaration to a regulator or card brand has real legal, financial and
   reputational cost, can trigger unnecessary forensic/audit obligations, and erodes credibility.
   Trigger what the confirmed evidence supports — no more, no less.

8. **Why are both GDPR Art. 33 and Art. 34 triggered, when many breaches only trigger Art. 33?**
   Art. 33 (notify the authority) fires on any personal-data breach likely to risk data subjects'
   rights. Art. 34 (notify the data subjects) additionally fires when the breach is likely
   **high-risk** — and special-category health data at scale is high-risk.

9. **Which inventory is the highest-leverage preparation for a fast, accurate impact assessment,
   and why?**
   A maintained **data inventory / data-flow map**: without per-store classification, frameworks,
   record counts and jurisdiction splits, you cannot determine information impact or which laws
   apply — which is most of the assessment.

10. **Give the one-line severity rationale an executive would accept for this incident.**
    "Confirmed exfiltration of ~42,000 patient health records (special-category PHI, including
    ~6,500 EU subjects) with no service outage — maximal confidentiality impact at scale = Critical
    (Sev-1); HIPAA, GDPR (72h) and state-breach clocks have started."
