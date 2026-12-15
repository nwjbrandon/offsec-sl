# Data-flow and data-classification notes (from Data Governance)

These notes explain what each data store actually holds. Read them before you decide which
"accessed" store counts as a **confirmed sensitive-data exposure** — accessing a database is not
the same as exposing regulated data.

## DB-PATIENTS-01 — patient records (PHI)

- The production patient record store. Each record contains direct identifiers (name, date of
  birth, address, insurance ID) **and** clinical data (diagnosis codes, test results). This is
  **Protected Health Information (PHI)** and, for the EU subset, **special-category data** under
  GDPR Art. 9.
- 42,000 active patient records. ~6,500 of them are EU residents (Germany/France data centre),
  the rest are US residents across 11 states.
- The attacker's app account ran a full-table `SELECT` (ACC-02) and the ~5.1 GB egress (ACC-03)
  matches a complete export of this table. **Treat this as a confirmed exfiltration of all 42,000
  records.**

## DB-ANALYTICS-01 — analytics (de-identified)

- Holds **de-identified aggregate metrics** only: cohort counts, rates and dashboards. The
  pipeline that feeds it strips all 18 HIPAA identifiers and applies small-cell suppression; there
  are **no direct or indirect identifiers** and no way to re-identify an individual from it.
- The attacker read these views (ACC-04) and exfiltrated a small result set (ACC-05, ~0.8 MB).
- Under HIPAA, properly de-identified data is **not PHI**; under GDPR it is **not personal data**.
  The access is worth noting in the timeline, but it is **not a reportable data exposure** and
  does not by itself trigger any breach-notification obligation.

## DB-BILLING-01 and PCI-VAULT — cardholder data (CHD)

- `DB-BILLING-01` stores **format-preserving tokens**, billing references and card `last4` — no
  Primary Account Numbers (PANs). The actual PANs live in `PCI-VAULT`, reachable **only** from the
  billing application, never from the patient portal.
- The attacker attempted to connect from `APP-WEB-01` to `DB-BILLING-01` and was **blocked by the
  network segmentation ACL** (ACC-06, DET-5506 — three denied attempts, no session). `PCI-VAULT`
  was never contacted.
- Net effect: **no cardholder data store was accessed.** No CHD/PAN was exposed. The segmentation
  that the PCI scope depends on held.

## FS-HR-01 — employee PII

- HR file server with employee PII (names, SSNs, bank details, contracts). On the corporate
  segment, not the data tier.
- The only evidence involving it is a **port probe** (ACC-07, DET-5507): a single SMB/445 scan
  with **no authentication attempt, no session and no file access**. A probe is reconnaissance, not
  access. **No employee data was exposed.**

## Business relationships that affect notification

- Lumina is a **HIPAA Business Associate / GDPR processor** for three enterprise health-system
  customers whose patients are included in `DB-PATIENTS-01`. The Business Associate Agreements
  (BAAs) and Data Processing Agreements (DPAs) require Lumina to **notify the customer without undue
  delay** on a confirmed breach of their data.
- Lumina is itself a **covered entity / controller** for its direct-to-consumer patients.
