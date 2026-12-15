# Submission schema (`impact_assessment.json`)

Fill in every section and `POST` it to the grader (see the lab README). Partial submissions are
scored — you get a flag per section that passes. Use the exact token values below; they are
case-insensitive.

```json
{
  "scope": {
    "accessed_systems":        ["HOST", "..."],
    "compromised_data_stores": ["HOST", "..."],
    "affected_record_count":   0,
    "eu_data_subjects_affected": 0
  },
  "data_exposure": {
    "classifications_exposed": ["PHI", "PII", "..."],
    "frameworks_in_scope":     ["HIPAA", "GDPR", "US_STATE_BREACH", "PCI_DSS"]
  },
  "cia_impact": {
    "confidentiality": 0,
    "integrity":       0,
    "availability":    0
  },
  "data_sensitivity": 0,
  "scope_factor":     0,
  "severity": {
    "score": 0,
    "band":  "Low|Medium|High|Critical"
  },
  "notification_triggers": {
    "hipaa_breach_notification":   false,
    "hipaa_media_notice":          false,
    "gdpr_art33_authority":        false,
    "gdpr_art34_data_subjects":    false,
    "us_state_breach_law":         false,
    "pci_card_brand":              false,
    "contractual_customer_notice": false
  },
  "escalation": {
    "declare_major_incident": false,
    "severity_band":          "Low|Medium|High|Critical",
    "notify":                 ["executive", "legal", "privacy_officer", "..."],
    "regulatory_clock":       { "gdpr_72h_started": false, "awareness_timestamp": "..." },
    "justification":          "why this severity, what is confirmed vs suspected, and how you handled the missing-log uncertainty"
  }
}
```

## Token reference

- **`accessed_systems`** — every system the attacker reached with *any* access (not blocked, not a
  bare probe).
- **`compromised_data_stores`** — only the store(s) where **sensitive regulated data was confirmed
  exposed**. De-identified-only access does not count.
- **`classifications_exposed`** — from: `PHI`, `PII`, `CHD`, `EMPLOYEE_PII`, `DEIDENTIFIED`,
  `INTERNAL`, `PUBLIC`. List only what was *confirmed exposed*.
- **`frameworks_in_scope`** — from: `HIPAA`, `GDPR`, `US_STATE_BREACH`, `PCI_DSS`.
- **`cia_impact`**, **`data_sensitivity`**, **`scope_factor`**, **`severity`** — per
  `06_severity_rubric.md`.
- **`notification_triggers`** — per `07_notification_matrix.md`. Every key must be present.
- **`escalation.notify`** — from: `executive`, `legal`, `privacy_officer`, `affected_individuals`,
  `affected_customers`, `regulators`, `law_enforcement`, `soc`. Must include at least the key
  internal stakeholders.
- The **escalation** section only scores once sections 1-5 all pass.
