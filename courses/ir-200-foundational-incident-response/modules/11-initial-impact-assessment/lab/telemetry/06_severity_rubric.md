# Severity rubric (Lumina Diagnostics IR standard)

Rate the incident on three impact dimensions and two scope/sensitivity factors, then compute the
severity score and band. Every value is a small integer so the result is deterministic.

## Impact dimensions — rate each 0-4

Rate the **actual, evidence-supported** impact (not the worst imaginable case).

| Score | Label | Confidentiality (C) | Integrity (I) | Availability (A) |
|-------|-------|---------------------|---------------|------------------|
| 0 | None | no data exposed | no data/system altered | no disruption |
| 1 | Low | minor / non-sensitive exposure | isolated, low-value change, or none proven | brief / minor degradation |
| 2 | Moderate | limited sensitive exposure | some data altered | partial outage of one service |
| 3 | High | large sensitive exposure | widespread alteration | major outage |
| 4 | Severe | large-volume regulated/special-category exposure | integrity of critical data destroyed | critical services down org-wide |

Notes:
- For **integrity**, read-only access with no evidence of modification is **Low (1)**, not None —
  unless you can positively prove no write occurred. A gap in the audit record keeps the floor at
  Low; it does not justify rating integrity High without evidence of actual tampering.
- Rate **availability** on observed disruption. If services stayed up, it is None/Low.

## Scope and sensitivity factors — rate each 0-4

**Data sensitivity (S)** — the single highest classification *actually exposed*:

| Score | Highest class exposed |
|-------|-----------------------|
| 0 | none / public / properly de-identified |
| 1 | internal, non-personal |
| 2 | ordinary personal data (PII) |
| 3 | regulated personal data (financial, account) |
| 4 | special-category data (health/PHI, biometric) or cardholder PAN |

**Scope factor (N)** — number of affected individuals/records:

| Score | Affected count |
|-------|----------------|
| 0 | 0 |
| 1 | 1 - 99 |
| 2 | 100 - 999 |
| 3 | 1,000 - 9,999 |
| 4 | 10,000 or more |

## Severity score and band

```
severity_score = 2 * max(C, I, A)  +  1.5 * S  +  1.5 * N      (max = 20)
```

Using `max(C, I, A)` means a severe breach of **one** dimension drives severity even when the
other two are low — a large confidentiality breach with no outage is still severe.

| Score | Band | Priority |
|-------|------|----------|
| 0 - 5 | Low | Sev-4 |
| 6 - 10 | Medium | Sev-3 |
| 11 - 15 | High | Sev-2 |
| 16 - 20 | Critical | Sev-1 |

Submit `data_sensitivity` (S), `scope_factor` (N), `cia_impact` (C/I/A), and the resulting
`severity.score` and `severity.band`. The grader accepts the score within +/-2 but the band must
be correct.
