# Threat Hunt Write-up

> Copy this file and fill every section. A good write-up lets another analyst re-run your hunt and
> reach your conclusion from the evidence alone. Keep it factual; mark anything you infer as
> **[reasoned]** and anything you proved from the telemetry as **[reproduced]**.

## 1. Metadata

- **Hunt title:**
- **Analyst / date / hunt window:**
- **Hunt type:** intelligence-driven | analytics-driven | situational/crown-jewels
- **Data sources available:** (e.g. `process_creation.log`, `network_conn.log`, `dns.log`)

## 2. Hypotheses

| # | Hypothesis (one testable sentence) | ATT&CK anchor | Data source + fields that would settle it |
|---|-------------------------------------|---------------|--------------------------------------------|
| H1 | | | |
| H2 | | | |

## 3. Queries run

For each query: the command / SIEM search, and one line on what you were looking for.

```
```

## 4. Findings (confirm / deny)

- **H1 →** confirmed / denied. Evidence:
- **H2 →** confirmed / denied. Evidence:
- **Benign look-alikes correctly excluded (and why):**

## 5. Scope

- **Patient zero (host / IP / user):**
- **Timeline (UTC):**

| Time | Host | Event (evidence) | ATT&CK tactic → technique |
|------|------|------------------|---------------------------|
| | | | |

## 6. ATT&CK → evidence → detection matrix

| Tactic | Technique (ID) | Data source / field | Evidence (log line) | Proposed detection | Pyramid level | Status |
|--------|----------------|---------------------|---------------------|--------------------|---------------|--------|
| | | | | | | [reproduced]/[reasoned] |

## 7. Operationalise

- **Durable detection proposed (aim high on the Pyramid of Pain):**
- **Mitigation(s) recommended:**
- **Data requirements** (fields without which this hunt is impossible):
- **Data gaps found during the hunt:**
- **Hand-offs:** to Incident Response? to detection engineering? to logging?

## 8. Outcome

- One-paragraph summary a manager can read: what you hunted, what you found, what happens next.
