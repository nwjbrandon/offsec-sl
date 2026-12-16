<!-- HUNT REPORT TEMPLATE — fill every field. Delete the italic guidance notes. -->

# Threat Hunt Report — <title>

| | |
|---|---|
| Hunt ID | `HUNT-YYYY-NNN` |
| Date | `YYYY-MM-DD` |
| Author | `<you>` |
| TLP | `TLP:____`  _(inherit the most restrictive marking of your inputs)_ |
| Status | `Draft / Final` |
| Related cases | `IR-____`, detection ticket(s), hunt-backlog item(s) |

## 1. Executive summary
_3-6 sentences for a non-analyst. Conclusion first. Are we compromised? What is
the risk? What do you need leadership to decide or approve? No ATT&CK IDs, no
query syntax. Self-contained and carries its own TLP label._

## 2. Hypothesis
_One falsifiable statement, and where it came from (CTI ref, incident, gap)._

## 3. Scope
_Hosts/subnets/users and time window examined. What was explicitly out of scope._

## 4. Data sources
| Source | Coverage | Retention | Known gap |
|--------|----------|-----------|-----------|
| | | | |

## 5. Methodology
_How you tested the hypothesis: the logic of the queries, the pivots, the
enrichment. Enough that a peer could reproduce it._

## 6. Findings
_One block per finding. Keep observation and inference separate._

### F<n> — <finding title>
- **ATT&CK:** `Txxxx[.yyy]` (name), ...
- **Affected assets:** <host / IP / user context>
- **Observed (evidence):** <quoted/trimmed telemetry + source + timestamp>
- **Inferred (meaning):** <what it means>
- **Confidence:** High / Moderate / Low / Inconclusive — _one-clause justification_
- **Severity:** High / Moderate / Low
- **Route:** IR (live) / Detection engineering / Backlog + telemetry ticket

## 7. ATT&CK coverage
_Techniques hunted and their outcome. Mirror this in the Navigator layer._

| Technique ID | Name | Outcome (found / hunted-not-found / data-gap) | Note |
|--------------|------|-----------------------------------------------|------|
| | | | |

## 8. Recommendations
_Prioritized, actionable, each addressed to a named owner._
1.
2.

## 9. Appendix
_Raw queries, full IOC list, evidence excerpts, data-gap register._
- IOCs:
- Data-gap register:
