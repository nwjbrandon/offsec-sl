# Grading rubric — hunt report + ATT&CK coverage

Self-assess (or peer-assess) against this. The success condition for the lab is a
report that scores **"meets"** on every required row. This mirrors how a hunt
lead reviews a junior analyst's write-up.

Legend: **Meets** = required bar · **Exceeds** = above bar · **Below** = rework.

| # | Criterion | Below | Meets | Exceeds |
|---|-----------|-------|-------|---------|
| R1 | **Template completeness** | Any required field blank | All 9 sections filled | Appendix has IOCs + data-gap register + reusable queries |
| R2 | **Executive summary** | Missing, or full of jargon/IDs | 3-6 sentences, conclusion first, states the decision ask, carries TLP | Plus quantifies risk and names the business owner to notify |
| R3 | **Hypothesis & scope** | Vague / not falsifiable / unscoped | Single testable statement, sourced to the tip, hosts + time window bounded | States what was out of scope and why |
| R4 | **Evidence vs inference** | States inference as observation | Each finding quotes the telemetry, then infers separately | Links each inference to the specific source + timestamp |
| R5 | **ATT&CK mapping** | Wrong tactic, or missing IDs | Correct technique IDs on each finding (see key) | Correct sub-technique granularity throughout |
| R6 | **Confidence calibration** | Everything "high", or 0/100% | Uses the defined scale with a one-clause justification each | Correctly flags the inconclusive/data-gap item instead of forcing a finding |
| R7 | **TLP handling** | Up-shares, or unmarked | Report marked `TLP:AMBER` (inherited); not posted publicly | Marks the exec summary separately for safe reuse |
| R8 | **Coverage layer** | Missing, or scores don't match findings | Each hunted technique scored per convention; matches report §7 | Includes hunted-not-found and data-gap tiles, not only the hits |
| R9 | **Hand-off / routing** | No owner or route on findings | Each finding routed (IR / DE / backlog) with a named action | DE items include candidate detection logic + known FP source |
| R10 | **False-positive discipline** | Reports the benign updater as a finding | Correctly excludes FIN-WS-02 and says why | Records it as a tuning note for detection engineering |

## Required ATT&CK IDs (mapping key)

A correct report maps the observed behaviors to at least these:

- **T1053.005** — Scheduled Task (the `schtasks /create` persistence)
- **T1218.010** — Regsvr32 (the signed-binary proxy execution / remote scriptlet)
- **T1071.004** — Application Layer Protocol: DNS (the C2 beacon) — accept also
  **T1572** (Protocol Tunneling) as a reasonable secondary mapping
- **T1003.001** — LSASS Memory (the process-access to `lsass.exe`) — this is the
  one that should be **Moderate** confidence (single signal, no dump artifact)
- **T1078** — Valid Accounts, optional, for `svc_backup` misuse

Mapping the LOLBin to intent (e.g. labeling it "T1486 Data Encrypted for Impact")
is a **Below** on R5: the ransomware stage was not observed, only predicted by the
tip. Map observed behavior, not the tip's prediction.
