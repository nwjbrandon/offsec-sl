# Incident timeline — INC-2026-0314-01 ("the DC01 intrusion")

Fictional timeline for Lab Exercise 4 (metrics). These events describe **one** intrusion that several
of the alerts in `alerts.json` belong to. Use these timestamps to compute the SOC metrics. All times
are the same day, 24h clock, SOC local time. Minutes only — no dates needed for the maths.

| # | Time | Event | Role in the metric maths |
|---|------|-------|---------------------------|
| 1 | 01:12 | `jdoe` clicks the phishing link (A03); payload executes on FIN-WS07. **First malicious activity.** | `compromise_time` |
| 2 | 01:29 | Attacker establishes a foothold and begins internal reconnaissance (not yet alerted). | — |
| 3 | 02:03 | Attacker moves to DC01 and begins credential dumping. | — |
| 4 | 02:07 | EDR rule fires: alert **A01** is generated and enters the queue. **Detection.** | `alert_fired_time` / `detection_time` |
| 5 | 02:19 | Tier 1 analyst picks up A01 from the queue and begins triage. | `ack_time` |
| 6 | 02:46 | Tier 2 confirms true positive, declares the incident, escalates to IR and the SOC manager. | — |
| 7 | 03:10 | DC01 isolated and `svc_admin` / `jdoe` accounts disabled. **Containment (bleeding stopped).** | `containment_time` |
| 8 | 05:30 | Eradication complete and systems restored to service. **Resolved.** | `resolve_time` |

## Definitions to apply (from content.md, Walkthrough 4)

```
MTTD                = detection_time   - compromise_time        (detection_time = when the alert FIRED)
time to acknowledge = ack_time         - alert_fired_time
MTTR (respond)      = containment_time - detection_time
dwell time          = containment_time - compromise_time
```

Report each in **whole minutes**. (You will also compute the queue's false-positive rate in
Exercise 4 — that one uses `alerts.json`, not this timeline.)
