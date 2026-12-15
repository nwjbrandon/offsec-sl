# Metrics inputs — IR-2026-0455

Compute the response metrics from these timestamps (all UTC). The grader checks **dwell time** and
**time to contain**; compute the others for the report.

| Marker | Timestamp (UTC) |
|--------|-----------------|
| First malicious activity (initial access) | 2026-12-11T03:14:02Z |
| C2 beaconing begins | 2026-12-11T03:50:00Z |
| Detection (case opened) | 2026-12-14T08:40:00Z |
| Containment complete (quarantine VLAN) | 2026-12-14T09:05:00Z |
| Evidence acquired | 2026-12-14T09:30:00Z |
| Eradication (rebuild) complete | 2026-12-15T10:00:00Z |
| Restored to production | 2026-12-16T09:00:00Z |

## Metric definitions

- **Dwell time (a.k.a. time to detect):** first malicious activity → detection.
  `2026-12-11T03:14` → `2026-12-14T08:40`.
  = 3 days + 5 h 26 min = **~77.4 hours** (3 × 24 h = 72 h, plus 5 h 26 min ≈ 5.43 h).
- **Time to contain (MTTC):** detection → containment.
  `08:40` → `09:05` = **25 minutes**.
- **Time to recover:** detection → restored to production.
  `2026-12-14T08:40` → `2026-12-16T09:00` ≈ **48.3 hours** (report this; not graded for tolerance).
- **Time to eradicate:** containment → rebuild complete ≈ `2026-12-14T09:05` → `2026-12-15T10:00`
  ≈ 24.9 hours.

Enter these in `postmortem.json` under `metrics`:
```json
"metrics": {
  "dwell_time_hours": 77.4,
  "time_to_detect_hours": 77.4,
  "time_to_contain_minutes": 25,
  "time_to_recover_hours": 48.3
}
```

> Why metrics belong in a post-mortem: dwell time and MTTC are how you show, incident over incident,
> whether detection and response are getting faster. A 77-hour dwell with a 25-minute containment says
> plainly that the response was fast once the problem was *seen* — the weakness was in **detection
> speed**, which points the remediation plan at detection coverage rather than at the responders.
