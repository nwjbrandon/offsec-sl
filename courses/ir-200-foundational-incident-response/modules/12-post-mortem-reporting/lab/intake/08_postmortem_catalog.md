# Post-mortem catalog — controlled vocabulary and submission reference

Fill in `postmortem.json` using the field values below. The grader normalises case and surrounding
whitespace but otherwise expects these shapes.

## Metadata

`"metadata": { "incident_id": "IR-2026-0455", "classification": "...", "author": "...", "date": "...", "status": "..." }`
The `incident_id` must be **IR-2026-0455**.

## Timeline

A list, **oldest-first**, of `{ "time": "<ISO-8601>", "event": "...", "phase": "..." }`.
- At least **6** events.
- Must include the three milestones: initial access `2026-12-11T03:14:02Z`, detection
  `2026-12-14T08:40:00Z`, containment `2026-12-14T09:05:00Z`.
- Timestamps must parse as ISO-8601 (trailing `Z` is fine) and be in chronological order.

## Root-cause analysis (5-whys)

```json
"root_cause_analysis": {
  "method": "5-whys",
  "symptom": "<the observed symptom — the web shell / the C2 beacon>",
  "whys": [ { "q": "Why ...?", "a": "..." }, ... ],   // >= 4 steps
  "root_cause": "<the unauthenticated upload flaw tied to the unpatched version>"
}
```
- `symptom` must name a symptom (web shell / thumb.php / beacon / C2).
- `root_cause` must name the **upload** vulnerability AND tie it to the version/patch
  (CVE-2026-48155 / ParcelTrack 2.3.1 / fixed in 2.3.4 / unpatched).
- The `whys` chain should start at the symptom and bottom out at the root cause.

## Metrics

`dwell_time_hours` (~77.4), `time_to_contain_minutes` (25), plus `time_to_detect_hours` and
`time_to_recover_hours` for the report. See `05_metrics_inputs.md`.

## Remediation plan

A list of at least **4** actions. Each:
```json
{ "id": "R1", "action": "...", "owner": "<role>", "priority": "<priority>",
  "category": "<category>", "addresses": "<which finding/gap>", "due": "<target date>" }
```

### `priority` values
`P1` · `P2` · `P3` (or `critical` · `high` · `medium` · `low`).

### `category` values
| category | use for |
|----------|---------|
| `root_cause` | fixing the cause (patch/upgrade ParcelTrack to 2.3.4, remove the upload vector) |
| `detection` | new/improved detections (beaconing, file-integrity on the web root, IOC alerts) |
| `prevention` | stop the class of problem (patch SLA for DMZ apps, WAF, upload hardening) |
| `process` | process/governance (inventory DMZ apps, golden images, backup verification) |
| `hardening` | host/config hardening (least privilege, egress filtering) |
| `recovery` | recovery/resilience improvements (pre-built images, tested restores) |

The plan **must** include at least one `root_cause` action (patch/upgrade/remove the upload vector),
at least one `detection` action, and at least one `prevention`/`process`/`hardening` action. Every
action needs a non-empty **owner** (a role, e.g. "App Owner", "SOC Lead", "Platform Team").

## What worked / What didn't / Lessons / Distribution

- `"what_worked"`: list of strings (>= 2).
- `"what_didnt"`: list of strings (>= 2). **Blameless** — process/system gaps, not individuals. The
  grader rejects blaming language (blame, fault, negligent, incompetent, fired, careless, ...).
- `"lessons_learned"`: list of strings (>= 2).
- `"distribution"`: list of `{ "audience": "...", "format": "..." }` (or strings), >= 2 audiences,
  reaching **both** a leadership audience (exec / leadership / management / board / CISO) **and** a
  technical audience (SOC / IR team / engineers / security team).

See `submission.example.json` for the full skeleton.
