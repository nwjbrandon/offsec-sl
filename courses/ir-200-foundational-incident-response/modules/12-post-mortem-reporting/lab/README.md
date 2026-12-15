# Lab: Post-Mortem Reporting

Course: IR-200, Module 12 · Level 200 (OSIR) · **Capstone lab**

## Goal

You are the **IR lead** at **Calder Shipping Co.** Incident **IR-2026-0455** — the compromise of the
public ParcelTrack portal host **WEB01** — has been fully handled: it was detected (M06), evidenced
(M07-08), contained (M09), **eradicated and recovered** (M10), and impact-assessed (M11). WEB01 was
rebuilt, patched to ParcelTrack 2.3.4, had every secret rotated, and was restored to production on
2026-12-16. A 14-day recurrence watch window is open.

Your job now is the **post-incident (lessons-learned) phase**: write the **post-mortem report** and its
**prioritised remediation plan**. From the closed case's artifacts you will produce one structured file,
`postmortem.json`, containing: an executive summary, a reconstructed timeline, a **5-whys** root-cause
analysis (symptom vs. cause), quantified impact and metrics, a **blameless** "what worked / what didn't"
retrospective, a remediation plan in which every action has an **owner** and maps to the incident
(including **detection improvements**), lessons learned, and a distribution list.

A local grader plays the **reviewer** who signs the report off before it is circulated: it will not
approve until the report is complete, the timeline is accurate and ordered, the root-cause chain is
correct, the metrics are right, the remediation plan is owned and actionable, and the retrospective is
blameless. It returns one `FLAG{...}` per passed check; obtaining each flag is that exercise's success
condition.

You do **not** detect, contain or eradicate anything here (that was Modules 06-11) — you write the record
that turns this one incident into lasting improvement.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host; `python3` (stdlib only) is handy for the date arithmetic. All standard on
  Linux/macOS.
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You will fill in a single `postmortem.json`.

All artifacts are also plain files under `intake/` — you can read them straight off disk. The container
is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # "ir200-m12-postmortem" should be running/healthy
curl -s http://localhost:8691/health      # -> {"status":"ok"}
```

Read the closed incident's artifacts:

```bash
curl -s http://localhost:8691/intake | jq .                  # list the artifacts
curl -s http://localhost:8691/intake/01_incident_timeline.csv # read one
ls intake/                                                   # or read them straight off disk
```

Copy the template and fill it in as you work, then submit any time (partial submissions are scored):

```bash
cp submission.example.json postmortem.json
curl -s http://localhost:8691/grade \
  -H 'Content-Type: application/json' \
  --data-binary @postmortem.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed check.
Use the controlled vocabulary in `intake/08_postmortem_catalog.md`.

> The scenario is fictional. The C2 address `203.0.113.66` is documentation-range (TEST-NET-3) and
> internal addresses are RFC 1918. Everything is local and owned by you. Do not point any part of this at
> third-party or public systems.

## Architecture

```
  Host (you)                         Docker: ir200-m12-postmortem (image 1.0.0)
  ----------                         -----------------------------------------
  edit postmortem.json               Flask grader (app/grader.py)
  curl / jq            --8691->5000--  |-- GET  /intake            list the closed-incident artifacts
                                       |-- GET  /intake/<name>     read one artifact
                                       |-- POST /grade             scores postmortem.json -> flags
                                       +-- /intake (read-only mount of ./intake)
```

The closed-incident artifacts you write the report from:

| File | What it is | What you pull from it |
|------|-----------|------------------------|
| `00_case_closure_brief.md` | Lifecycle summary of IR-2026-0455 | the whole story; metadata; your tasks |
| `01_incident_timeline.csv` | Evidence-sourced event log | the timeline (oldest-first, milestones) |
| `02_root_cause_evidence.md` | Version/advisory/log evidence | the 5-whys chain and the root cause |
| `03_eradication_record.md` | What M10 actually did | timeline events; what worked; remediation |
| `04_impact_and_scope.md` | M11 impact assessment | the impact section (C/I/A + business) |
| `05_metrics_inputs.md` | Marker timestamps + definitions | dwell time, MTTC, time to recover |
| `06_response_log.md` | Blameless-retro notes | "what worked", "what didn't", lessons |
| `07_report_template.md` | The report structure + writing guidance | how to shape each section |
| `08_postmortem_catalog.md` | Controlled vocabulary | exact field values for the submission |
| `09_artifact_iocs.csv` | IOCs + artifact hashes | detection-improvement remediation items |

The incident, for orientation (the detail is in the artifacts):

```
  CVE-2026-48155 (unauth file upload, ParcelTrack 2.3.1, unpatched)   <-- ROOT CAUSE
      │ POST /upload.php -> thumb.php web shell -> RCE -> root
      ▼ eight redundant footholds, 10-min C2 beacon to 203.0.113.66
   detected after ~77 h dwell · contained in 25 min · rebuilt + patched + rotated · restored 2026-12-16
```

## Exercises

Work them in order; each fills in part of `postmortem.json`. Do **not** read `answers/` until you have a
flag or are truly stuck.

### Exercise 1 — Draft the report skeleton and executive summary

Scenario: leadership will read the executive summary and little else, so it must stand alone. Fill
`metadata` (the case is **IR-2026-0455**) and all the top-level report sections, and write an
`executive_summary` of at least ~200 characters that names the affected host (**WEB01**), what was
exploited (**ParcelTrack** / the upload flaw / **CVE-2026-48155**), the impact, and the current status.
Use `00_case_closure_brief.md` and `07_report_template.md`.

Success condition: submit and obtain **`FLAG{report_structure_complete}`** — every section present and a
substantive, grounded executive summary. In your notes, say why the summary must be jargon-free and
self-contained.

### Exercise 2 — Reconstruct the timeline

Scenario: a timeline that is out of order or missing a milestone cannot support metrics or an audit. From
`01_incident_timeline.csv`, fill `timeline` with at least **6** events, oldest-first, each with an
ISO-8601 `time` and an `event`. It **must** include the three load-bearing milestones: initial access
`2026-12-11T03:14:02Z`, detection `2026-12-14T08:40:00Z`, and containment `2026-12-14T09:05:00Z`.

Success condition: submit and obtain **`FLAG{timeline_reconstructed}`** — ≥6 events, in chronological
order, with the three milestones present.

### Exercise 3 — Root-cause analysis (5-whys)

Scenario: if the report records the symptom as the cause, the remediation fixes the wrong thing. From
`02_root_cause_evidence.md`, fill `root_cause_analysis` with the `symptom` (the web shell / the beacon),
a `whys` chain of at least **4** steps, and the `root_cause`. The root cause must name the
**unauthenticated file-upload** flaw **and** tie it to the **unpatched version** (CVE-2026-48155 /
ParcelTrack 2.3.1 → 2.3.4) — the symptom and the cause are different fields.

Success condition: submit and obtain **`FLAG{root_cause_chain_correct}`**. In your notes, explain why the
chain bottoms out at an organisational gap, not just "the box was vulnerable".

### Exercise 4 — Quantify impact and metrics

Scenario: "we responded quickly" is an opinion; "contained in 25 minutes" is a metric. From
`05_metrics_inputs.md`, fill `metrics` with `dwell_time_hours` (first activity → detection) and
`time_to_contain_minutes` (detection → containment); add the others for completeness. From
`04_impact_and_scope.md`, fill `impact` covering at least two of confidentiality / integrity /
availability with concrete detail.

Success condition: submit and obtain **`FLAG{impact_quantified}`** — correct dwell time (~77 h) and
containment time (25 min), and an impact section covering ≥2 dimensions. In your notes, state what the
77-hour-dwell / 25-minute-containment contrast tells you about where to invest.

### Exercise 5 — Build the prioritised remediation plan

Scenario: findings without owned actions change nothing. Fill `remediation_plan` with at least **4**
actions, each having `action`, `owner` (a role), `priority`, `category`, and `addresses` (the finding it
fixes). The plan **must** include at least one `root_cause` action that patches/upgrades ParcelTrack (to
2.3.4) or removes the upload vector, at least one `detection` action (build detections from the IOCs in
`09_artifact_iocs.csv`), and at least one `prevention`/`process`/`hardening` action. Use the vocabulary in
`08_postmortem_catalog.md`.

Success condition: submit and obtain **`FLAG{remediation_actionable}`**. In your notes, map each action to
the exact finding it closes.

### Exercise 6 — Blameless retro, lessons and distribution (capstone)

Scenario: with Exercises 1-5 passing, finish the report. From `06_response_log.md`, fill `what_worked`
(≥2) and `what_didnt` (≥2), rewriting every gap as a **process/system** issue — the review rejects any
individual-blaming language. Fill `lessons_learned` (≥2) and a `distribution` list (≥2 audiences) that
reaches **both** a leadership audience and a technical audience.

Success condition: submit to obtain **`FLAG{postmortem_complete}`** and reach score 6/6. Then write a
5-7 sentence summary a CISO could read cold: what happened to WEB01, the root cause, the impact and
metrics, the top three remediation actions with their owners, and who receives the report.

## Teardown / reset

```bash
docker compose down                             # stop and remove the container
docker image rm ir200-m12-postmortem:1.0.0      # optional: reclaim the image
```

The grader is stateless — there is nothing to reset between submissions, just re-POST your updated
`postmortem.json`. Rebuild with `docker compose up --build -d` if you edit a lab file.
