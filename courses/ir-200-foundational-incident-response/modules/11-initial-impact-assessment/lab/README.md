# Lab: Initial Impact Assessment

Course: IR-200, Module 11 · Level 200 (OSIR)

## Goal

You are the on-call **IR analyst at Lumina Diagnostics, Inc.**, a telehealth diagnostics SaaS with
patients in 11 US states and in the EU. An intrusion (case **LD-2026-0098**) has been detected and
the compromised host is already contained. Now the organisation needs the one thing that drives
everything next: an **initial impact assessment**. Executives want a severity; legal wants to know
which notification clocks have started; the privacy officer needs to know whether the GDPR 72-hour
window is running.

You will produce a single file, `impact_assessment.json`, from mixed and **incomplete** telemetry:
an intake brief, a detection timeline, asset and data inventories, access evidence, data-flow notes,
a severity rubric and a notification matrix. A local grader validates your assessment the way an
incident commander plus the privacy/legal team would: it rejects an assessment that over- or
under-scopes the affected systems and data, misclassifies the exposure, mis-rates CIA, computes the
wrong severity band, triggers the wrong set of obligations, or escalates with no recorded rationale.
Each passed check returns one `FLAG{...}`.

The hard part is **judgement under uncertainty** — telling *accessed* from *exposed*, *regulated*
from *de-identified*, *blocked* from *compromised*, and *confirmed* from *suspected* — not syntax.
You do not contain, eradicate or run commands against live hosts; the deliverable is a correct,
defensible **assessment**.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and (optionally) `jq` on the host. All standard on Linux/macOS.
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You will fill in a single `impact_assessment.json`.

All telemetry is also plain files under `telemetry/` — you can read them straight off disk. The
container is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # "ir200-m11-impact" should be running/healthy
curl -s http://localhost:8691/health      # -> {"status":"ok"}
```

Read the incident telemetry:

```bash
curl -s http://localhost:8691/telemetry | jq .          # list the artifacts
curl -s http://localhost:8691/telemetry/00_incident_brief.md
ls telemetry/                                           # or read them straight off disk
```

Copy the template and fill it in as you work, then submit any time (partial submissions are scored):

```bash
cp submission.example.json impact_assessment.json
curl -s http://localhost:8691/grade \
  -H 'Content-Type: application/json' \
  --data-binary @impact_assessment.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed
check. Read `telemetry/08_submission_schema.md` for the exact field schema and token values,
`telemetry/06_severity_rubric.md` for the scoring model, and `telemetry/07_notification_matrix.md`
for the obligation rules.

> The scenario, organisation and people are fictional. External addresses are documentation-range
> (`203.0.113.0/24`, RFC 5737) and internal addresses are RFC 1918. Everything is local and owned
> by you. Do not point any part of this at third-party or public systems, and do not file any real
> breach notification based on this exercise.

## Telemetry / architecture

```
  Host (you)                         Docker: ir200-m11-impact (image 1.0.0)
  ----------                         ----------------------------------------------
  edit impact_assessment.json        Flask grader (app/grader.py)
  curl / jq           --8691->5000--   |-- GET  /telemetry          list telemetry artifacts
                                        |-- GET  /telemetry/<name>   read one artifact
                                        |-- POST /grade              validate assessment -> flags

  telemetry/ (mounted read-only):
    00_incident_brief.md       the intake brief: context, constraints, the known log gap
    01_detection_timeline.csv  alerts with dispositions (incl. noise + a false positive)
    02_asset_inventory.csv     hosts, segments, criticality, which are data stores
    03_data_inventory.csv      per-store classification, frameworks, record + EU counts
    04_access_evidence.csv     what the attacker reached: success / blocked / probe / exfil bytes
    05_data_flow_notes.md      what each store REALLY holds (PHI vs de-identified vs tokenized CHD)
    06_severity_rubric.md      the CIA + sensitivity + scope scoring model and bands
    07_notification_matrix.md  the regulatory/contractual trigger rules
    08_submission_schema.md    the exact impact_assessment.json schema + token values
```

## Exercises

Work the exercises in order; each corresponds to one grader check and one flag. Do **not** read
`answers/` until you have your six flags (or are truly stuck).

### Exercise 1 — Scope the incident (`FLAG{scope_assessed}`)

Using the detection timeline, access evidence, asset inventory and data-flow notes, decide which
systems were **accessed**, which data store had **sensitive data confirmed exposed**, and the
**record** and **EU-subject** counts. Fill in `scope`.

- **Success condition:** the grader's `scope` check passes.
- Watch for: a database whose connection was **blocked**, a server that was only **probed**, a
  store whose data is **de-identified**, and a **false-positive** detection — none of those are an
  accessed-and-exposed data store. Corroborate the record count against the exfil evidence.

### Exercise 2 — Classify the exposed data (`FLAG{data_classified}`)

From the data inventory and data-flow notes, list the data **classifications** that were confirmed
exposed and the **regulatory frameworks** that brings into scope (`data_exposure`).

- **Success condition:** the `data_exposure` check passes.
- Watch for: do **not** include classes from stores that were never accessed or whose data is
  de-identified. Decide carefully whether cardholder-data rules are in scope.

### Exercise 3 — Rate the CIA impact (`FLAG{cia_rated}`)

Rate `cia_impact` (confidentiality, integrity, availability), each 0-4, against the evidence and the
rubric.

- **Success condition:** the `cia_impact` check passes.
- Watch for: what the evidence actually supports for each dimension — and what the **missing-log
  window** means for the integrity rating (hint: it keeps integrity off zero without justifying a
  high rating).

### Exercise 4 — Score the severity (`FLAG{severity_scored}`)

Set `data_sensitivity` and `scope_factor`, then compute `severity.score` and `severity.band` with
the rubric's formula.

- **Success condition:** the `severity` check passes (sensitivity and scope correct, score within
  tolerance, band exactly right).
- Watch for: the formula uses `max(C, I, A)`, not the average — a single severe dimension drives the
  band.

### Exercise 5 — Determine the notification triggers (`FLAG{obligations_identified}`)

Set each boolean in `notification_triggers` per the notification matrix, based on the **confirmed**
exposure.

- **Success condition:** the `notifications` check passes (every trigger correct).
- Watch for: one obligation should be **false** because the data it protects was never accessed.
  Firing it anyway is over-triggering; missing a real one is under-reporting.

### Exercise 6 — Drive the escalation (`FLAG{impact_assessment_complete}`)

This capstone unlocks only after Exercises 1-5 pass. Complete the `escalation` record: declare the
major incident, set the band, list who to notify, start the GDPR 72-hour clock from the awareness
timestamp, and write a `justification` that names the severity driver, the confirmed-vs-suspected
scope, and how you handled the missing-log uncertainty.

- **Success condition:** the `assessment` check passes and `score` is `6/6`.

## Teardown

```bash
docker compose down -v
docker image rm ir200-m11-impact:1.0.0 2>/dev/null || true
rm -f impact_assessment.json
```

This removes the container, the image, and your working assessment. Nothing was installed on the
host and no changes were made outside this directory.
