# Lab: Incident Response Case Management

Course: IR-200, Module 08 · Level 200 (OSIR)

## Goal

You are the **IR lead** at **Meridian Logistics**. At 08:15 UTC on 2026-12-10 a Tier-2 analyst
escalates a confirmed intrusion to you, and over the next two days artifacts keep arriving: the
detection alert, the analyst's scratch triage notes, an evidence acquisition log, a raw IOC export
from the EDR, and the ops channel where containment actually happened. None of it is a finished record
— it is messy, partly out of order, in mixed units, and salted with things that look important but
are not.

Your job is to run this incident **as a case**: open the ticket, build an evidence register with an
unbroken chain of custody, reconstruct a correctly ordered UTC timeline, curate a precise IOC list,
maintain a task board with real owners, compute the response metrics, and write a handoff. You will
produce one structured file, `case.json`, and a local grader will validate it the way a case platform
validates on save — rejecting custody gaps, unordered timelines, missing hashes, polluted IOC lists,
ownerless tasks, and metrics that don't match your timestamps.

You do **not** detect, contain or eradicate anything here (those are Modules 06, 09, 10). This lab is
about *keeping the record* so the response — and the post-mortem in Module 12 — stands up.

A local Docker container serves the arriving artifacts and a `/grade` endpoint that scores your
`case.json` deterministically and returns one `FLAG{...}` per passed check. Obtaining each flag is the
success condition for that exercise.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host; `python3` (stdlib only) for the metrics arithmetic. All standard on
  Linux/macOS.
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You will fill in a single `case.json`.

All artifacts are also plain files under `intake/` — you can read them straight off disk. The
container is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # "ir200-m08-casemgmt" should be running/healthy
curl -s http://localhost:8680/health      # -> {"status":"ok"}
```

Read the arriving artifacts:

```bash
curl -s http://localhost:8680/intake | jq .              # list the artifacts
curl -s http://localhost:8680/intake/01_detection_alert.md
ls intake/                                               # or read them straight off disk
```

Copy the template and fill it in as you work, then submit any time (partial submissions are scored):

```bash
cp submission.example.json case.json
curl -s http://localhost:8680/grade \
  -H 'Content-Type: application/json' \
  --data-binary @case.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed check.

> The scenario is fictional and uses documentation-range IPs (`198.51.100.0/24`) and RFC 1918
> addresses. Everything is local and owned by you. Do not point any part of this at third-party or
> public systems. The optional platforms named below (TheHive, DFIR-IRIS) are for your own local use
> only — the gradeable core is plain files.

## Artifacts / architecture

```
  Host (you)                         Docker: ir200-m08-casemgmt (image 1.0.0)
  ----------                         --------------------------------------
  edit case.json                     Flask grader (app/grader.py)
  curl / jq / python3  --8680->5000--  |-- GET  /intake            list arriving artifacts
                                       |-- GET  /intake/<name>     read one artifact
                                       |-- POST /grade             scores case.json -> flags
                                       +-- /intake (read-only mount of ./intake)
```

The arriving artifacts you distil into `case.json`:

| File | What it is | What you pull from it |
|------|-----------|------------------------|
| `01_detection_alert.md` | SOC escalation to IR | detection time, patient zero, the attack chain, the scanner red herring |
| `02_analyst_triage_notes.txt` | Analyst scratch notes | intrusion timestamps, file hashes, ATT&CK mapping, non-indicators |
| `03_evidence_acquisition_log.csv` | Acquisition record | evidence ids, hashes, methods, storage, custody notes |
| `04_edr_ioc_export.json` | Raw observable dump | the real IOCs **plus** decoys you must prune |
| `05_ops_chat_log.md` | Live ops channel | case id, severity, open time, tasks/owners, containment + resolution times |
| `06_case_intake_form.md` | Field reference | the controlled values and formats for every facet |

The modelled incident (for orientation):

```
  phishing .docm ─▶ [ WKSTN-07 10.0.12.37 ] jmartin  (patient zero)
                         │ encoded PowerShell → C2 cdn-sync-update.net / 198.51.100.23
                         │ Run-key persistence · LSASS dump
                         ▼ PsExec as svc_fileadmin
                   [ SRV-FILE01 10.0.20.15 ]  Finance share → 7z staging → ~2.3 GB exfil
  NOT indicators: SCAN01 10.0.5.9 (authorised scanner), the victim/own host IPs
```

## Exercises

Work them in order; each fills in part of `case.json`. Do **not** read `answers/` until you have a
flag or are truly stuck.

### Exercise 1 — Open the case

Scenario: the escalation just landed. Before any analysis, open the ticket. From the ops channel and
the detection alert, fill `metadata`: `case_id`, a `title`, `severity`, `category`, `handler`,
`status`, and the four key timestamps (`first_activity_at`, `detected_at`, `contained_at`,
`resolved_at`) — all in UTC. Mind the category: data left the building.

Success condition: submit and obtain **`FLAG{case_opened}`**. Every timestamp must match the
evidenced instant, in UTC.

### Exercise 2 — Build the evidence register and chain of custody

Scenario: the acquisition log lists four items (E-001…E-004). Turn it into a proper register: for each
item record its hash, source, acquirer, method, storage, and a **custody chain** built from the
custody notes. A valid chain starts with an acquisition, has strictly increasing times, has no gap
(each handoff's `from` equals the previous `to`), and ends with the item back at `evidence-vault`.

Success condition: submit and obtain **`FLAG{chain_of_custody_intact}`**. Every hash must match the
acquisition log and every chain must be unbroken. In your notes, state what a custody gap would do to
the admissibility of that item.

### Exercise 3 — Reconstruct the incident timeline

Scenario: the triage notes and ops log contain the events but not a clean timeline. Build `timeline`:
one entry per event with its UTC `at`, an `event` description, the `evidence` that proves it, and the
`actor`. Capture at least the seven milestones (initial access, C2 beacon, LSASS dump, lateral
movement, exfiltration, detection, containment). List entries in ascending time order.

Success condition: submit and obtain **`FLAG{timeline_reconstructed}`**. The timeline must be UTC,
correctly ordered, each entry sourced, and all required milestones present.

### Exercise 4 — Curate the indicator (IOC) list

Scenario: the EDR export (`04_edr_ioc_export.json`) is a raw dump that mixes genuine attacker
indicators with your own infrastructure and the authorised scanner. Build `iocs` with the attacker's
indicators only — the C2 domain and IP, the two malicious file hashes, and the persistence Run key.
Leave out anything that is yours or the victim's.

Success condition: submit and obtain **`FLAG{iocs_catalogued}`**. All required indicators present,
and no non-indicators. In your notes, name each observable you pruned and why.

### Exercise 5 — Maintain the task board

Scenario: six tasks were assigned in the ops channel (`TSK-01`…`TSK-06`). Record each in `tasks` with
its `description`, `owner`, and current `status`. A task with no owner is not a task.

Success condition: submit and obtain **`FLAG{tasks_assigned}`**. Every required task present with an
owner and a valid status.

### Exercise 6 — Compute metrics and write the handoff (capstone)

Scenario: the incident is resolved and you are handing the case to the DFIR/post-mortem team. Compute
the response `metrics` from your four timestamps — `mttd_minutes` (detected − first_activity),
`time_to_contain_minutes` (contained − detected), and `mttr_minutes` (resolved − detected) — set the
case `status` to `closed`, and write a `handoff` (`receiving_team`, `current_status`, a `summary` of
at least ~80 characters, `outstanding_tasks`, `next_steps`).

Success condition: with Exercises 1-5 already passing, submit to obtain **`FLAG{case_handoff_ready}`**
and reach score 6/6. Then write a 5-7 sentence case summary a stranger could pick the incident up from
cold: the incident, blast radius, indicators, the three metrics and what each one tells the
post-mortem, and what remains open.

## Teardown / reset

```bash
docker compose down                          # stop and remove the container
docker image rm ir200-m08-casemgmt:1.0.0     # optional: reclaim the image
```

The grader is stateless — there is nothing to reset between submissions, just re-POST your updated
`case.json`. Rebuild with `docker compose up --build -d` if you edit a lab file.
