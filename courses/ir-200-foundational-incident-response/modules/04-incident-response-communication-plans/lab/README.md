# Lab: Incident Response Communication Plans

Course: IR-200 · Module 04

## Goal

Build the **communication plan** for the Meridian Pay ransomware-with-data-exfiltration incident
(**MERIDIAN-IR-2026-0419**). You are the incident manager, not the forensic analyst: you decide
*who gets told what, when, by whom, and through which channel* — and you separate good external
communications from bad. You will not remediate the intrusion.

You produce six deliverables: a stakeholder communication matrix, an internal escalation timeline,
a regulatory notification-clock register, an external audience scoping decision, a good-vs-bad
review of candidate statements, and the final communication-plan activation.

A local grader serves the scenario artifacts and validates your `submission.json`, returning one
flag per passed check (6 total). Everything runs offline on your own machine.

## Requirements

- Docker + Docker Compose plugin.
- `curl` and (recommended) `jq`.
- ~150 MB disk for the pinned `python:3.12-slim-bookworm` base image. No internet needed after the
  first build.
- The content in `../content.md`, plus the CSIRT roles and escalation authority from Module 02 and
  the lifecycle phases from Module 03.

## Setup

```bash
cd lab
docker compose up -d --build
# wait for healthy, then confirm the grader is up:
curl -s localhost:8640/            # prints the route list
```

The scenario artifacts are also on disk under `lab/data/` (mounted read-only into the container),
so you can read them with `cat`/`jq` or over HTTP — your choice.

### Network / data-flow diagram

```
  you (host)  --curl/jq-->  localhost:8640  ->  ir200-m04-comms (Flask grader)
                                                    |
                                                    +-- reads ./data (read-only):
                                                        incident_brief.md, stakeholders.csv,
                                                        escalation_policy.json, regulators.json,
                                                        audiences.json, drafts.json,
                                                        templates/holding_statement_template.md
  POST submission.json  ->  /grade  ->  score + per-check flags
```

### Artifacts available

| Endpoint | On disk | Holds |
|----------|---------|-------|
| `/brief` | `data/incident_brief.md` | The incident brief and the org's regulatory footprint |
| `/stakeholders` | `data/stakeholders.csv` | 10 stakeholders to classify and assign owners |
| `/escalation` | `data/escalation_policy.json` | Severity rubric + internal notification SLAs |
| `/regulators` | `data/regulators.json` | 5 regimes to evaluate + valid deadline tokens |
| `/audiences` | `data/audiences.json` | 5 external audiences to scope |
| `/drafts` | `data/drafts.json` | 7 candidate statements to judge good/bad |
| `/template` | `data/templates/holding_statement_template.md` | Holding-statement template |

### Working file

```bash
cp submission.example.json submission.json   # fill this in as you go
# submit any time to see which checks pass:
curl -s -X POST localhost:8640/grade -H 'content-type: application/json' \
     --data-binary @submission.json | jq .
```

The capstone (check 6) stays locked until checks 1-5 pass, so build it up in order.

## Exercises

Read `/brief`, `/stakeholders` and `/escalation` before you start. Each exercise has a measurable
success condition: the named check passes and returns its flag.

### Exercise 1 — Stakeholder communication matrix (check `stakeholder_matrix`)

Read `/stakeholders`. In `stakeholder_matrix`, for each of the ten stakeholders set `category`
(`internal` | `external`) and `owner` — the single role responsible for that line of communication
(`incident_manager` | `ciso` | `legal_counsel` | `comms_lead` | `executive_sponsor`). Exactly one
owner per line.

**Success:** `stakeholder_matrix` passes → `FLAG{stakeholders_mapped}`.

### Exercise 2 — Internal escalation timeline (check `escalation`)

Read `/escalation`. Classify the incident's `severity` from the rubric, then read off the matching
SLAs: `notify_executives_within_minutes`, `notify_legal_within_minutes`, and
`board_notification_required` (true/false). These are internal targets, not legal deadlines.

**Success:** `escalation` passes → `FLAG{escalation_path_set}`.

### Exercise 3 — Regulatory notification clocks (check `regulatory`)

Read `/regulators` and the org footprint in `/brief`. For each of the five regimes
(`gdpr`, `sec_8k`, `pci_dss`, `state_breach`, `hipaa`) set `required` (true/false) and `deadline`
(one of the valid deadline tokens). One regime does **not** apply here — decide which, and mark it
accordingly.

**Success:** `regulatory` passes → `FLAG{notification_clocks_identified}`.

### Exercise 4 — Scope the external notifications (check `notification_matrix`)

Read `/audiences`. For each of the five audiences set `notify` (true/false) and
`legal_approval_required` (true/false). Watch both failure modes: failing to notify a party you
owe, and over-notifying people who were never affected.

**Success:** `notification_matrix` passes → `FLAG{audiences_scoped}`.

### Exercise 5 — Good vs bad communications (check `draft_review`)

Read `/drafts`. In `draft_review.verdicts`, mark each of the seven candidate statements
`acceptable` or `not_acceptable` against the good/bad-comms principles (no speculation, no
premature all-clear, no blame, no absolute guarantees, one voice, factual/actionable). Then set
`approved_holding_statement` to the single draft that is a correct Day-0 holding statement.

**Success:** `draft_review` passes → `FLAG{good_from_bad_comms}`.

### Exercise 6 — Activate the communication plan (capstone, check `activation`)

With checks 1-5 passing, complete `activation`: set `activate` true, name the `single_spokesperson`,
set the `external_approval_chain` (`none` | `incident_manager` | `legal_counsel` | `legal_and_exec`),
record the `tightest_statutory_deadline_hours` (the tightest fixed-hour legal clock across the
regimes that apply), and set `holding_statement` to the approved Day-0 statement from Exercise 5.

**Success:** `activation` passes → `FLAG{comms_plan_activated}` and `score` is 6/6.

## Teardown

```bash
docker compose down            # stop and remove the container
docker rmi ir200-m04-comms:1.0.0   # optional: remove the image
rm -f submission.json          # optional: discard your answers
```

Nothing is written outside this folder and no host services are modified; the `data/` mount is
read-only.
