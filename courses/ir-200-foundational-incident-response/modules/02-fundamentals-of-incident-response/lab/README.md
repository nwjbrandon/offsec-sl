# Lab: Fundamentals of Incident Response

Course: IR-200 · Module 02

## Goal

Work the Vega Dynamics business-email-compromise incident (**VEGA-IR-2026-0147**) from the
organisational side: crosswalk the three mainstream IR frameworks, phase-map and assign owners
to the responder actions, pick the right team and staffing model, locate decision authority at
each escalation point, and produce the IR-team activation decision. This lab is about
*methodology and ownership*, not remediation — you will not patch or disable anything.

A local grader serves the scenario artifacts and validates your `submission.json`, returning one
flag per passed check (6 total). Everything runs offline on your own machine.

## Requirements

- Docker + Docker Compose plugin.
- `curl` and (recommended) `jq`.
- ~150 MB disk for the pinned `python:3.12-slim-bookworm` base image. No internet needed after
  the first build.
- The content in `../content.md`, plus the NIST four-phase lifecycle from Module 01.

## Setup

```bash
cd lab
docker compose up -d --build
# wait for healthy, then confirm the grader is up:
curl -s localhost:8620/            # prints the route list
```

The scenario artifacts are also on disk under `lab/data/` (mounted read-only into the container),
so you can read them with `cat`/`jq` or over HTTP — your choice.

### Network / data-flow diagram

```
  you (host)  --curl/jq-->  localhost:8620  ->  ir200-m02-fundamentals (Flask grader)
                                                     |
                                                     +-- reads ./data (read-only):
                                                         incident_ticket.md, actions.json,
                                                         frameworks.json, escalation.json,
                                                         org_profile.txt, stakeholders.csv,
                                                         alerts.jsonl
  POST submission.json  ->  /grade  ->  score + per-check flags
```

### Artifacts available

| Endpoint | On disk | Holds |
|----------|---------|-------|
| `/incident` | `data/incident_ticket.md` | The incident ticket and summary |
| `/actions` | `data/actions.json` | 8 responder actions to phase-map and assign |
| `/frameworks` | `data/frameworks.json` | NIST/SANS/CREST phases + valid answer choices |
| `/escalation` | `data/escalation.json` | 4 decision points + regulatory questions |
| `/org` | `data/org_profile.txt` | Vega Dynamics org profile |
| `/stakeholders` | `data/stakeholders.csv` | Role roster and decision authority |
| `/alerts` | `data/alerts.jsonl` | Raw SIEM alert feed (context) |

### Working file

```bash
cp submission.example.json submission.json   # fill this in as you go
# submit any time to see which checks pass:
curl -s -X POST localhost:8620/grade -H 'content-type: application/json' \
     --data-binary @submission.json | jq .
```

The capstone (check 6) stays locked until checks 1-5 pass, so build it up in order.

## Exercises

Read `/incident`, `/frameworks` and `/org` before you start. Each exercise has a measurable
success condition: the named check passes and returns its flag.

### Exercise 1 — Framework crosswalk (check `crosswalk`)

Using `/frameworks`, fill in `crosswalk.sans_to_nist` and `crosswalk.sans_to_crest`: for each of
the six SANS PICERL steps, give the NIST SP 800-61 phase and the CREST phase it falls under.

**Success:** `crosswalk` passes → `FLAG{frameworks_crosswalked}`.

### Exercise 2 — Phase-map the responder actions (check `picerl`)

Read the 8 actions in `/actions`. Tag each with its SANS PICERL step in `picerl`. Judge by the
*intent* of the action, not the tool it uses.

**Success:** `picerl` passes → `FLAG{actions_phase_mapped}`.

### Exercise 3 — Assign RACI owners (check `roles`)

For each of the same 8 actions, name the role **Responsible** for executing it (the "R" in RACI)
in `roles`. Use the roster in `/stakeholders` and the role list in `/frameworks`. Remember: the
role that decides is often not the role that does the work.

**Success:** `roles` passes → `FLAG{raci_owners_assigned}`.

### Exercise 4 — Team and staffing model (check `team_model`)

Read `/org`. Set `team_model.team_model` (central | distributed | coordinating) and
`team_model.staffing_model` (fully_internal | partially_outsourced | fully_outsourced). Count the
number of *logical* teams and the source of the responders.

**Success:** `team_model` passes → `FLAG{team_and_staffing_selected}`.

### Exercise 5 — Locate decision authority (check `escalation`)

Read `/escalation` and `/stakeholders`. In `escalation.owners`, name the single role that owns
each of the four decisions (esc-1..esc-4). Then answer the regulatory questions: set
`regulator_notification_required` (true/false) and `notification_deadline_hours` from the facts in
the ticket and org profile.

**Success:** `escalation` passes → `FLAG{decision_authority_located}`.

### Exercise 6 — Activate the IR team (capstone, check `activation`)

With checks 1-5 passing, complete `activation`: set `activate` true, name the `incident_commander`,
restate the `team_model` (must match Exercise 4), and name the single `accountable_role` for the
whole incident.

**Success:** `activation` passes → `FLAG{ir_team_activated}` and `score` is 6/6.

## Teardown

```bash
docker compose down            # stop and remove the container
docker rmi ir200-m02-fundamentals:1.0.0   # optional: remove the image
rm -f submission.json          # optional: discard your answers
```

Nothing is written outside this folder and no host services are modified; the `data/` mount is
read-only.
