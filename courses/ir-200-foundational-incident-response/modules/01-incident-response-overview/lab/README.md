# Lab: Incident Response Overview

Course: IR-200, Module 01 · Level 200 (OSIR)

## Goal

You are the on-call analyst for **Northwind Trading Co.**, a small firm with an internet-facing web
server and a handful of office workstations. Overnight and into the morning of **2026-11-03** your
tooling produced a messy pile of telemetry: Linux auth logs, Apache access logs, Windows endpoint
(Sysmon) events, a captured email, and firewall records. Some of it is an attack. Most of it is
noise.

Your job is the first job of every responder — **triage** — framed entirely in NIST SP 800-61
terms. You will separate events from incidents, classify each incident by attack vector, rate its
impact, map responder actions to the lifecycle, reconstruct the true timeline, and finally declare
the incident and name the highest-priority host. You do **not** contain or remediate anything here;
that is Modules 09-10. This lab is about *framing the problem correctly* so the right process starts.

A local Docker container serves the telemetry and a `/grade` endpoint that scores your submission
deterministically and returns one `FLAG{...}` per passed check. Obtaining each flag is the success
condition for that exercise.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host. `grep`/`awk`/`sort` (standard on Linux/macOS).
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You will fill in a single `submission.json`.

All telemetry is also plain text under `data/` — you can `grep`/`jq` it straight off disk without
the container. The container is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # "triage" should be running/healthy
curl -s http://localhost:8610/health      # -> {"status":"ok"}
```

Read your two worklists and the raw evidence:

```bash
curl -s http://localhost:8610/observations | jq .     # the 10 observations to triage
curl -s http://localhost:8610/actions      | jq .     # the 6 responder actions to map
ls data/                                              # auth.log, apache_access.log, sysmon_*.jsonl, ...
```

Copy the template and fill it in as you work, then submit any time (partial submissions are fine —
the grader scores whatever you send):

```bash
cp submission.example.json submission.json
curl -s http://localhost:8610/grade \
  -H 'Content-Type: application/json' \
  --data-binary @submission.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed
check.

> The telemetry describes a fictional company and uses documentation-range IP addresses
> (`203.0.113.0/24`, `198.51.100.0/24`, RFC 1918). Everything is local and owned by you. Do not
> point any technique here at third-party or public systems.

## Network / architecture

```
  Host (you)                         Docker: ir200-m01-triage (image 1.0.0)
  ----------                         ---------------------------------------
  curl / jq / grep  --8610->5000-->  Flask grader (app/grader.py)
                                       |-- GET  /observations   triage worklist (10 items)
                                       |-- GET  /actions        responder actions (6 items)
                                       |-- GET  /logs/<name>     raw telemetry
                                       |-- POST /grade           scores submission.json -> flags
                                       +-- /data (read-only mount of ./data)

  The telemetry it serves describes the MODELLED environment you are triaging:

     internet ---> [ web01 10.0.20.11 ]   Linux, public web app + SSH   (auth.log, apache_access.log)
                         ^  attacker 203.0.113.45 (SSH brute force + web shell)

     attacker 198.51.100.77 (C2) <--- [ WIN-FIN01 10.0.30.21 ]  finance workstation
                                            ^  phishing email -> macro -> PowerShell -> exfil
                                            (sysmon_win-fin01.jsonl, email_headers.txt, firewall.log)

     [ backup01 ] nightly Veeam job, [ internal users ] routine browsing   <-- the benign noise
```

## Exercises

Work them in order; each fills in part of `submission.json`. Record your *reasoning* as you go — the
grader checks structural facts, but your justifications are what you would put in a triage note and
are needed for the self-check quiz in `answers/`. Do **not** read `answers/` until you have a flag
or are truly stuck.

### Exercise 1 — Separate events from incidents

Scenario: ten observations hit your queue. Some are an attack in progress; some are a backup job, a
mistyped password, routine browsing, or an AV update. Escalating the wrong ones erodes trust in the
SOC; missing the real ones lets the attack run.

For each `obs-01` … `obs-10`, read the observation (`/observations`) and its underlying evidence in
`data/`, then decide `incident` or `event` using the NIST definitions (policy violation? CIA at
risk?).

Success condition: populate `classification` for all ten observations and submit to obtain
**`FLAG{events_vs_incidents}`**. In your notes, state the one-line reason for each verdict.

### Exercise 2 — Classify each incident by attack vector

Scenario: your ticketing system requires every incident to carry a NIST SP 800-61 attack vector so
the team can trend and pick a playbook.

For each observation you classified as an incident, assign its vector from:
`external | attrition | web | email | impersonation | improper_usage | loss_or_theft | other`.
Remember the vector is the *initial access method* of the incident, not each later step.

Success condition: populate `attack_vectors` for the six incident observations and submit to obtain
**`FLAG{vectors_mapped}`**.

### Exercise 3 — Rate the impact

Scenario: leadership asks "how bad is this?" Answer with the three NIST dimensions, not a gut
"severity".

Determine the overall incident's `functional_impact` (`none|low|medium|high`), `information_impact`
(`none|privacy_breach|proprietary_breach|integrity_loss`), and `recoverability`
(`regular|supplemented|extended|not_recoverable`). The firewall and Sysmon evidence tell you what
left the building and what it will take to recover.

Success condition: populate `impact` and submit to obtain **`FLAG{impact_rated}`**. Write one
sentence justifying each of the three ratings.

### Exercise 4 — Map responder actions to the lifecycle

Scenario: the IR lead sketches six things the team did (or will do). To brief a new analyst you need
to label each with its NIST phase.

Read `/actions` (`act-1` … `act-6`) and assign each to one phase:
`preparation | detection_and_analysis | containment_eradication_recovery | post_incident_activity`.

Success condition: populate `lifecycle` for all six actions and submit to obtain
**`FLAG{lifecycle_mapped}`**.

### Exercise 5 — Reconstruct the timeline and find time-zero

Scenario: the loudest alert fired mid-morning, but that is not when the attack began. You need the
true chronology for the hand-off to the forensics team.

Identify the `earliest_indicator` across *all* observations (the single earliest piece of evidence,
by timestamp), and produce `ordered`: the six incident observations sorted by the timestamp of each
one's *first* piece of evidence (its earliest log line), earliest first.

Success condition: populate `timeline` (`earliest_indicator` plus the `ordered` list) and submit to
obtain **`FLAG{timeline_reconstructed}`**.

### Exercise 6 — Declare the incident and prioritise (capstone)

Scenario: you have enough to formally declare an incident and point the response at the right host
first. Two hosts are compromised — which gets your immediate attention, and why?

Set `declaration.declare` to `true` and `declaration.highest_priority_host` to the host that most
demands immediate action. Think in terms of the impact dimensions *and trajectory*: which host has
active, ongoing information loss right now?

Success condition: with Exercises 1-5 already passing, submit to obtain **`FLAG{incident_declared}`**
and reach score 6/6. Then write a 4-6 sentence triage summary: what happened, the vectors, the
impact ratings, the timeline, and your declaration and prioritisation decision — the note you would
pin to the ticket.

## Teardown / reset

```bash
docker compose down            # stop and remove the container
docker image rm ir200-m01-triage:1.0.0   # optional: reclaim the image
```

The grader is stateless — there is nothing to reset between submissions, just re-POST your updated
`submission.json`. Rebuild with `docker compose up --build -d` if you edit a lab file.
