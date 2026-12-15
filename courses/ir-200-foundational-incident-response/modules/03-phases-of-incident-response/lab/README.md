# Lab: Phases of Incident Response

Course: IR-200, Module 03 · Level 200 (OSIR)

## Goal

You are the incident manager on call for **Harborview Logistics**, a mid-size freight firm. At
**02:33 UTC on 2026-12-05** your EDR pages you: a file server is encrypting files. Overnight, an
attacker logged in over the VPN with stolen credentials, dumped credentials, moved laterally to the
file server and the domain controller, exfiltrated data, and began deploying ransomware before the
EDR killed it on one host.

Your job is to walk this single incident through **all four NIST SP 800-61 phases**: review the
preparation posture, scope and analyse, choose a containment strategy per host, select eradication
targets, sequence recovery, and close out with metrics and improvements. This is a decision lab — you
are practising *phase judgement*, not running a platform.

A local Docker container serves the incident artifacts and a `/grade` endpoint that scores your
`submission.json` deterministically and returns one `FLAG{...}` per passed check. Obtaining each flag
is the success condition for that exercise. Max score is 6.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host; `grep`/`sort`/`column` (standard on Linux/macOS).
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You fill in a single `submission.json`.

All artifacts are also plain files under `data/` — you can read them with `grep`/`jq`/`cat` without
the container. The container is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                        # "ir200-m03-phases" should be running/healthy
curl -s http://localhost:8630/health     # -> {"status":"ok"}
```

Read the artifacts and the accepted answer tokens:

```bash
curl -s http://localhost:8630/preparation          # preparation posture checklist
curl -s http://localhost:8630/inventory            # asset inventory + criticality
curl -s http://localhost:8630/findings  | jq .      # forensic findings for eradication
curl -s http://localhost:8630/actions   | jq .      # responder actions for the lifecycle map
curl -s http://localhost:8630/reference | jq .      # exact answer tokens the grader accepts
curl -s http://localhost:8630/logs/sysmon.jsonl     # raw telemetry (also under data/)
ls data/                                            # vpn.log, sysmon.jsonl, windows_security.log, edr_alerts.jsonl, ...
```

Copy the template, fill it in as you work, and submit any time (partial submissions are scored):

```bash
cp submission.example.json submission.json
curl -s http://localhost:8630/grade \
  -H 'Content-Type: application/json' \
  --data-binary @submission.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed
check. Values are case-insensitive and spaces fold to underscores.

> The scenario is fictional and uses documentation-range IPs (`203.0.113.0/24`, `198.51.100.0/24`,
> RFC 1918) and ASNs. Everything is local and owned by you. Do not point any technique here at
> third-party or public systems.

## Network / architecture

```
  Host (you)                         Docker: ir200-m03-phases (image 1.0.0)
  ----------                         --------------------------------------
  curl / jq / grep  --8630->5000-->  Flask grader (app/grader.py)
                                       |-- GET  /preparation   prep posture checklist
                                       |-- GET  /inventory     asset inventory + criticality
                                       |-- GET  /findings      forensic findings (eradication)
                                       |-- GET  /actions       responder actions (lifecycle)
                                       |-- GET  /reference      accepted answer tokens
                                       |-- GET  /logs/<name>    raw telemetry
                                       |-- POST /grade          scores submission.json -> flags
                                       +-- /data (read-only mount of ./data)

  The MODELLED environment you are responding to (Harborview Logistics domain):

   attacker 203.0.113.66 --VPN(stolen creds, no MFA)--> [ WS-OPS07 10.0.40.37 ]  patient zero
                                                              | LSASS dump, PsExec
                                             +----------------+----------------+
                                             v                                 v
                                   [ FS01 10.0.10.12 ]                  [ DC01 10.0.10.5 ]
                                   file server (PII)                    domain controller
                                   staging -> exfil 198.51.100.90
                                   ransomware (EDR killed it)

   [ BKP01 10.0.10.30 ] online backups (nightly job)   [ WS-HR03 10.0.40.23 ] HR desk  <-- benign noise
```

## Exercises

Work them in order; each fills part of `submission.json`. Record your *reasoning* as you go — the
grader checks the facts, but your justifications are the triage/IR notes you would pin to the ticket
and are needed for the self-check quiz in `answers/`. Do **not** read `answers/` until you have a
flag or are truly stuck.

### Exercise 1 — Review the preparation posture (Preparation)

Scenario: before you judge the response you judge the readiness. The post-incident review will list
every preparation gap as either "how they got in" or "what slowed the clean-up".

Read `/preparation`. Two controls are ABSENT. Set `preparation.initial_access_enabler` to the
missing control that let the attacker log in, and `preparation.recovery_blocker` to the missing
control that most raises recoverability effort. (See `/reference` for accepted tokens.)

Success condition: submit to obtain **`FLAG{preparation_reviewed}`**. In your notes, state the
one-line link from each gap to its consequence.

### Exercise 2 — Scope and analyse the incident (Detection & Analysis)

Scenario: leadership wants to know how it was found, how they got in, where it started, and exactly
which systems are involved — before anyone touches a host.

From the VPN, Sysmon, Windows Security and EDR artifacts, fill `detection`:
`source` (the sensor that started the response), `initial_access_technique` (MITRE ID),
`patient_zero` (host), and `scope` (the list of *confirmed*-compromised hosts — no more, no fewer).

Success condition: submit to obtain **`FLAG{detection_and_analysis}`**. Note why the detection
source is not the same as time-zero.

### Exercise 3 — Choose a containment strategy per host (Containment)

Scenario: you have authority to contain. You must stop the spread without destroying evidence or
needlessly rebuilding clean machines.

Fill `containment.strategy` for `ws-ops07`, `fs01`, `dc01` and `ws-hr03` with one of
`isolate | monitor | rebuild` each (apply NIST's containment criteria — including *preserve
evidence*). Then set `containment.evidence_risk_action` to the action that would destroy volatile
memory evidence.

Success condition: submit to obtain **`FLAG{containment_chosen}`**. Justify each host's strategy in
one line.

### Exercise 4 — Select eradication targets (Eradication)

Scenario: the forensics team hands you a findings catalogue. Some entries are attacker footholds;
some are legitimate infrastructure you must NOT touch.

Read `/findings`. Set `eradication.persistence` to the list of finding ids that are
attacker-introduced persistence/footholds to remove. Then set `eradication.credential_action` to the
correct reset given which accounts and systems were compromised.

Success condition: submit to obtain **`FLAG{threat_eradicated}`**. Note, for each item you left out,
why it is legitimate.

### Exercise 5 — Sequence the recovery (Recovery)

Scenario: eradication is done. Now restore operations in an order that cannot re-infect the
environment, and define when a host is allowed back on the network.

Set `recovery.order` to the three compromised hosts in restoration order (think trust anchor first,
then business criticality — use `/inventory`), and `recovery.reconnect_gate` to the condition that
must hold before any host rejoins the network.

Success condition: submit to obtain **`FLAG{recovery_sequenced}`**. Note why "as soon as encryption
stops" is the wrong gate.

### Exercise 6 — Close out the incident (Post-Incident Activity, capstone)

Scenario: the incident is contained and recovered. Produce the metrics and the improvements that
feed back into Preparation — the reason the lifecycle is a loop.

With Exercises 1-5 passing, fill `post_incident`: map every action in `/actions` to its NIST phase
(`lifecycle`), compute `dwell_time_minutes` (earliest attacker indicator → detection), and set
`top_two_improvements` to the two changes that map to the gaps that mattered.

Success condition: with 1-5 already passing, submit to obtain **`FLAG{lessons_learned}`** and reach
6/6. Then write a 5-8 sentence close-out: what happened across the four phases, the dwell time, and
the improvements you are funding.

## Teardown / reset

```bash
docker compose down                         # stop and remove the container
docker image rm ir200-m03-phases:1.0.0      # optional: reclaim the image
```

The grader is stateless — nothing to reset between submissions, just re-POST your updated
`submission.json`. Rebuild with `docker compose up --build -d` if you edit a lab file.
