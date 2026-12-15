# Lab: Incident Detection and Identification

Course: IR-200, Module 06 · Level 200 (OSIR)

## Goal

You are a Tier-2 analyst at **Meridian Logistics**. On the afternoon of **2026-12-09** a handful of
alerts fired in the SIEM and a pile of raw telemetry landed in your lake: Windows endpoint (Sysmon)
events, Windows Security logs, DNS resolutions, network connection records, and a Linux jump host's
`auth.log`. Some of it is an active intrusion. Most of it is normal business and benign noise.

Your job is the core of the **Detection & Analysis** phase: turn telemetry into a *confirmed,
scoped* incident. You will build a visibility map, apply detection logic to find the malicious events
precisely, triage the SIEM alert queue (true vs false positive), author a detection rule, and finally
scope and identify the whole intrusion. You do **not** contain or eradicate anything here — that is
Modules 09-10. This lab is about *seeing the incident correctly and drawing the box around it*.

A local Docker container serves the telemetry and a `/grade` endpoint that scores your submission
deterministically and returns one `FLAG{...}` per passed check. Obtaining each flag is the success
condition for that exercise.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host (`jq` is the lab's detection engine). `grep`/`sort`/`uniq` (standard on
  Linux/macOS).
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You will fill in a single `submission.json`.

All telemetry is also plain text under `data/` — you can `jq`/`grep` it straight off disk without the
container. The container is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # "ir200-m06-detect" should be running/healthy
curl -s http://localhost:8660/health      # -> {"status":"ok"}
```

Read your worklists and the raw evidence:

```bash
curl -s http://localhost:8660/goals  | jq .          # the 6 detection goals for Exercise 1
curl -s http://localhost:8660/alerts | jq .          # the 10 SIEM alerts to triage
ls data/                                             # sysmon.jsonl, windows_security.jsonl, dns.jsonl, ...
jq -c . data/sysmon.jsonl | head                     # peek at the endpoint telemetry
```

Copy the template and fill it in as you work, then submit any time (partial submissions are fine —
the grader scores whatever you send):

```bash
cp submission.example.json submission.json
curl -s http://localhost:8660/grade \
  -H 'Content-Type: application/json' \
  --data-binary @submission.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 5), and a flag per passed
check.

> The telemetry describes a fictional company and uses documentation-range IP addresses
> (`198.51.100.0/24`, `203.0.113.0/24`, RFC 1918). Everything is local and owned by you. Do not point
> any technique here at third-party or public systems.

## Network / architecture

```
  Host (you)                         Docker: ir200-m06-detect (image 1.0.0)
  ----------                         --------------------------------------
  curl / jq / grep  --8660->5000-->  Flask grader (app/grader.py)
                                       |-- GET  /goals            Exercise 1 worklist
                                       |-- GET  /alerts           the SIEM alert queue (10 items)
                                       |-- GET  /logs/<name>      raw telemetry
                                       |-- POST /grade            scores submission.json -> flags
                                       +-- /data (read-only mount of ./data)

  The telemetry describes the MODELLED environment you are investigating (CORP / Meridian Logistics):

     phishing e-mail ─▶ [ WKSTN-07 10.0.12.37 ]  jmartin's workstation  (patient zero)
                              │  WINWORD -> encoded powershell -> C2, Run-key, LSASS dump
                              │  C2: cdn-sync-update.net  ->  198.51.100.23:443
                              ▼  PsExec + stolen svc_fileadmin
                        [ SRV-FILE01 10.0.20.15 ]  file server  (ADMIN$/Finance, 7z staging)
                              │
                        [ SRV-DC01 10.0.20.10 ]  domain controller  (served a Kerberoast ticket)

     benign noise: WKSTN-12 (developer, VS Code), WKSTN-03 (SCCM), WKSTN-05 (fat-fingered password),
                   BACKUP01 (nightly Veeam), SCAN01 10.0.5.9 (authorised vulnerability scanner),
                   JUMP01 (Linux jump host, SSH)
```

### The telemetry (each record has a stable `id`)

| File | Source | Record id | What it carries |
|------|--------|-----------|-----------------|
| `data/sysmon.jsonl` | Endpoint (Sysmon) | `s-0NN` | process create (EID 1), network (3), DNS (22) — `image`, `parent_image`, `command_line` |
| `data/windows_security.jsonl` | Windows Security | `w-0NN` | 4624/4625 logon, 4672 privileges, 4768/4769 Kerberos, 5140 share access |
| `data/dns.jsonl` | DNS resolver | `d-0NN` | `host`, `query`, `answer` |
| `data/network_conn.jsonl` | Network flow | `n-0NN` | `src`/`dst`, `dst_port`, `bytes_out`/`bytes_in` |
| `data/auth.log` | Linux jump host | — | `sshd` accepted/closed |
| `data/alerts.jsonl` | SIEM alert queue | `a-0NN` | rule, severity, host, cited `evidence` ids |

## Exercises

Work them in order; each fills in part of `submission.json`. Record your *reasoning* as you go — the
grader checks structural facts, but your justifications are the triage notes you would pin to the
ticket and are needed for the self-check quiz in `answers/`. Do **not** read `answers/` until you
have a flag or are truly stuck.

### Exercise 1 — Build the visibility map

Scenario: before you hunt, you decide where each thing you need to see actually lives. `GET /goals`
lists six detection goals (`g1`…`g6`). For each, pick the ONE log source that natively carries the
field you would key on, from: `sysmon | windows_security | dns | network_conn | auth`.

Success condition: populate `log_sources` for all six goals and submit to obtain
**`FLAG{telemetry_sources_mapped}`**. In your notes, name the specific field/record type each answer
relies on.

### Exercise 2 — Apply detection logic and collect the hits

Scenario: three behaviours matter right now. Write a query (`jq` is ideal) for each, run it against
the raw telemetry, and record the exact set of event ids it matches. A good detection returns the
malicious events and *nothing else* — a single false hit means your logic is too broad.

Find the event id(s) for each:

- `det_office_spawns_encoded_ps` — an Office application (WINWORD/EXCEL/POWERPNT) that spawned
  PowerShell with an encoded-command flag.
- `det_lsass_dump` — a process dumping LSASS memory via the `comsvcs.dll MiniDump` living-off-the-land
  technique.
- `det_kerberoast_rc4` — a Kerberos service-ticket request (event 4769) issued with legacy RC4
  encryption (`0x17`), the Kerberoasting signal. (Beware the normal AES `0x12` tickets sitting next
  to it.)

Success condition: populate `detections` (a list of ids per detection; order does not matter) and
submit to obtain **`FLAG{detections_applied}`**. Each list must match exactly — no misses, no false
hits.

### Exercise 3 — Triage the SIEM alert queue

Scenario: ten alerts are in your queue (`GET /alerts`). Each cites the `evidence` ids it fired on.
Some are the real intrusion; some are a developer, a scanner, a backup, or a mistyped password.
Escalating the benign ones burns the SOC's trust; dismissing a real one lets the attack run. For each
alert, pull its cited evidence and the surrounding context before you decide.

Classify every alert `a-001`…`a-010` as `true_positive` or `false_positive`.

Success condition: populate `triage` for all ten alerts and submit to obtain
**`FLAG{alerts_triaged}`**. In your notes, give the one-line discriminator for each false positive
(the context field that makes it benign despite the alert).

### Exercise 4 — Author a detection rule (Sigma)

Scenario: alert `a-001` is a confirmed true positive, so you promote it to a standing detection.
Author a Sigma-style rule for "Office application spawning encoded PowerShell" by filling the key
fields in `sigma_rule`: the `logsource` (`product`, `category`), the `detection` selections
(`parent_image_endswith` list, `child_image_endswith`, `commandline_contains`), and a `level`.
Generalise the parent across the Office binaries, keep the child and command-line match tight enough
that the developer's VS Code event (`s-012`) would **not** fire it.

Success condition: fill `sigma_rule` and submit to obtain **`FLAG{sigma_rule_authored}`**. In your
notes, state one false positive you would list in the rule's `falsepositives` block.

### Exercise 5 — Scope and identify the incident (capstone)

Scenario: you have enough confirmed true positives to declare and identify the incident. Now draw the
box around it. Starting from the alerting host, pivot on every indicator (the C2 IP/domain, the
account used for lateral movement, the tools) until no new host appears.

Fill `scope`:

- `declare`: set to `true`.
- `compromised_hosts`: every host on which the attacker ran code or took data (criterion: executed
  code or accessed data — not merely *targeted*).
- `patient_zero`: the host compromised first.
- `c2_domain` and `c2_ip`: the command-and-control destination.
- `lateral_movement_account`: the account that authenticated to the second host.
- `initial_access_user`: the user who opened the malicious document.
- `attack_chain`: map each stage (`initial_access`, `execution`, `command_and_control`,
  `persistence`, `credential_access`, `lateral_movement`, `exfiltration`) to its MITRE ATT&CK
  technique id (choices are listed in `submission.example.json`).

Success condition: with Exercises 1-4 already passing, submit to obtain
**`FLAG{incident_identified}`** and reach score 5/5. Then write a 5-7 sentence identification summary:
what the intrusion is, patient zero and the blast radius, the C2 and account indicators, the ATT&CK
chain, and which host was *targeted but not compromised* and why — the note you would hand to the
containment team.

## Teardown / reset

```bash
docker compose down                       # stop and remove the container
docker image rm ir200-m06-detect:1.0.0    # optional: reclaim the image
```

The grader is stateless — there is nothing to reset between submissions, just re-POST your updated
`submission.json`. Rebuild with `docker compose up --build -d` if you edit a lab file.
