# Lab: Common Attack Techniques

Course: IR-200, Module 05 · Level 200 (OSIR)

## Goal

You are a SOC analyst at **Northwind Trading Co.** On **2026-11-18** a workstation in Finance is
flagged for dumping credentials, and within hours a Finance server uploads half a gigabyte to an
unknown host. You are handed the week's telemetry — the email gateway, endpoint (Sysmon), Windows
Security events, the web proxy and netflow — plus four unrelated alerts from the same week.

Your job is to **identify the common attack techniques** in the evidence and map each to **MITRE
ATT&CK**: tell opportunistic from targeted, name the phishing/credential-theft/lateral-movement/
persistence/C2/exfiltration techniques, compute the beacon interval, and finally assemble the whole
intrusion into one ordered kill chain. This is a *recognition and mapping* lab — you are practising
the attacker-technique vocabulary, not running a platform.

A local Docker container serves the telemetry and a `/grade` endpoint that scores your
`submission.json` deterministically and returns one `FLAG{...}` per passed check. Obtaining each flag
is the success condition for that exercise. Max score is **7**.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host; `grep`/`awk`/`column` (standard on Linux/macOS).
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You fill in a single `submission.json`.

All artifacts are also plain files under `data/` — you can read them with `grep`/`jq`/`cat` without
the container. The container is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                        # "ir200-m05-techniques" should be running/healthy
curl -s http://localhost:8650/health     # -> {"status":"ok"}
```

Read the telemetry and the accepted answer tokens:

```bash
curl -s http://localhost:8650/incidents            # five alerts to classify (Exercise 1)
curl -s http://localhost:8650/inventory            # asset inventory + criticality
curl -s http://localhost:8650/alerts               # EDR alerts
curl -s http://localhost:8650/reference | jq .      # accepted tokens + MITRE ATT&CK catalogue
curl -s http://localhost:8650/logs/email_gateway.log
curl -s http://localhost:8650/logs/sysmon.jsonl
curl -s http://localhost:8650/logs/windows_security.log
curl -s http://localhost:8650/logs/proxy.log
curl -s http://localhost:8650/logs/netflow.csv
ls data/                                            # same files on disk
```

Copy the template, fill it in as you work, and submit any time (partial submissions are scored):

```bash
cp submission.example.json submission.json
curl -s http://localhost:8650/grade \
  -H 'Content-Type: application/json' \
  --data-binary @submission.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 7), and a flag per passed
check. Values are case-insensitive and spaces fold to underscores. **MITRE IDs** are accepted with or
without the sub-technique (`T1566` or `T1566.001`), but each exercise wants the most specific ID the
evidence supports — see `/reference`.

> The scenario is fictional and uses documentation-range IPs (`203.0.113.0/24`, `198.51.100.0/24`,
> RFC 1918) and `.example` domains. Everything is local and owned by you. Do not point any technique
> here at third-party or public systems.

## Network / architecture

```
  Host (you)                         Docker: ir200-m05-techniques (image 1.0.0)
  ----------                         -----------------------------------------
  curl / jq / grep / awk --8650->5000--> Flask grader (app/grader.py)
                                           |-- GET  /incidents    five alerts (opportunistic/targeted)
                                           |-- GET  /inventory     asset inventory + criticality
                                           |-- GET  /alerts        EDR alerts
                                           |-- GET  /reference      accepted tokens + ATT&CK catalogue
                                           |-- GET  /logs/<name>    raw telemetry
                                           |-- POST /grade          scores submission.json -> flags
                                           +-- /data (read-only mount of ./data)

  The MODELLED environment you are investigating (Northwind Trading domain):

   phish (lookalike vendor, .docm) --email--> [ WS-FIN04 10.20.14.37 ]  patient zero (opened it)
                                                    | macro -> powershell
                                                    | LSASS dump (comsvcs MiniDump)
                                                    | Run key + scheduled task (persistence)
                                                    | HTTPS beacon --> cdn-telemetry.example (C2)
                                                    v RDP (LogonType 10)
                                              [ SRV-APP01 10.20.10.21 ]  Finance app/file server (Q4 data)
                                                    | Compress-Archive q4.zip
                                                    v  ~480 MB upload
                                              sync.filevault.example (cloud storage, exfil)

   [ WS-FIN02 ] [ WS-HR02 ] [ DC01 ] [ OWA01 ]  <-- recipients / benign noise / not in scope
```

## Exercises

Work them in order; each fills part of `submission.json`. Record your *reasoning* as you go — the
grader checks the facts, but your justifications are the triage notes you would pin to the ticket and
are needed for the self-check quiz in `answers/`. Do **not** read `answers/` until you have a flag or
are truly stuck.

### Exercise 1 — Opportunistic vs targeted (triage)

Scenario: five unrelated alerts hit the queue this week. Before investigating any one deeply, make
the coarse call so you prioritise correctly.

Read `/incidents`. Classify each of `inc-1` … `inc-5` as either `opportunistic` or `targeted` in
`triage`, based on customisation, victim selection, automation and operator presence.

Success condition: submit to obtain **`FLAG{opportunistic_vs_targeted}`**. In your notes, state the
one indicator that decided each call.

### Exercise 2 — Phishing / initial access (T1566)

Scenario: the intrusion the rest of the lab follows (`inc-2`) started with email. Establish how it
was delivered and who actually executed it.

From `email_gateway.log` and `sysmon.jsonl`, fill `initial_access`: `technique` (MITRE ID),
`delivery` (`attachment` or `link`), and `patient_zero` (the host that *executed* the payload — three
users received it, only one ran it).

Success condition: submit to obtain **`FLAG{phishing_identified}`**. Note the sender-domain and
authentication tells that gave the phish away.

### Exercise 3 — Credential theft (T1003 / T1110)

Scenario: the EDR paged on a credential-dumping alert. Confirm the technique and where it happened,
and be sure it is *dumping*, not *guessing*.

From `sysmon.jsonl` (and `/alerts`), fill `credential_access`: `technique` (MITRE ID), `target_host`,
and `method` (which living-off-the-land binary dumped the credential store — read the command line).

Success condition: submit to obtain **`FLAG{creds_stolen_from_lsass}`**. Note why this is `T1003` and
not `T1110`.

### Exercise 4 — Lateral movement and persistence (T1021 / T1547, T1053)

Scenario: the operator moved off patient zero and planted footholds. Name both.

From `windows_security.log` (logon types) and `sysmon.jsonl` (autostart commands), fill
`lateral_and_persistence`: `lateral_technique` (MITRE ID for how they reached srv-app01) and
`persistence` (the list of MITRE IDs for **both** autostart mechanisms planted on ws-fin04).

Success condition: submit to obtain **`FLAG{movement_and_footholds}`**. Note which `LogonType`
indicates the lateral-movement method.

### Exercise 5 — C2 beaconing (T1071)

Scenario: something on ws-fin04 is phoning home. Characterise the channel.

From `proxy.log`, fill `c2`: `technique` (MITRE ID for the protocol), `c2_domain` (the destination
with regular low-volume POSTs), and `beacon_interval_seconds` (average the gaps between the beacons —
the grader accepts the rounded mean).

Success condition: submit to obtain **`FLAG{beacon_spotted}`**. Note what distinguishes the beacon
from the normal browsing in the same log.

### Exercise 6 — Exfiltration (T1041 / T1567 / T1048)

Scenario: data left the building. Identify the channel so containment can block it.

From `netflow.csv` (and the staging command in `sysmon.jsonl`), fill `exfil`: `technique` (MITRE ID —
pick the one that matches a cloud file-sync destination) and `destination` (the external host that
received the large upload).

Success condition: submit to obtain **`FLAG{data_out_the_door}`**. Note why this is `T1567.002` and
not `T1041` or `T1048`.

### Exercise 7 — Assemble the kill chain (capstone)

Scenario: leadership wants the one-page story. With Exercises 1-6 passing, order the techniques and
classify the campaign.

Read `/reference` for the six technique IDs to order. Fill `killchain`: `order` (those six IDs sorted
by **first-observed timestamp**, earliest first) and `campaign_classification`
(`opportunistic` or `targeted`).

Success condition: with 1-6 already passing, submit to obtain **`FLAG{killchain_reconstructed}`** and
reach 7/7. Then write a 5-8 sentence narrative: the technique at each stage, its ATT&CK ID, and why
the campaign is the type you chose.

## Teardown / reset

```bash
docker compose down                             # stop and remove the container
docker image rm ir200-m05-techniques:1.0.0      # optional: reclaim the image
```

The grader is stateless — nothing to reset between submissions, just re-POST your updated
`submission.json`. Rebuild with `docker compose up --build -d` if you edit a lab file.
