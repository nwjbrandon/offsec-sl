# Lab: Active Incident Containment

Course: IR-200, Module 09 · Level 200 (OSIR)

## Goal

You are **Priya Nair, the incident commander** at **Northwind Trading Co.** At 09:40 UTC the SOC
escalates a confirmed, **still-active** intrusion: a phished workstation is beaconing to a C2 server,
credentials were dumped and used to move laterally to a business-critical file server, a rogue admin
account was created, and ~2.3 GB of Finance data is **exfiltrating right now**.

Your engineers will execute whatever you direct — but you decide **which containment actions,
against which assets, in which order, and why**. You must stop the bleeding *and* preserve evidence
for a legal hold *and* avoid a self-inflicted outage of critical systems *and* avoid tipping off the
adversary into a destructive response.

You will produce one file, `containment_plan.json`, and a local grader validates it the way an
incident commander's review would: it rejects a mis-scoped compromise, an IOC list that blocks your
own infrastructure, an evidence-destroying or over-broad action, a sequence that loses volatile
evidence, and a plan with no recorded trade-offs. Each passed check returns one `FLAG{...}`.

You do **not** eradicate or recover here (that is Module 10) and you do not run commands against live
hosts — the deliverable is a correct, ordered, justified **plan**, because the hard part of
containment is judgement, not syntax.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host. All standard on Linux/macOS.
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You will fill in a single `containment_plan.json`.

All telemetry is also plain files under `telemetry/` — you can read them straight off disk. The
container is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # "ir200-m09-containment" should be running/healthy
curl -s http://localhost:8690/health      # -> {"status":"ok"}
```

Read the incident telemetry:

```bash
curl -s http://localhost:8690/telemetry | jq .          # list the artifacts
curl -s http://localhost:8690/telemetry/01_ir_escalation_ticket.md
ls telemetry/                                           # or read them straight off disk
```

Copy the template and fill it in as you work, then submit any time (partial submissions are scored):

```bash
cp submission.example.json containment_plan.json
curl -s http://localhost:8690/grade \
  -H 'Content-Type: application/json' \
  --data-binary @containment_plan.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed
check. Read `telemetry/08_containment_playbook.md` first — it lists the exact **action codes** and
the submission schema.

> The scenario is fictional. External addresses are documentation-range (`203.0.113.0/24`, RFC 5737)
> and internal addresses are RFC 1918. Everything is local and owned by you. Do not point any part of
> this at third-party or public systems, and do not actually block/isolate anything outside this lab.

## Telemetry / architecture

```
  Host (you)                         Docker: ir200-m09-containment (image 1.0.0)
  ----------                         ----------------------------------------------
  edit containment_plan.json         Flask grader (app/grader.py)
  curl / jq           --8690->5000--   |-- GET  /telemetry          list telemetry artifacts
                                        |-- GET  /telemetry/<name>   read one artifact
                                        |-- POST /grade              validate plan -> flags

  telemetry/ (mounted read-only):
    01_ir_escalation_ticket.md   the ticket: context, constraints, your mandate
    02_edr_detections.json       EDR detections (incl. one reviewed false positive)
    03_perimeter_netflow.csv     outbound flows: C2 beacons + the large exfil upload
    04_dns_query_log.csv         DNS queries incl. the C2 domain
    05_auth_events.csv           logons, lateral movement, rogue account creation, a failed DC logon
    06_host_triage.md            live host state: implant hash, persistence, staged data, exposed creds
    07_asset_inventory.csv       hosts, IPs, roles, criticality (to scope correctly)
    08_containment_playbook.md   the action-code catalogue + the submission schema
```

## Exercises

Work the exercises in order; each corresponds to one grader check and one flag. Do **not** read
`answers/` until you have your six flags (or are truly stuck).

### Exercise 1 — Scope the compromise (`FLAG{scope_confirmed}`)

Before you contain anything, decide **what** is compromised. Using the EDR detections, auth events,
host triage and asset inventory, list the confirmed-compromised **hosts** and **accounts** in
`scope`.

- **Success condition:** the grader's `scope` check passes.
- Watch for: a reviewed false-positive host, a host that only shows a *failed* adversary logon, your
  own infrastructure, an approved admin's maintenance logons — none of those are "compromised". Make
  sure you include *every* account whose credentials were exposed on, or created on, a compromised
  host.

### Exercise 2 — Build the IOC block list (`FLAG{iocs_ready_to_block}`)

From the netflow, DNS log and host triage, assemble the adversary indicators you will block:
`iocs_to_block` must contain the C2 IP, the C2 domain, and the malicious binary's sha256.

- **Success condition:** the `iocs` check passes.
- Watch for: do **not** list internal resolver/management IPs, victim-host internal IPs, or
  known-good destinations. An IOC list is adversary-owned indicators only.

### Exercise 3 — Select the containment actions (`FLAG{containment_actions_selected}`)

Choose the containment and evidence-preservation actions from the catalogue
(`08_containment_playbook.md`) and place them in `action_plan`. Give host-scoped actions
(`ISOLATE_HOST`, `CAPTURE_MEMORY`, `IMAGE_DISK`) the correct `targets`.

- **Success condition:** the `containment_actions` check passes (all required actions present, no
  trap actions, isolation scoped to exactly the compromised hosts).
- Watch for: the catalogue contains tempting **traps** (power-off, reimage, delete-malware,
  remove-persistence, block-all-egress, isolate-all-hosts). None belong in this phase.

### Exercise 4 — Preserve evidence while containing (`FLAG{volatile_evidence_preserved}`)

Make the plan satisfy the legal hold: capture volatile memory and disk images of both compromised
hosts, preserve the logs, and set the `decisions` fields so you contain **without** destroying
evidence (no power-off; a network-isolation method).

- **Success condition:** the `evidence_preservation` check passes.
- Watch for: `decisions.power_off` must be `false`; `decisions.isolation_method` must be a
  network-isolation method; memory must be captured before the disk image.

### Exercise 5 — Sequence the plan (`FLAG{containment_sequenced}`)

Order `action_plan` (ascending `step`) so the sequence is defensible: stop the active harm at the
least-destructive layer first, preserve volatile evidence while the host is still live, then contain
identity, then durable fixes.

- **Success condition:** the `action_order` check passes.
- Watch for: which action must be **first**; which evidence capture must precede which; and which
  identity action is the immediate one vs the durable follow-up. (The content's "canonical
  containment sequence" is the model; justify any deviation.)

### Exercise 6 — Record the strategy and trade-offs (`FLAG{containment_plan_approved}`)

This capstone unlocks only after Exercises 1–5 pass. Classify your containment actions into
`short_term` vs `long_term`, and complete the `decisions` record: keep the perimeter block scoped,
defer eradication, and write a `justification` that names the key trade-offs (speed vs evidence,
containment vs availability, avoiding tip-off).

- **Success condition:** the `decision_record` check passes and `score` is `6/6`.

## Teardown

```bash
docker compose down -v
docker image rm ir200-m09-containment:1.0.0 2>/dev/null || true
rm -f containment_plan.json
```

This removes the container, the image, and your working plan. Nothing was installed on the host and
no changes were made outside this directory.
