# Lab: Incident Eradication and Recovery

Course: IR-200, Module 10 · Level 200 (OSIR)

## Goal

You are the **IR lead** at **Calder Shipping Co.** A public-facing Linux web server, **WEB01**
(Ubuntu 22.04, runs the ParcelTrack portal), was compromised and — in Module 09 — **contained**: it is
now on an isolated quarantine VLAN, the C2 beacon can no longer reach the internet, and disk/memory
images are in the evidence vault. Containment stopped the bleeding but removed nothing: the attacker's
web shell, persistence, rogue account, backdoor key, SUID backdoor and a userland rootkit are **all
still on the box**.

Your job is to run the **eradication and recovery** phase as a reviewable plan. From the contained
host's state telemetry you will (1) enumerate **every** foothold and persistence mechanism — and only
the malicious ones, since the host also has legitimate jobs, units, accounts, keys and SUID binaries
designed to look similar; (2) identify the **root cause**; (3) decide **rebuild vs. clean** and map each
foothold to the correct **eradication action**; (4) **sequence** the recovery so containment is never
lifted on a dirty, unpatched or still-trusted-credential host; and (5) define **validation** for every
mechanism plus **exit criteria** and **recurrence monitoring**.

You produce one structured file, `remediation_plan.json`. A local grader plays the reviewer / change
gate that will not approve restoration until the plan is complete, correct and safely ordered. It
returns one `FLAG{...}` per passed check; obtaining each flag is that exercise's success condition.

You do **not** detect or contain anything here (Modules 06-09), and you do not run destructive commands
against a live third-party host — you build and defend the plan.

## Requirements

- Docker Engine 24+ with the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host; `python3` (stdlib only) is handy for arithmetic. All standard on
  Linux/macOS.
- ~120 MB disk for the image, ~128 MB RAM. No internet needed after the image builds.
- A text editor. You will fill in a single `remediation_plan.json`.

All telemetry is also plain files under `intake/` — you can read them straight off disk. The container
is only needed for grading.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # "ir200-m10-eradication" should be running/healthy
curl -s http://localhost:8690/health      # -> {"status":"ok"}
```

Read the contained host's telemetry:

```bash
curl -s http://localhost:8690/intake | jq .                 # list the telemetry files
curl -s http://localhost:8690/intake/16_suid_and_loader.txt # read one
ls intake/                                                  # or read them straight off disk
```

Copy the template and fill it in as you work, then submit any time (partial submissions are scored):

```bash
cp submission.example.json remediation_plan.json
curl -s http://localhost:8690/grade \
  -H 'Content-Type: application/json' \
  --data-binary @remediation_plan.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed check.
Use the exact token values in `intake/20_remediation_catalog.md`.

> The scenario is fictional. The C2 address `203.0.113.66` is documentation-range (TEST-NET-3) and
> internal addresses are RFC 1918. Everything is local and owned by you. Do not point any part of this
> at third-party or public systems, and do not actually run the eradication commands against any host
> you do not own.

## Architecture

```
  Host (you)                         Docker: ir200-m10-eradication (image 1.0.0)
  ----------                         ------------------------------------------
  edit remediation_plan.json         Flask grader (app/grader.py)
  curl / jq            --8690->5000--  |-- GET  /intake            list host-state telemetry
                                       |-- GET  /intake/<name>     read one telemetry file
                                       |-- POST /grade             scores remediation_plan.json -> flags
                                       +-- /intake (read-only mount of ./intake)
```

The contained-host telemetry you enumerate against:

| File | What it is | What you pull from it |
|------|-----------|------------------------|
| `00_incident_brief.md` | Scenario + current state | what containment did; what you must do |
| `10_process_list.txt` | `ps auxww` | suspicious processes; rootkit caveat |
| `11_listening_sockets.txt` | `ss -tlnp` | the backdoor listener |
| `12_cron_sources.txt` | every cron source | the cron persistence vs. the benign jobs |
| `13_systemd_units.txt` | units + timers + unit files | the service **and** timer persistence |
| `14_accounts.txt` | passwd / UID-0 / sudoers | the rogue account vs. legitimate ones |
| `15_ssh_authorized_keys.txt` | keys for every user | the backdoor key vs. the admin key |
| `16_suid_and_loader.txt` | SUID sweep + `ld.so.preload` | the SUID backdoor and the rootkit |
| `17_webroot.txt` | web-root listing + grep | the web shell |
| `18_app_and_patch_state.txt` | app version + advisory + config | the **root cause** and the burned secrets |
| `19_artifact_hashes.csv` | sha256 of artifacts | IOCs + post-rebuild baseline |
| `20_remediation_catalog.md` | controlled vocabulary | exact token values for the submission |

The modelled compromise (for orientation — the detail is in the telemetry):

```
  CVE-2026-48155 (unauth file upload, ParcelTrack 2.3.1)   <-- ROOT CAUSE
      │ POST /upload.php -> thumb.php in uploads/           <-- initial foothold (RCE as www-data)
      ▼ privilege escalation to root, then redundant persistence:
   cron.d beacon · systemd service+timer · UID-0 account · root authorized_keys ·
   SUID-root .sysd (bind shell 48213) · /etc/ld.so.preload rootkit
  NOT footholds: logrotate, apache2/ssh units, www-data/deploy accounts, the deploy key, stock SUID bins
```

## Exercises

Work them in order; each fills in part of `remediation_plan.json`. Do **not** read `answers/` until you
have a flag or are truly stuck.

### Exercise 1 — Enumerate every foothold and persistence mechanism

Scenario: before you can plan removal you must know the full extent of what is on the box. Go through
the telemetry persistence class by class (scheduled tasks, services/timers, accounts, keys, SUID,
loader/rootkit, web shell) and fill `footholds` with **exactly** the eight malicious items — no more.
The host is salted with legitimate look-alikes (a `logrotate` cron, the `apache2`/`ssh` units, the
`deploy` admin account and key, stock SUID binaries); flagging any of them is a false positive the
grader rejects.

Success condition: submit and obtain **`FLAG{footholds_enumerated}`** — all 8 footholds present, no
legitimate item flagged. In your notes, state which telemetry file proved each one.

### Exercise 2 — Identify the root cause

Scenario: removing persistence without fixing the way in guarantees re-compromise. From
`18_app_and_patch_state.txt`, fill `root_cause` with the `initial_vector`, the `cve`, the
`fixed_version` that remediates it, and your `remediation` note. Distinguish the root cause from the
symptom (the web shell is the symptom; the upload flaw is the cause).

Success condition: submit and obtain **`FLAG{root_cause_found}`**.

### Exercise 3 — Map each foothold to an eradication action

Scenario: turn the inventory into removal actions. Fill `eradication` with one entry per foothold
(reference it by its `id`), choosing the correct `action` for each mechanism from the catalog — a web
shell/cron file/SUID binary/rootkit lib is `delete_file`, a systemd unit is `remove_unit`, the rogue
account is `delete_account`, the backdoor key is `remove_ssh_key`. Also record the root-cause
`patch_software` action and the `rotate_credential` action for the burned secrets.

Success condition: submit and obtain **`FLAG{footholds_eradicated}`** — every foothold has a correct
action. In your notes, list every secret that must be rotated and why.

### Exercise 4 — Sequence the recovery plan

Scenario: the order of recovery steps is what keeps you from re-opening the incident. Fill
`recovery_plan` with all eight phases from the catalog in a **safe order**. The grader enforces the
load-bearing rules: preserve evidence before you destroy it; eradicate before you can validate;
remediate the root cause, rotate credentials and validate **before** you lift containment; and have
monitoring live before the host is exposed.

Success condition: submit and obtain **`FLAG{recovery_sequenced}`**. In your notes, explain why
restoring connectivity before validation (or before patching) would re-open the incident.

### Exercise 5 — Define validation for every mechanism

Scenario: eradication is not done until you can prove it. Fill `validation` with one check per foothold
(reference it by `id`) whose `method` concretely proves that mechanism is gone. Remember the rootkit:
high-assurance validation is done from **outside** the suspect OS (mount the disk image read-only, or
validate the rebuilt image), because a compromised host can lie about its own state.

Success condition: submit and obtain **`FLAG{eradication_validated}`** — every foothold has a validation
method.

### Exercise 6 — Rebuild decision, exit criteria and monitoring (capstone)

Scenario: with Exercises 1-5 passing, make the trust call and define when the incident can close. Fill
`rebuild_decision` (decision + rationale), `exit_criteria` (at least four conditions that must all be
true to close), and `monitoring` (at least two recurrence detections built from this incident's IOCs
and persistence paths). Judge rebuild-vs-clean against the trust threshold in the content — a root-level
compromise with a userland rootkit and a UID-0 backdoor is the textbook rebuild case.

Success condition: submit to obtain **`FLAG{recovery_complete}`** and reach score 6/6. Then write a
5-7 sentence recovery summary a change-advisory board could approve from cold: the footholds and root
cause, the rebuild decision and why, the recovery order, how each mechanism is validated, and the exit
criteria including the watch window.

## Teardown / reset

```bash
docker compose down                             # stop and remove the container
docker image rm ir200-m10-eradication:1.0.0     # optional: reclaim the image
```

The grader is stateless — there is nothing to reset between submissions, just re-POST your updated
`remediation_plan.json`. Rebuild with `docker compose up --build -d` if you edit a lab file.
