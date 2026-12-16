# Lab: Defensive Security Processes

Course: SEC-100 (Cybersecurity Essentials) · Module 25 · Level 100

## Goal

Act as the on-call analyst for a fictional host called `webserver`. You are handed five small log files
that captured **one simple intrusion**, plus an incident-response playbook template. Your job is the core
defensive loop in miniature: **reconstruct** the incident timeline from the telemetry, **classify** each
event to an ATT&CK technique and an IR phase, **plan** the containment and eradication, and **build one
tuned detection** that catches the brute force that started it all.

Everything is **benign and simulated**. The logs are static text we generated for you; the attacker IP
(`203.0.113.37`) is a reserved documentation address (RFC 5737) that routes nowhere. Nothing in this lab
touches a real system, a real account, or the network. It runs with **Python's standard library only** —
no Docker, no installs.

## Requirements

- Python 3 (`python3 --version`, any 3.8+). Standard library only.
- A terminal with `grep`, `sort`, `uniq`, `awk` (default on macOS and Linux).
- No network access, no elevated privileges, nothing to install.

You do **not** need the `answers/` directory to solve this — everything you need is in `content.md` plus
the hints below. Try each exercise before peeking.

## Files in this lab

| File | What it is |
|------|------------|
| `gen_telemetry.py` | Regenerates the telemetry (deterministic — same bytes every run) |
| `telemetry/auth.log` | SSH authentication log (syslog format) |
| `telemetry/process.log` | Normalised endpoint process-creation events |
| `telemetry/syslog` | System log, including the cron daemon |
| `telemetry/webadmin.crontab` | The `webadmin` user's crontab, collected as evidence |
| `telemetry/app_access.log` | Application data-access log |
| `ir_playbook_template.md` | NIST-style IR playbook to fill in (Exercise 4) |
| `check.py` | Self-grader for the timeline, mappings, and your detection |

> The telemetry is deliberately readable — the point is to *investigate* it, the way you would real logs.
> The expected answers inside `check.py` are stored only as salted hashes, so reading the grader does not
> hand you the solution.

## Setup

From this directory:

```bash
python3 gen_telemetry.py     # writes the five files into ./telemetry/
python3 check.py status      # confirm all five files are present
```

(The `telemetry/` files ship pre-generated, so you can start immediately; re-run the generator any time to
reset them.)

## The six tagged events

The incident is made of six events. Throughout the lab they are referred to by these IDs. **The IDs are
not in chronological order** — working out the real order is Exercise 1.

| ID | Event (what the logs show) |
|----|----------------------------|
| E1 | A successful SSH login (`Accepted password`) for `webadmin` |
| E2 | A sensitive data file (`customers.csv`) is downloaded |
| E3 | A burst of failed SSH passwords for `webadmin` from one source |
| E4 | A cron entry is installed in the `webadmin` crontab |
| E5 | A tool is pulled to `/tmp/.cache/update`, made executable, and run |
| E6 | The cron job executes the implant |

## Exercises

Ordered easy to hard. Each has a measurable success condition. No solutions here — those live in
`answers/`.

### Exercise 1 — Reconstruct the timeline (Detection & Analysis)

Read across **all five** telemetry files, find each of the six events, and order them by timestamp (all
timestamps are on 2025-11-03; watch that the auth log uses `Nov  3 HH:MM:SS` while the endpoint logs use
ISO `2025-11-03THH:MM:SSZ`). Produce the chronological order as a comma-separated list of IDs.

**Success:** `python3 check.py timeline E?,E?,E?,E?,E?,E?` prints `[PASS]`.

### Exercise 2 — Classify each event (ATT&CK + IR phase)

For **each** of E1–E6, decide:
- the **MITRE ATT&CK technique** it evidences (base ID, e.g. `T1110`; sub-techniques like `T1053.003`
  are accepted and graded on the base), and
- the **IR phase** in which a responder primarily handles it. Use this rule and vocabulary:
  `detection` (an indicator you detect/scope), `containment` (active access you must cut off),
  `eradication` (an attacker-installed artifact you must remove). (`preparation`, `recovery`, `lessons`
  also exist but are not needed for these six.)

**Success:** each of the six `python3 check.py map E<N> <phase> <technique>` prints `[PASS]`.

### Exercise 3 — Build and tune a brute-force detection

Write a detection for the brute force (E3→E1). Express the match as a Python regex that matches the
failed-login lines and **captures the source IP** (named group `(?P<ip>...)` or group 1). The grader
tallies matches per IP, applies your threshold, and requires the IP to *also* have logged in
successfully — a brute force that *worked*.

Then **tune** it: find a threshold that fires on the attacker but **not** on the legitimate users who had
a single failed login before a success. Record the threshold you chose and why.

**Success:** `python3 check.py detect --regex '<your regex>' --threshold <N>` prints `[PASS]` and the
recovered marker `FLAG-SEC100-M25-...`. Bonus: confirm it does *not* fire when you lower it so a
legitimate single-failure IP would qualify — explain what breaks.

### Exercise 4 — Write the containment & eradication plan

Copy `ir_playbook_template.md` to `my_playbook.md` and fill it in for this incident. At minimum your plan
must: list the confirmed timeline with evidence (file:line) and ATT&CK IDs; state a **containment** action
that cuts the attacker's active access; name the **evidence you preserve first** (and how you would hash
it); list **every** foothold to **eradicate** (there is more than one); and record a **new detection** in
Lessons Learned.

**Success (self-assessed against the checklist above):**
- Containment happens **before** eradication in your plan.
- Evidence preservation (copy + hash) is noted **before** anything is deleted.
- Eradication removes **both** the `/tmp` implant **and** the cron persistence **and** addresses the
  abused account.
- Lessons Learned names at least one concrete new/tuned detection.

### Exercise 5 — Threat hunt for persistence (no alert)

Forget the timeline for a moment. State a **hypothesis** about persistence in the form "if an attacker did
X, I would see Y in log Z", then prove or disprove it from the telemetry. Identify the exact persistence
artifact and the directory that makes it suspicious.

**Success:** you can point to the specific line proving (or disproving) your hypothesis, and name the
ATT&CK technique it maps to. (Cross-check: it should match one of the events you tagged in Exercise 2.)

### Exercise 6 — Capstone: the one-page incident brief

Combine everything into a short brief (plain text or markdown) a shift lead could read in two minutes:
one-line summary, the timeline, root cause (entry point), scope/impact, the actions taken in IR-phase
order, and the new detection you are shipping (include the exact regex + threshold from Exercise 3 and
confirm it still passes the grader). This is the deliverable that closes the defensive loop.

**Success:** the brief covers all six points above, its timeline matches `check.py timeline`, and the
detection it cites still prints `[PASS]`.

## Teardown / reset

There is nothing running and nothing installed. To reset or clean up:

```bash
python3 gen_telemetry.py          # regenerate pristine telemetry (resets Exercise edits to the logs)
rm -f my_playbook.md evidence.sha256   # remove files you created, if any
```

To remove the generated data entirely: `rm -rf telemetry/`. Re-run `python3 gen_telemetry.py` to recreate
it.
