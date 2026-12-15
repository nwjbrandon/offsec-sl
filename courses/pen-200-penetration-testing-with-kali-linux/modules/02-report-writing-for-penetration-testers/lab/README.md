# Lab: Report Writing — from raw notes to a professional finding and mini-report

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 02 · Level 200 (OSCP)

## Goal

You are handed the **raw, messy artifacts** of a one-day web assessment of a local practice target
(the "Acme Ops Console") and must turn them into the two deliverables that matter: one **fully
structured finding** and a **mini-report section** (executive summary, scope, findings table,
remediation summary). This is the real reporting workflow — you rarely write findings for issues you
are discovering live; you write them up afterwards from your notes and evidence.

Everything is **local and legal**. The inputs are static text files you already have in `artifacts/`.
An **optional** intentionally vulnerable container lets you reproduce those artifacts yourself, but it
is not required to complete the lab. A rubric **grader** (`grader.py`) checks your deliverables against
the structure taught in `content.md`, recomputes your CVSS score, and tells you what is missing.

## Requirements

- **Python 3** (for the grader):
  ```bash
  python3 --version
  ```
- A text editor.
- **Optional**, only for Exercise 4: **Docker** with the Compose v2 plugin, if you want to reproduce
  the finding against the local target yourself.

## Setup

From this `lab/` directory:

```bash
./setup.sh                 # creates work/, seeds it from the templates
# or, to also build+start the optional local target (needs Docker):
./setup.sh --with-target
```

You will write your deliverables in `work/` (git-ignored scratch space):

- `work/finding.md` — one full, structured finding (seeded from `templates/finding-template.md`)
- `work/report.md` — the mini-report section (seeded from `templates/report-template.md`)

Your raw inputs live in `artifacts/`:

- `scope.txt` — the engagement scope and rules of engagement
- `raw-notes.txt` — the tester's messy, timestamped running notes
- `req-ping-injection.txt` / `resp-ping-injection.txt` — captured request/response evidence

Grade your work at any time:

```bash
python3 -I grader.py work/finding.md work/report.md
```

> **Reproducibility / pinning.** The optional target builds from `python:3.12-slim` (pinned) and uses
> only the Python standard library — no `pip install` — so a rebuild is deterministic. It is published
> to `127.0.0.1:8080` only (loopback), never to your LAN or the internet.

## Network diagram

```
  Your host machine
  +--------------------------------------------------------------+
  |  Deliverable workflow (no network needed):                   |
  |     artifacts/  --(you write)-->  work/finding.md            |
  |                                   work/report.md             |
  |                         |                                    |
  |                         v                                    |
  |                   python3 -I grader.py  --> rubric pass/fail  |
  |                                                              |
  |  OPTIONAL reproduction target (Exercise 4, Docker):          |
  |   +-----------------------------------------+               |
  |   | pen200-m02-target  (INTENTIONALLY VULN) |               |
  |   | Acme Ops Console, HTTP on :8080         |<-- 127.0.0.1   |
  |   | published to 127.0.0.1:8080 ONLY        |    only        |
  |   +-----------------------------------------+               |
  +--------------------------------------------------------------+
```

**In scope: the Acme Ops Console only** (`app.local` / `127.0.0.1:8080`). Everything else is out of
scope, exactly as `artifacts/scope.txt` states.

## Exercises

Do them in order. Record deliverables in `work/`. "Success condition" is how you know you are done.
Do not read `answers/` until you have attempted the lab. The grader checks *structure and scoring*,
not prose quality — compare your wording against `answers/` afterwards.

### Exercise 1 — Triage the raw notes

Read `artifacts/scope.txt` and `artifacts/raw-notes.txt`. In a new file `work/triage.md`, reconstruct
the engagement: a short **timeline** from the timestamps, and the notes **grouped by distinct issue**.
For each issue, record its exact **location** (host, URL, parameter) and a one-line title. Also list,
separately, the things the tester explicitly did **not** test (these become the report's limitations).

- **Success condition:** `work/triage.md` identifies **exactly two** distinct issues — the
  unauthenticated command injection in `/diag/ping` and the default-credential login at `/login` — each
  tagged with its location, plus a timeline and a limitations list drawn from the notes.

### Exercise 2 — Score the primary finding with CVSS v3.1

Build a CVSS v3.1 **base vector** for the command-injection issue. For each of the eight metrics
(AV, AC, PR, UI, S, C, I, A), write a one-line justification from the facts in the notes, then assemble
the vector string and compute the score.

- **Success condition:** you have a vector string that, when placed in a finding and checked with the
  grader (or the FIRST CVSS v3.1 calculator), is reported **valid** and computes to **9.8 (Critical)** —
  and you can defend every metric choice in one line.

### Exercise 3 — Write the full structured finding

Using `templates/finding-template.md` (already copied to `work/finding.md`), write the complete finding
for the command injection: title, severity, the CVSS vector from Exercise 2, affected location,
description (name the class and CWE), business impact, **numbered reproduction steps that end in an
observable result**, evidence referencing the `artifacts/` files, and **specific** remediation.

- **Success condition:** `python3 -I grader.py work/finding.md` reports **all Finding and CVSS checks
  PASS**, including "Stated severity matches computed band".

### Exercise 4 — (Optional, needs Docker) Reproduce it yourself and capture your own evidence

Bring up the local target (`./setup.sh --with-target`) and reproduce the finding against
`http://127.0.0.1:8080` (the notes call it `app.local`; either use the IP, or add `127.0.0.1 app.local`
to your `/etc/hosts` to match the notes verbatim). Capture your own request and response to
`work/evidence/`.

- **Success condition:** a response you captured in `work/evidence/` contains the string
  `uid=0(root)` produced by an injected `;id`, i.e. you independently reproduced the command execution.
  Update your finding's Evidence section to cite your own files.

### Exercise 5 — Write the mini-report section

Using `templates/report-template.md` (copied to `work/report.md`), write the front matter and summary:
an **executive summary** in plain language (posture + headline risk + count by severity), a **scope and
methodology** section, a **limitations / out-of-scope** subsection from Exercise 1, a **findings summary
table**, and a **remediation summary** that prioritises the fixes.

- **Success condition:** `python3 -I grader.py work/finding.md work/report.md` reports **all Mini-report
  checks PASS**.

### Exercise 6 — Capstone: complete, consistent report pack

Make the pack internally consistent and complete. Add the **second finding** (default credentials) to
the findings table with its own CVSS vector and a severity that matches the score it computes to, and
make sure the executive summary's count-by-severity agrees with the table. Then grade the whole pack.

- **Success condition:** `python3 -I grader.py work/finding.md work/report.md` prints **all checks
  passed** (exit code 0), the findings table lists **both** issues each with a CVSS vector, and the
  executive summary's severity counts match the table. (Verify the default-credential vector scores a
  **Medium** band; justify your metric choices.)

## Teardown

```bash
./teardown.sh            # stops the optional target; keeps your work/
./teardown.sh --purge    # also deletes work/ (your deliverables)
```

Or by hand: `docker compose down` (if you started the target). Nothing else to clean up — the lab
leaves no state outside this directory.
