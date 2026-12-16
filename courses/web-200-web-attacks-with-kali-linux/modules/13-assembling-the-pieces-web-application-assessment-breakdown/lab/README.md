# Lab: Assembling the Pieces — a full web assessment against "Meridian Outfitters"

Course: WEB-200 (Web Attacks with Kali Linux) · Module 13 · Level 200 (OSWA)

## Goal

Run **one end-to-end web application assessment** against a single deliberately vulnerable "target
company" app you host locally, following the methodology from `content.md`. You will **chain**
vulnerabilities — not just find them — and finish holding a sequence of planted flags plus a written
findings report.

```
FLAG 1  recon          -> WEB200-CAP-RECON-xxxxxxxx   (information disclosure)
FLAG 2  IDOR           -> WEB200-CAP-IDOR-xxxxxxxx    (another user's object)
FLAG 3  SQL injection  -> WEB200-CAP-SQLI-xxxxxxxx    (data extraction)
FLAG 4  RCE  (FINAL)   -> WEB200-CAP-RCE-xxxxxxxx     (command execution on the host)
FLAG 5  XSS -> action  -> WEB200-CAP-XSSCSRF-xxxxxxxx (client-side chain)
DELIV.  report.md      -> a completed findings report (see report-template.md)
```

Flags 1→4 form **one chain**: each flag's step produces what the next step needs (recon reveals the
API and the injection point → IDOR confirms the target → SQLi recovers admin credentials → admin
access gives you the RCE feature). Flag 5 is a **second, client-side chain**. Read the exact flag
suffixes off your *own* output — reading them is the skill.

Everything runs on `localhost`. This container is **intentionally insecure**: never expose it beyond
`127.0.0.1`, and never point any payload at a host you do not own.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` >= v2). The lab builds one container:
  a **Flask + SQLite** app (base image `python:3.12.8-slim-bookworm`, `Flask==3.1.0`, plus
  `iputils-ping`), rebuilt fresh on every start so results are reproducible.
- `curl` and/or **Burp Suite** (Community is enough) for sending and saving requests. A browser for
  the XSS exercise.
- Optional: `ffuf`/`gobuster`, `jq`, `sqlmap` — all standard on Kali.
- ~250 MB disk for the image. No internet needed once the base image is pulled.
- Files shipped beside this README:
  - `docker-compose.yml`, `Dockerfile` — the single target, bound to `127.0.0.1:8080` only.
  - `app/` — the vulnerable Meridian Outfitters app (`app.py`, `requirements.txt`).
  - `methodology-checklist.md` — tick as you go; it is the method.
  - `report-template.md` — fill this in; the completed `report.md` is the graded deliverable.

## Setup

```bash
cd lab/
docker compose up -d --build
docker compose ps        # "lab-target-1" should be "Up"
curl -s http://localhost:8080/ | head -20
```

> **Port note.** If `127.0.0.1:8080` is busy, edit the published port in `docker-compose.yml` (left
> side only, e.g. `127.0.0.1:18080:8080`) and use that port throughout.

### Network diagram

```
   YOU (host) ── browser / curl / Burp ──►  target  http://localhost:8080
                                              │  Flask app  "Meridian Outfitters"
                                              │  SQLite DB (rebuilt each start)
                                              │  final-objective flag at /opt/flag/proof.txt
                                              ▼  (reachable only via the RCE in Exercise 4)
   Bound to 127.0.0.1 only. Nothing leaves your machine.
```

## Scenario

You have been engaged to assess **Meridian Outfitters**, a (fictional) outdoor-gear retailer, before
launch. Your scope is the single web host at `http://localhost:8080`. The client wants to know the
**worst thing an unauthenticated internet user can do** — so finding bugs is not enough; you must show
how they **combine**. Deliver a findings report.

Work the exercises in order; each builds on the last, exactly as a real chain does. Record every flag
and the request that produced it. No solutions here — see `answers/` only after you have tried. Keep
`methodology-checklist.md` open and tick boxes as you cover them.

## Exercises

### Exercise 0 — Scope and set up your engagement

**Scenario.** Before touching the app, establish rules of engagement and a workspace, as you would on
any job.

**Do.**
1. Write a one-paragraph RoE in a fresh `report.md` (start from `report-template.md` section 2): scope
   = `http://localhost:8080` only; allowed actions = full testing (it's your lab); out of scope =
   everything else.
2. Create an evidence folder and open your notes tool. Decide now how you will save requests
   (Burp project, or `curl -v` output to files).

**Success condition.** `report.md` exists with a scope/RoE paragraph, and you have somewhere to save
evidence. (No flag — this is the habit the module is about.)

### Exercise 1 — Recon and mapping (FLAG 1)

**Scenario.** Map the app and hunt for information disclosure. Low-severity leaks are the top of the
chain.

**Do.**
1. Fingerprint the app (headers, cookie, error style) and inventory its pages and inputs.
2. Read the **HTML source** of `/` for developer comments.
3. Fetch the cheap high-value files, including `robots.txt`, and follow what it reveals.

**Success condition (FLAG 1).** You retrieve `WEB200-CAP-RECON-xxxxxxxx` from a disclosed developer
file. In your notes, record **two** things that file reveals that you will use later (an API endpoint
and an injection point). Log this as a finding with a severity.

### Exercise 2 — Broken access control / IDOR (FLAG 2)

**Scenario.** Recon pointed you at an orders API with sequential IDs and "no auth yet." Confirm the
IDOR and use it as a confirmation source for the next step.

**Do.**
1. Call the orders API for an id, observe the JSON, then iterate the id as an **unauthenticated**
   user.
2. Find the order that does **not** belong to a regular customer and read its internal note.

**Success condition (FLAG 2).** You retrieve `WEB200-CAP-IDOR-xxxxxxxx` from another user's order.
In your notes, record what that order's note **confirms** about your next target. Rate the finding.

### Exercise 3 — SQL injection → credential recovery (FLAG 3)

**Scenario.** Both recon and the IDOR note told you the catalogue search builds SQL by string
concatenation. Confirm it, extract a planted marker, and — the point of the chain — **recover the
admin credentials**.

**Do.**
1. Probe the search parameter to confirm injection and read any error (classify it: error/UNION/blind).
2. Determine the column count and a usable string column, then extract via `UNION`:
   - the planted marker from the application's `secrets` table (the flag), and
   - the `users` table, specifically the **admin** account's credentials.
3. (Optional) Confirm the finding with `sqlmap` *after* doing it by hand.

**Success condition (FLAG 3).** You retrieve `WEB200-CAP-SQLI-xxxxxxxx` from the database **and** you
have the admin username and password in your notes. Rate the finding and save the PoC request.

### Exercise 4 — Admin access → RCE (FLAG 4, FINAL OBJECTIVE)

**Scenario.** With recovered admin credentials, log in, enumerate admin-only features, and turn one of
them into command execution on the host — the engagement's final objective.

**Do.**
1. Log in with the admin credentials recovered in Exercise 3.
2. Enumerate the admin area. One feature runs a system utility against a user-supplied value.
3. Exploit it to execute an arbitrary command and read the final-objective flag from the host
   filesystem (it is **not** in the database — it is a file the RCE must read).

**Success condition (FLAG 4).** You retrieve `WEB200-CAP-RCE-xxxxxxxx` by executing a command through
the admin feature. In your notes, record the full chain so far (FLAG 1→4) as one critical finding,
and confirm which OS user the app runs as. Rate it.

### Exercise 5 — Client-side chain: stored XSS → forced privileged action (FLAG 5)

**Scenario.** A separate chain. Product reviews are stored and later rendered to an **admin** in a
moderation page, and a privileged "promote user" action has no anti-CSRF protection. Combine them so a
stored payload, when viewed by an admin, performs the privileged action.

**Do.**
1. Find the stored-XSS sink (a field whose content is reflected without encoding) and confirm raw
   markup survives to the page — including the admin-facing view.
2. Identify the state-changing admin action that lacks a CSRF token and note its parameters.
3. Craft a review whose payload, executing **in an admin session**, submits that action to promote a
   named low-privilege account to admin. Then (playing the victim) view the moderation page while
   authenticated as admin so the payload fires. *(You hold the admin session from Exercise 4; here you
   act as both attacker and the victim admin, since the lab has no live admin browsing for you.)*
4. Verify the promotion took effect and collect the flag the app exposes once it did.

**Success condition (FLAG 5).** The target returns `WEB200-CAP-XSSCSRF-xxxxxxxx` after the promotion.
In your notes, explain why this is an **XSS + missing-CSRF-protection** chain and not either bug alone.
Rate it.

### Exercise 6 — Write the findings report (DELIVERABLE)

**Scenario.** Deliver the engagement. Turn your notes into the report the client reads.

**Do.** Complete `report.md` from `report-template.md`:
1. Executive summary in plain language (lead with the critical chain to RCE).
2. Findings summary table: all five findings with a **CVSS-style severity** each.
3. The **attack-chain narrative** connecting FLAG 1→4, plus the FLAG 5 chain.
4. A detailed block per finding: description, reproduction steps, evidence (the flag + request),
   impact, and **specific** remediation.
5. A prioritised recommendations list, and the flag chain-of-custody in the appendix.

**Success condition (DELIVERABLE).** `report.md` contains all five findings with severities, both
chains narrated, and at least one concrete remediation per finding. Self-check against the quiz in
`answers/`.

## Teardown / reset

```bash
# Stop and remove the container and network:
docker compose down -v

# Remove the locally built image (optional):
docker rmi web200-m13-capstone:1.0 python:3.12.8-slim-bookworm
```

The database is rebuilt on every `docker compose up`, so stored reviews and any promotion you caused
reset automatically — just bring it back up for a clean run. Your `report.md` and evidence are yours
to keep.
