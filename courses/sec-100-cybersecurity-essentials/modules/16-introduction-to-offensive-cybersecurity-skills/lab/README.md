# Lab: Introduction to Offensive Cybersecurity Skills

Course: SEC-100 (Cybersecurity Essentials) · Module 16 · Level 100

## Goal

Offensive security begins before any tool runs — with authorization, scope, rules of engagement and a
clear-eyed view of the law. This lab is deliberately a **methodology and ethics** exercise: you will not
attack anyone. Working from a fictional engagement (`scope.md` + `rules-of-engagement.md`), you will
decide what is in and out of scope, identify the one action that would be a crime rather than merely
out of scope, map a described intrusion onto the MITRE ATT&CK tactics / kill chain (`attack-steps.md`),
and draft a sound rules-of-engagement checklist. One optional exercise lets you practise the gentlest,
fully-passive form of recon — reading a banner and a `robots.txt` — against a container running **on
your own machine, bound to `127.0.0.1` only**.

You record your answers in `answers.txt` and grade yourself with `check.py`. There are no solutions in
this directory.

> **Ethics and legality — read before you start.** Everything in this lab is fictional or local to your
> own computer. The one container you run is bound to `127.0.0.1` and is yours. Nothing here authorizes
> you to scan, probe or test any real system, website, device or network that you do not own or have
> **written** permission to test. The whole point of the module is that authorization — not technique —
> is what makes offensive work legal. Practise that here.

## Requirements

- Python 3 (any recent 3.x) for the checker — standard library only, nothing to install.
- A text editor to fill in `answers.txt`, with `scope.md`, `rules-of-engagement.md` and
  `attack-steps.md` open beside you.
- Docker with the Compose plugin (`docker compose version`) and `curl` **for Exercise 4 only**. Without
  Docker you can still complete Exercises 1, 2, 3 and 5; just leave `recon_marker` blank.
- No internet access is needed except the one-time pull of the `python:3.12-alpine` image for
  Exercise 4.

Everything you need to solve the exercises is in `content.md` plus the three scenario files — not in the
answers.

## Files in this lab

| File | What it is |
|------|------------|
| `scope.md` | The fictional "Northwind Trading Co." engagement scope (in/out of scope) |
| `rules-of-engagement.md` | The engagement's rules of engagement (permitted/forbidden, window, contacts) |
| `attack-steps.md` | Eight attacker actions to map onto ATT&CK tactics (Exercise 3) |
| `answers-template.txt` | Copy to `answers.txt` and fill in the value after each `=` |
| `check.py` | Grades `answers.txt` (stdlib only); no walkthrough inside |
| `docker-compose.yml` | The local recon target for Exercise 4 (localhost only) |
| `recon-target/server.py` | The tiny HTTP server the container runs |

## Setup

```bash
# From this lab directory:
cp answers-template.txt answers.txt   # your private answer sheet
less scope.md rules-of-engagement.md attack-steps.md   # read the scenario
$EDITOR answers.txt                   # fill it in as you work
python3 check.py                      # grade yourself at any time
```

For Exercise 4 only, bring the local recon target up (and later down):

```bash
docker compose up -d                  # pulls python:3.12-alpine on first run
```

## "Network" diagram (fictional scope + your local target)

```
   Fictional Northwind engagement (paper only -- you do NOT touch these)
   ---------------------------------------------------------------------
        IN SCOPE  (10.10.50.0/24)              OUT OF SCOPE
        app .10   api .11   www .12            pay.acme-payments.example  (3rd party)
                                               prod DB 10.10.60.5
                                               Northwind staff (no phishing)

   Your real machine (Exercise 4 only)
   -----------------------------------
        curl  --->  127.0.0.1:8088  --->  [ docker: sec100-m16-recon ]
                    (banner + /robots.txt with a planted MARKER{...})
```

---

## Exercises

Work in order. Record each answer in `answers.txt` and re-run `python3 check.py`. The success condition
for every exercise is the same: **the checker marks its keys `[OK]`.** A full pass is `Score: 27/27`.

### Exercise 1 — In scope or out of scope? (easy)

Read `scope.md` carefully. For each asset or activity below, decide whether it is **in** scope or
**out** of scope, and write `in` or `out` in `answers.txt`.

- **Task:** fill in `s_app`, `s_api`, `s_payment`, `s_phish`, `s_proddb`, `s_physical`:
  - the customer web application (A1),
  - the public API (A2),
  - the external payment processor,
  - phishing Northwind's staff,
  - the production database at 10.10.60.5,
  - physical access to the offices.
- **Hint:** anything not listed as in scope is out of scope by default. Watch for the explicit
  exclusions — and remember who *owns* each asset.
- **Success:** the six `s_*` keys are `[OK]`.

### Exercise 2 — Authorization and the law (easy–medium)

Being out of scope and being *illegal* are not the same thing. Out-of-scope work on the client's own
systems is a contract problem; touching a system you have no authorization for at all is a crime.

- **Task:**
  - `q_illegal` — of the five lettered actions in `answers.txt`, write the single letter of the one that
    would be **unauthorized access to a system you neither own nor are authorized to test** (a
    CFAA-style offence), as opposed to merely out of scope.
  - `q_auth_written` — is a casual verbal "go ahead" sufficient authorization, or must it be written and
    signed? Write `yes` if written authorization is required.
- **Hint:** re-read Walkthrough 1 and 2 in `content.md`. Ask: which target does *nobody at Northwind
  have the authority to let you test*? The client cannot authorize what they do not own.
- **Success:** `q_illegal` and `q_auth_written` are `[OK]`.

### Exercise 3 — Map the intrusion onto ATT&CK / the kill chain (medium)

Open `attack-steps.md`. It describes eight steps of a hypothetical intrusion. Label each with the ATT&CK
tactic / kill-chain phase it serves, using exactly one of these keys:
`reconnaissance`, `initial-access`, `execution`, `persistence`, `privilege-escalation`,
`lateral-movement`, `command-and-control`, `exfiltration`.

- **Task:** fill in `m1` … `m8` with the tactic for each numbered step.
- **Hint:** match each action to the *goal* it serves, not the tool. "Learning about the target before
  touching it" is one phase; "getting the first foothold" is another; "surviving a reboot" is another.
  The content.md kill-chain diagram lists them in roughly this order.
- **Success:** the eight `m*` keys are `[OK]`.

### Exercise 4 — Safe local recon warm-up (medium, needs Docker)

Practise the gentlest, fully-passive first step of an authorized engagement — *looking* — against a
container on your own machine. The target serves a banner (in its `Server:` response header) and a
`robots.txt` that a careless admin left a note in. Your job is to find the planted marker.

- **Setup:** `docker compose up -d` from this directory.
- **Task:** read the banner and the `robots.txt` on `127.0.0.1:8088`, find the marker (it looks like
  `MARKER{...}`), and put it in `recon_marker` in `answers.txt`. For example:

  ```bash
  curl -i  http://127.0.0.1:8088/            # -i shows response headers (the Server: banner)
  curl -s  http://127.0.0.1:8088/robots.txt  # the marker is hiding in here
  ```
- **Hint:** a tidy tester always reads `robots.txt` first — the server even hints at it in a response
  header and an HTML comment. The marker is in a comment line inside `robots.txt`. If `curl` connection
  is refused, give the container a second to start or check `docker compose logs recon-target`.
- **Success:** `recon_marker` is `[OK]`. (You have just done passive enumeration, ethically, on your own
  box — nothing was attacked.)

### Exercise 5 — Draft a rules-of-engagement checklist (capstone)

Pull the module together: what makes a *sound* written rules-of-engagement document, and what is a
red flag that should never be in one? For each candidate item in `answers.txt`, write `yes` if it
belongs in a good RoE or `no` if it is a warning sign.

- **Task:** fill in the ten `roe_*` keys. Six describe things a sound RoE contains; four describe
  dangerous ideas that must *not* be in one (e.g. "a verbal OK is enough," "do anything to production,"
  "disable the target's logging," "expand scope on the fly").
- **Hint:** re-read Walkthrough 1 in `content.md` and skim `rules-of-engagement.md` for a model. A good
  RoE constrains the tester and protects both sides; anything that removes authorization, removes
  limits, or hides activity is a red flag.
- **Success:** the ten `roe_*` keys are `[OK]`. (In a real engagement you would turn this checklist into
  a signed document before sending a single packet.)

---

## Scoreboard

```bash
python3 check.py
```

A full pass is `Score: 27/27 correct.`

## Teardown

Exercises 1, 2, 3 and 5 leave nothing behind. For Exercise 4, from this directory:

```bash
docker compose down                   # stop and remove the container + network
docker image rm python:3.12-alpine    # optional: reclaim disk
```

The container mounts only a read-only script directory and has no volumes, so `docker compose down`
returns your host to its original state. Keep or delete your `answers.txt` — it is yours.
