# Lab: Insecure Direct Object References — reaching objects that are not yours

Course: WEB-200 (Web Attacks with Kali Linux) · Module 12 · Level 200 (OSWA)

## Goal

Work the full IDOR methodology against one intentionally vulnerable JSON API you run locally:
**register two accounts you control**, use them to **prove** a missing object-level authorization
check, then exploit it to read another user's data, **enumerate** a sequential id range, **escalate
vertically** to an admin object, defeat an **encoded/opaque** reference, and perform a **write-side**
tamper. You finish holding five flags plus one tamper proof, each a measurable success condition:

```
TASK A  recon          -> you can list the object-identifier types the app exposes, and show your
                          two accounts land on neighbouring (sequential) note ids
FLAG 1  horizontal read -> read another user's private note:   IDOR-LAB{h0riz0ntal_n0te_read}
FLAG 2  enumeration     -> harvest the invoice range; one invoice memo holds:
                                                               IDOR-LAB{bulk_1nv01ce_enum}
FLAG 3  vertical (func) -> reach the admin-only audit endpoint: IDOR-LAB{br0ken_funct10n_level}
FLAG 4  encoded ref     -> forge the base64 document reference: IDOR-LAB{0paqu3_ref_1s_n0t_authz}
FLAG 5  escalation      -> mass-assign your role, then read admin users:
                                                               IDOR-LAB{mass_ass1gn_t0_adm1n}
TASK B  write IDOR      -> overwrite another user's note body and read it back changed
```

Everything is `localhost` only. **Never** point any payload, fuzzer, or scanner at a host you do not
own. This container is deliberately insecure — do not expose it beyond `127.0.0.1`.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` >= v2). The lab builds one image from
  a pinned base (`python:3.12.7-alpine3.20`, `flask==3.0.3`, `werkzeug==3.0.4`). Internet is needed
  once, to pull the base image and pip packages; after that it runs offline.
- `curl` (and a browser if you like). Optional, recommended: **Burp Suite** or **ZAP** (Repeater,
  Intruder/fuzzer, Comparer, and the **Autorize**/**AuthMatrix** access-control extensions),
  `ffuf`/`jq`, and the `base64` CLI.
- ~80 MB disk. No other containers or databases required (all state is seeded in memory).
- Files shipped beside this README:
  - `docker-compose.yml` — the single `teamspace` container, bound to `127.0.0.1:8080`.
  - `Dockerfile` — builds the app from the pinned base image.
  - `app/app.py` — the vulnerable application; it seeds all users, objects, and planted flags in
    memory at startup. Read it only *after* you have tried the exercises.

## Setup

```bash
cd lab/
docker compose up -d --build
docker compose ps                 # "idor-lab-teamspace" should be running
curl -s http://127.0.0.1:8080/    # Acme Teamspace landing page (register / log in)
```

Browse to <http://127.0.0.1:8080/>. Register an account and the dashboard lists your own notes and
invoices with their ids and an API map — that is your starting recon surface.

Seeded victim accounts exist already (you do **not** need their passwords to exploit IDOR):
`alice`, `bob`, `carol`, `dave`, `erin`, and `admin`.

## Network diagram

```
   You (Kali / host)                      Docker (localhost only)
  ┌─────────────────┐                    ┌──────────────────────────────────────────┐
  │ curl / browser  │   HTTP :8080       │  idor-lab-teamspace  (Flask JSON API)     │
  │ Burp · ffuf     │ ─────────────────► │  POST /register  /login  /logout          │
  │ Autorize        │   127.0.0.1        │  GET  /api/me                             │
  └─────────────────┘                    │  GET  /api/notes/<id>      (no owner chk) │
                                         │  POST /api/notes/<id>      (no owner chk) │
   two accounts you register:            │  GET  /api/invoices/<id>   (no owner chk) │
     attacker1 (id 6, note 6)            │  GET  /api/documents/<ref> (b64 doc:<n>)  │
     attacker2 (id 7, note 7)            │  POST /api/account         (mass assign)  │
                                         │  GET  /api/admin/audit     (NO role chk)  │
   seeded victims: alice(1) bob(2)       │  GET  /api/admin/users     (role chk OK)  │
     carol(3) dave(4) erin(5)            │                                           │
     admin(1000)                         │  every request checks LOGIN, not OWNER    │
                                         └──────────────────────────────────────────┘
          bound to 127.0.0.1:8080 — never reachable off this machine
```

## Exercises

Do them in order; each builds on the last. Keep a session cookie jar per account
(`curl -c a.txt`/`-b a.txt`). Record the exact request you sent for each success condition. No
solutions here — see `../answers/` after you have tried.

### Exercise 1 — Recon: map the object identifiers with two accounts (TASK A)

Register **two** accounts of your own (e.g. `attacker1`, `attacker2`), saving each session to its own
cookie jar. Log in to each, view the dashboard and `GET /api/me`, and catalogue every place the app
names an internal object: URL paths, JSON response fields, the document reference, etc. Compare what
the two accounts see.

**Success condition:** you can (a) list the object-identifier types the API exposes (note id, invoice
id, account id, `document_ref`), and (b) state the note id each of your two accounts owns and explain
what their relationship tells you about the id space.

### Exercise 2 — Horizontal access: read another user's note (FLAG 1)

Using the pattern you found in Exercise 1, prove the missing authorization check *first* across your
two own accounts (read account B's note while authenticated as account A), then pivot to a seeded
victim and read their private note.

**Success condition:** while authenticated as one of *your* accounts, a response body containing
`IDOR-LAB{h0riz0ntal_n0te_read}`. In your notes, record the exact request and whose object it was.

### Exercise 3 — Enumeration: harvest the invoice range (FLAG 2)

Invoices are addressed by a sequential id in a range you will observe in traffic (hint: it does **not**
start at 1). Enumerate the range and collect every invoice, regardless of owner. One invoice's memo
field holds a flag.

**Success condition:** a response body containing `IDOR-LAB{bulk_1nv01ce_enum}`, plus a count in your
notes of how many invoices you retrieved that belong to accounts other than your own.

### Exercise 4 — Vertical escalation: reach an admin-only function (FLAG 3)

One endpoint is intended only for administrators but was shipped with the wrong gate. Reach it as an
ordinary logged-in user.

**Success condition:** a response body containing `IDOR-LAB{br0ken_funct10n_level}`. In your notes,
name exactly which authorization check this endpoint performs and which one it is missing.

### Exercise 5 — Encoded reference: forge the "opaque" document id (FLAG 4)

Documents are fetched by a reference that *looks* opaque. You hold at least one valid reference (look
at the invoices from Exercise 3). Work out how the reference is constructed, then forge the reference
to a confidential document you were never given.

**Success condition:** a response body containing `IDOR-LAB{0paqu3_ref_1s_n0t_authz}`. In your notes,
show the decode → modify → re-encode step you used.

### Exercise 6 — Write-side IDOR: tamper with another user's object (TASK B)

IDOR is not read-only. The note endpoint also updates a note by id. As one of your accounts, modify a
note that belongs to a *different* account, then read it back to confirm the change stuck.

**Success condition:** you overwrite another user's note body with a marker string of your choosing
and a subsequent read of that note id returns your marker (prove the write took effect on an object
you do not own).

### Exercise 7 — Chain it: escalate your own role, then read the guarded admin object (FLAG 5)

Unlike the endpoint in Exercise 4, `GET /api/admin/users` *does* check your role and returns `403`.
Do not attack that check — attack the **profile-update** endpoint instead. Find a field you can set
that you should never control, set it, and come back to the guarded endpoint.

**Success condition:** `GET /api/admin/users` returns `200` with a user list and the flag
`IDOR-LAB{mass_ass1gn_t0_adm1n}`. In your notes, explain why a *correctly* access-controlled endpoint
was still reachable.

## Teardown / reset

```bash
cd lab/
docker compose down                       # stop and remove the container + network
docker image rm idor-lab-teamspace:1.0    # optional: remove the built image
```

All state is in memory, so simply restarting resets every object and flag (and undoes your
Exercise 6/7 changes):

```bash
docker compose restart                    # fresh seed, same container
# or rebuild from scratch:
docker compose up -d --build
```
