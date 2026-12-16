# Lab: Directory Traversal — reading files you were never meant to reach

Course: WEB-200 (Web Attacks with Kali Linux) · Module 07 · Level 200 (OSWA)

## Goal

Work the full directory-traversal methodology — **discover** the file parameter, **confirm** the
primitive, **read a secret outside the web root**, **bypass a naive filter**, **disclose the
application source**, and **chain** a config leak into a second secret — against one intentionally
vulnerable Flask app you run locally. You finish holding five markers, each a measurable success
condition:

```
TASK A  discovery      -> you can name the two file parameters and show one returns file CONTENT
FLAG 1  outside webroot -> retrieve the string  DT-LAB{secret_0uts1de_w3br00t}
FLAG 2  filter bypass   -> through /download (which strips ../) read config.ini:
                           DT-LAB{c0nf1g_f1le_read}
FLAG 3  source disclose -> read the app's own source; retrieve  DT-LAB{s0urce_c0de_disclosed}
FLAG 4  chained secret  -> use config.ini to find + read the keystore:  DT-LAB{ch41ned_t0_k3yst0re}
```

Everything is `localhost` only. **Never** point any payload, fuzzer, or scanner at a host you do
not own. This container is deliberately insecure — do not expose it beyond `127.0.0.1`.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` >= v2). The lab builds one image
  from a pinned base (`python:3.12.7-alpine3.20`, `flask==3.0.3`, `werkzeug==3.0.4`). Internet is
  needed once, to pull the base image and pip packages; after that it runs offline.
- `curl` (and a browser if you like). Optional, recommended: **Burp Suite** or **ZAP** (to see and
  edit exact bytes), and `ffuf`/`gobuster`/`dotdotpwn` + **SecLists** for the discovery exercises.
- ~150 MB disk. No other containers required.
- Files shipped beside this README:
  - `docker-compose.yml` — the single `portal` container, bound to `127.0.0.1:8080`.
  - `Dockerfile` — builds the app and **plants the two secret files outside the web root**.
  - `app/app.py` — the vulnerable application source (also the FLAG 3 target).
  - `app/config.ini` — runtime config one level above the document root (FLAG 2 target + the chain).
  - `app/documents/` — the public document library (the intended, safe content).

## Setup

```bash
cd lab/
docker compose up -d --build
docker compose ps                 # "dt-lab-portal" should be running
curl -s http://127.0.0.1:8080/    # the Acme Document Portal home page
```

Browse to <http://127.0.0.1:8080/>. You should see three public documents, each with a **view** and
a **download** link. Those two links drive the two endpoints you will attack.

## Network diagram

```
   You (Kali / host)                       Docker (localhost only)
  ┌─────────────────┐                     ┌──────────────────────────────────┐
  │ curl / browser  │   HTTP :8080        │  dt-lab-portal  (Flask)           │
  │ Burp · ffuf     │ ──────────────────► │  GET /            list docs       │
  │                 │   127.0.0.1         │  GET /view?doc=   read inline     │
  └─────────────────┘                     │  GET /download?file= (strips ../) │
                                          │                                   │
                                          │  doc root : /app/documents  (safe)│
                                          │  /app/app.py          <- FLAG 3   │
                                          │  /app/config.ini      <- FLAG 2   │
                                          │  /opt/portal-secrets/vault.txt    │
                                          │                        <- FLAG 1  │
                                          │  /var/backups/portal/keystore.txt │
                                          │                        <- FLAG 4  │
                                          └──────────────────────────────────┘
          bound to 127.0.0.1:8080 — never reachable off this machine
```

## Exercises

Do them in order; each builds on the last. Record the exact request you sent for each success
condition. No solutions here — see `../answers/` after you have tried.

### Exercise 1 — Discovery: find the parameter that touches the filesystem (TASK A)

Map the application's inputs. From the home page (and with a proxy / `ffuf` if you like), identify
every parameter whose value looks like a filename, and determine which ones cause the server to
return the **contents** of a file rather than just echoing a name.

**Success condition:** you can name the two parameters that drive file access and show, with one
request each, that supplying a known document name returns that document's *content*. (Write down
the two endpoint+parameter pairs.)

### Exercise 2 — Confirm the primitive against a boring file

Before going after anything sensitive, prove the endpoint reads arbitrary files. Use the most
reliable probe for this container's OS. Try both a **relative** traversal and a bare **absolute**
path, and note which work.

**Success condition:** a response whose first line is `root:x:0:0:` (i.e. you read `/etc/passwd`).
Note how many `../` you needed — and whether you needed any.

### Exercise 3 — Read a secret outside the web root (FLAG 1)

A secret file was planted *outside* the document library (see the network diagram). The application
never links to it. Reach it through the file parameter.

**Success condition:** your response body contains `DT-LAB{secret_0uts1de_w3br00t}`.

### Exercise 4 — Bypass the naive filter (FLAG 2)

The `/download` endpoint runs a "defence": it strips `../` (and `..\`) from your input before
building the path. A plain `../../../…` payload will be defanged and 404. Defeat the filter by
reasoning about *how* the strip works, and read `config.ini`, which lives one directory above the
document root.

**Success condition:** your response body contains `DT-LAB{c0nf1g_f1le_read}`. Keep the full
`config.ini` output — you need it for Exercise 6.

### Exercise 5 — Disclose the application source (FLAG 3)

Read the portal's own source code through the (unfiltered) view endpoint. The source reveals the
routes, the exact filter you bypassed in Exercise 4, and a planted build token.

**Success condition:** your response body contains the `BUILD_TOKEN` value
`DT-LAB{s0urce_c0de_disclosed}` (and you can see the source of both routes).

### Exercise 6 — Chain the config leak into a second secret (FLAG 4)

Combine the module's skills. The `config.ini` you read in Exercise 4 records the path of *another*
sensitive file (a "keystore") that is not linked anywhere and whose location you could not have
guessed. Read that file.

**Success condition:** your response body contains `DT-LAB{ch41ned_t0_k3yst0re}`. In your notes,
state which line of `config.ini` told you where to look.

## Teardown / reset

```bash
cd lab/
docker compose down            # stop and remove the container + network
docker image rm dt-lab-portal:1.0   # optional: remove the built image
```

Nothing is written to your host; removing the container destroys the planted secrets with it. To
reset to a clean state, run `docker compose up -d --build` again.
