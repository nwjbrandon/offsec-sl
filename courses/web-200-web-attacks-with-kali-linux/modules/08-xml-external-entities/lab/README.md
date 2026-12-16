# Lab: XML External Entities — in-band, error-based, and blind OOB on a local target

Course: WEB-200 (Web Attacks with Kali Linux) · Module 08 · Level 200 (OSWA)

## Goal

Work the full XXE methodology against a **pinned, intentionally vulnerable XML-importing app you run
locally**, plus an **out-of-band listener you control**. You finish holding four planted secrets,
each a measurable success condition:

```
FLAG 1  discovery       -> the app echoes an INTERNAL entity you defined (proves entity expansion)
FLAG 2  in-band read    -> retrieve  WEB200-XXE-INBAND-xxxxxxxx   from a planted file, reflected in the response
FLAG 3  error-based     -> retrieve  WEB200-XXE-ERROR-xxxxxxxx    forced into a parser error message
FLAG 4  blind OOB       -> retrieve  WEB200-XXE-OOB-xxxxxxxx      exfiltrated to YOUR listener's log
TASK A  XXE-SSRF        -> make the app issue a request to YOUR listener; the hit appears in its log
TASK B  defence (notes) -> state the exact parser change that kills every flag above
```

The exact flag suffixes are baked into the target image — read them off your own responses/listener,
which is the skill. Everything is `localhost` only. **Never** point any payload at a host you do not
own; these containers are deliberately insecure — do not expose them beyond `127.0.0.1`.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` >= v2). The lab uses:
  - a small **Flask + lxml** app built from `app/` (base image `python:3.12.8-slim-bookworm`,
    `Flask==3.1.0`, `lxml==5.3.0`) — the vulnerable XML importer.
  - `python:3.12.8-slim-bookworm` again for your **OOB listener** (hosts your DTD, logs callbacks).
- `curl` (or Burp Suite / ZAP Repeater) to send raw XML bodies.
- ~200 MB disk for the image layers. No internet access needed once the base image is pulled.
- Files shipped beside this README:
  - `docker-compose.yml` — both containers, bound to `127.0.0.1` only.
  - `app/` — the vulnerable target (`Dockerfile`, `app.py`, `requirements.txt`, planted secrets).
  - `listener/listener.py` — YOUR attacker endpoint; serves files from `listener/www/` and logs
    every request (method, path, query, body) to stdout.
  - `listener/www/` — your attacker web root. **Empty on purpose** — hosting a malicious DTD here is
    part of the exercise.

## Setup

```bash
cd lab/
docker compose up -d --build
docker compose ps          # both xxe-app and xxe-oob should be "running"

# Watch YOUR listener in a dedicated terminal (leave this open for the whole lab):
docker compose logs -f oob
```

Confirm the target is up and read its API description:

```bash
curl -s http://localhost:8080/
```

> **Port note.** If `127.0.0.1:8080` is already in use on your host, edit the published port in
> `docker-compose.yml` (left side only, e.g. `127.0.0.1:18080:8080`) and use that port in the
> exercises. Leave the container-side `8080` unchanged.

### Network / data-flow diagram

```
     YOU (host) ── curl/Burp ──► app  http://localhost:8080   (XML importer, entities ENABLED)
                                  │
                                  │  the APP dereferences any SYSTEM URI in your XML:
                                  │     file:///...        -> reads a local file
                                  │     http://oob:8000/...  -> calls YOUR listener
                                  ▼
                            oob  http://oob:8000   (service name, reachable FROM the app)
                                  = listener/  (serves listener/www/*.dtd, logs every hit)
     YOU (host) read it at ──►  http://localhost:8000   and via `docker compose logs -f oob`

   Both published on 127.0.0.1 only. Nothing leaves your machine.
```

**Critical:** the app fetches your DTD/callback, so any URL in your payload that the app must reach
uses the compose service name **`oob:8000`**, not `localhost`. You read the listener from the host as
`localhost:8000`.

## The target API

- `POST /api/import` — imports a product, **echoes the `<name>` element back**, and **returns parser
  warnings/errors**. (In-band reads and error-based extraction live here.)
- `POST /api/subscribe` — registers a subscriber, always replies `Subscription received`, and
  **hides all errors**. (Fully blind — forces out-of-band exfiltration.)

A benign request looks like:

```bash
curl -s -X POST http://localhost:8080/api/import -H 'Content-Type: application/xml' \
  --data-binary '<?xml version="1.0"?><catalog><product><name>Widget</name><price>9.99</price></product></catalog>'
```

## Exercises

Do them in order; each builds on the last. Record each flag and how you triggered it. No solutions
are given here — see `answers/` only after you have tried.

### Exercise 1 — Discovery: prove entity expansion (FLAG 1)

**Scenario.** Before any exploit you must prove the parser expands entities at all. Start with a
harmless **internal** entity — a named macro with a literal value — not an external one.

**Do.** Send an `/api/import` request whose document declares a `DOCTYPE` with one internal entity
(e.g. a `probe` entity whose value is a string you choose), and references that entity inside the
`<name>` element.

**Success condition (FLAG 1).** The response echoes your chosen string back as the imported product
name, proving the parser expanded the entity. In your notes, explain why this does **not** yet prove
external entities are enabled, and what you would send next to test that.

> Do **not** test entity processing with a nested-expansion ("billion laughs") bomb — that is a
> denial-of-service. A single internal entity is all you need.

### Exercise 2 — Classic in-band file read (FLAG 2)

**Scenario.** The importer reflects the `<name>` element. If external entities are enabled, an entity
whose value is a `file://` URI expands to that file's contents — a file-read primitive, just like
directory traversal (Module 07) but delivered through XML.

**Do.**
1. First read a file you can predict to confirm the primitive works (a world-readable system file is
   ideal for a sanity check).
2. Then retrieve the planted application secret at `file:///opt/app/secret/local.txt`.

**Success condition (FLAG 2).** The response contains the planted flag
`WEB200-XXE-INBAND-xxxxxxxx`. Record the full flag and the payload that produced it. In your notes,
state which parser behaviour made this possible.

### Exercise 3 — Error-based extraction (FLAG 3)

**Scenario.** Reflection is a luxury. Here the target file is `file:///opt/app/secret/error.txt`, and
you must get it out **through a parser error message** rather than a direct echo. This requires a
**parameter entity** trick hosted in an **external DTD** on your listener — a self-contained internal
payload will hit the "parameter-entity reference inside a markup declaration" restriction.

**Do.**
1. Write a malicious DTD into `listener/www/` (it is served at `http://oob:8000/<name>.dtd`). The DTD
   must (a) read the target file into a parameter entity, and (b) reference that content inside a
   *second* parameter entity whose `SYSTEM` URI points at a **non-existent path**, so that loading it
   fails and the failure message carries the file contents.
2. Send an `/api/import` request whose internal `DOCTYPE` pulls in your external DTD via a parameter
   entity.

**Success condition (FLAG 3).** The `/api/import` response contains a parser warning/error of the
form `failed to load external entity "...WEB200-XXE-ERROR-xxxxxxxx"`. Record the flag. In your notes,
explain the role of `&#x25;` in your DTD and why the clever part had to live in the external DTD.

### Exercise 4 — Blind out-of-band exfiltration (FLAG 4)

**Scenario.** The subscription endpoint (`POST /api/subscribe`) parses your XML but reflects nothing
and hides every error — fully blind. The only way out is over the network, to the listener you
control. The target file is `file:///opt/app/secret/oob.txt`.

**Do.**
1. Host a malicious external DTD in `listener/www/` that reads the target file into a parameter
   entity and then builds a *second* parameter entity which makes an HTTP request to **your**
   listener (`http://oob:8000/...`) with the file contents placed in the query string, and triggers
   it.
2. Send a `/api/subscribe` request whose `DOCTYPE` loads your external DTD.

**Success condition (FLAG 4).** Your `docker compose logs -f oob` window shows an inbound request
whose query string contains `WEB200-XXE-OOB-xxxxxxxx`. Record the flag. In your notes, explain why
this endpoint cannot be solved by in-band or error-based techniques and why the request had to target
`oob:8000` rather than `localhost`.

### Exercise 5 — XXE as SSRF, then lock it down (TASK A + TASK B, capstone)

**Scenario.** An external entity's URI can be `http://` as easily as `file://`. That turns the XML
parser into a request-forgery engine (Module 10), reachable without any file on disk.

**Do.**
1. **TASK A — SSRF.** Using `/api/import`, craft a payload with an **external general entity** whose
   `SYSTEM` URI is an `http://oob:8000/...` URL of your choosing (pick a distinctive path). Send it.
   Confirm the request lands in your listener log, and observe whether the fetched response body is
   also reflected back to you in the `/api/import` response.
2. **TASK B — defence.** Open `app/app.py`. Identify the exact parser configuration that enables
   every flag in this lab, and write down the precise change (per the parser options, or the library
   you would switch to) that would make **all** of Exercises 1–5 fail. Optionally apply it, rebuild
   (`docker compose up -d --build`), and re-run Exercises 2–5 to confirm they now fail.

**Success condition (TASK A + B).**
- A request with your distinctive path appears in the `oob` listener log, sourced from the app
  container — SSRF proven. Note whether it was in-band (body reflected) or blind (log-only).
- Written notes name the three parser flags responsible and state a single configuration change (or
  library swap) that neutralises the whole lab, with a one-line justification for each.

## Teardown / reset

```bash
# Stop and remove both containers and the network:
docker compose down -v

# Remove the DTDs you authored from your attacker web root (keep the directory):
rm -f listener/www/*.dtd

# Remove the locally built target image (optional):
docker rmi xxe-lab-app:local python:3.12.8-slim-bookworm
```

If you edited `app/app.py` for TASK B and want the original vulnerable target back, `git checkout` it
(or undo your edit) and `docker compose up -d --build` again.
