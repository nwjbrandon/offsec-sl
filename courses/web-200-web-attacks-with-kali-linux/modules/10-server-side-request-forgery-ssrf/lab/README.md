# Lab: Server-Side Request Forgery (SSRF)

Course: WEB-200, Module 10 · Level 200 (OSWA)

## Goal

Confirm SSRF against a deliberately vulnerable URL-preview/webhook service, both **in-band** and
**blind**; use it for **internal reconnaissance**; read an **internal-only service**; reach a **mock
cloud metadata** endpoint and lift its (fake) credentials; and defeat two naive **SSRF filters**.
Everything runs on the local Docker network — the lab never contacts a real cloud provider or any
third-party host.

**Flags / success values:**

- Internal service secret: `WEB200-SSRF-INTERNAL-7b3f9c2e`
- Mock IMDS credential (`SecretAccessKey`): `WEB200-SSRF-IMDS-a91c47f0`
- Blind confirmation: your uniquely named callback appears in the OOB listener log.

## Requirements

- Docker and Docker Compose.
- `curl` on the host (optionally Burp Suite / ffuf for fuzzing at scale). `python3` for URL-encoding
  helpers. The whole lab is solvable with `curl` alone.
- Ports `127.0.0.1:8080` and `127.0.0.1:9001` free on the host. (If another module's lab is running
  on 8080, stop it first — run one lab at a time.)

## What is reachable, and from where

This is the crux of SSRF — the server reaches things you cannot.

```
  YOUR HOST                         Docker network "backend" (internal: true, 169.254.169.0/24)
  ---------                         -------------------------------------------------------------
  curl ─▶ 127.0.0.1:8080  ──▶  [ fetcher ]  ──server-side fetch──▶  internal:5000     (hidden)
          (the target)            m10-fetcher                       169.254.169.254:80 (hidden IMDS)
  curl ─▶ 127.0.0.1:9001  ◀──  [  oob   ]  ◀──callbacks/redirects──┘
          (your listener)         m10-oob
```

- From the host you can only reach **fetcher** (`:8080`) and your **oob** listener (`:9001`).
- `internal` and `metadata` publish **no** ports — `curl http://internal:5000` or
  `curl http://169.254.169.254` from your host will fail. They are reachable **only through the
  fetcher**, which is the point.
- Payloads execute **inside the fetcher container**, so use names it can resolve:
  `http://internal:5000/…`, `http://169.254.169.254/…`, `http://oob:9001/…` — not the host-published
  `localhost:PORT` addresses.

## Setup

From this `lab/` directory:

```bash
# 1. Build and start everything (filter OFF by default = raw SSRF).
docker compose up -d --build

# 2. Sanity checks from the host:
curl -s http://localhost:8080/          # LinkForge help page (FILTER_MODE: off)
curl -s http://localhost:9001/_log       # your OOB listener (no callbacks yet)

# 3. Confirm the hidden services are NOT directly reachable from your host (both should FAIL):
curl -s --max-time 3 http://internal:5000/secret ; echo "(expected: failure)"
curl -s --max-time 3 http://169.254.169.254/      ; echo "(expected: failure)"
```

The filter exercises need the fetcher restarted in a different mode:

```bash
FILTER_MODE=deny  docker compose up -d --force-recreate fetcher   # Exercises 6, 8
FILTER_MODE=allow docker compose up -d --force-recreate fetcher   # Exercise 7
FILTER_MODE=off   docker compose up -d --force-recreate fetcher   # back to raw SSRF
```

Check the current mode any time with `curl -s http://localhost:8080/` (it prints `FILTER_MODE:`).

A URL-encoding helper you will reuse:

```bash
enc() { python3 -c "import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))" "$1"; }
```

## Exercises

Do these in order; each builds on the last. Record every flag and the exact request that produced it.

### Exercise 1 — Prove the fetch happens on the server

Using the **in-band** endpoint `/fetch?url=`, make the fetcher request a URL on your **oob** listener,
then read the listener log.

- **Success:** the `/fetch` response reflects your listener's reply, **and** the entry in
  `http://localhost:9001/_log` is sourced from the fetcher's container IP (e.g. `src=172.x.x.x`), not
  from your host. Explain in one line why that source IP matters.

### Exercise 2 — Confirm blind SSRF out-of-band

The `/webhook?url=` endpoint fires the request but returns only `accepted`. Trigger it against a
**uniquely named** path on your listener (so you can pick your callback out of the log).

- **Success:** `accepted` is the only response body, yet your unique path appears in the OOB log. State
  why this proves SSRF despite seeing no fetched content.

### Exercise 3 — Internal port scan

Through `/fetch`, probe several ports on the `internal` host (try at least `22`, `80`, `5000`, `6379`,
`9999`). Compare what comes back for each.

- **Success:** produce a short table classifying each port as **open** (real HTTP response),
  **closed** (connection refused), or **filtered/timeout**, and identify the one open port. Explain
  which field of the `/fetch` output let you tell them apart.

### Exercise 4 — Read the internal-only service

Enumerate the open internal service's endpoints, then read its secret — a service you could not reach
directly in Setup step 3.

- **Success:** retrieve `internal_secret=WEB200-SSRF-INTERNAL-7b3f9c2e` through the fetcher.

### Exercise 5 — Reach the mock metadata endpoint

Walk the metadata tree at `http://169.254.169.254/latest/meta-data/…`: find the IAM role name, then
read that role's credentials.

- **Success:** retrieve the credential JSON whose `SecretAccessKey` is `WEB200-SSRF-IMDS-a91c47f0`.
  Note which IMDS version this models and why a GET-only SSRF succeeds against it.

### Exercise 6 — Bypass the denylist with a redirect

Restart the fetcher with `FILTER_MODE=deny`. Confirm a direct request to the metadata IP is now
**refused**. Then reach the metadata credentials anyway by sending the fetcher to your **oob**
listener's redirect helper (`/r?to=<url-encoded target>`), which answers `302 Location: <target>`.

- **Success:** the direct request returns `REFUSED by filter (deny)`, but the redirected request
  returns the `SecretAccessKey` flag. Explain in one line why the filter missed it.

### Exercise 7 — Bypass the substring allowlist

Restart with `FILTER_MODE=allow` (the fetcher now requires the string `imagecache.lab` to appear in
the URL). Confirm a plain metadata request is refused, then satisfy the check while still connecting to
the metadata (or internal) host — using a URL fragment (`#imagecache.lab`), a query parameter, or
userinfo (`imagecache.lab@…`).

- **Success:** a URL that "contains" `imagecache.lab` returns the metadata/internal flag even though
  the connection never went to any `imagecache.lab` host. State which URL component you abused and why
  it is not sent to (or not honoured by) the destination.

### Exercise 8 — Capstone: read the internal secret through the filter

Keep `FILTER_MODE=deny` (which blocks the substring `internal`). Combine what you learned: use the
redirect helper to make the fetcher read `http://internal:5000/secret` despite the filter. For extra
credit, confirm the same request via the **blind** `/webhook` endpoint and show the callback in the OOB
log.

- **Success:** `WEB200-SSRF-INTERNAL-7b3f9c2e` retrieved in-band while `FILTER_MODE=deny` is active,
  and (extra credit) a matching blind callback recorded in the listener log. Write two sentences on how
  you would have stopped this on the server side.

## Teardown / reset

```bash
# Stop and remove containers, networks, and the build volumes:
docker compose down -v

# To reset mid-lab (fresh listener log, filter back to off):
FILTER_MODE=off docker compose up -d --force-recreate
```

Remove the built image if you want the space back: `docker image rm web200-m10-fetcher:local`.

> Safety: every service binds to `127.0.0.1` or to an `internal: true` Docker network. The metadata
> container only *imitates* `169.254.169.254` locally. Do not expose these containers on any other
> interface, and never point the techniques at a system you do not own.
