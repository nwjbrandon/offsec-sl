# Lab: Tools for the Web Assessor

Course: WEB-200 (Web Attacks with Kali Linux) · Module 01 · Level 200 (OSWA)

## Goal

Drive the web assessor's core toolkit against two targets **on your own machine**: a realistic app
(OWASP Juice Shop) for proxy/intercept/Repeater practice, and a small instrumented site for
deterministic, gradable exercises. You will configure a browser + proxy, tamper requests, run content
discovery, decode a value, and reproduce findings on the command line. You finish holding four tokens
and an organised evidence table:

```
TOKEN 1  content discovery -> the access token inside the unlinked directory ffuf finds
TOKEN 2  decoding          -> the plaintext hidden (encoded) in that directory's page
TOKEN 3  parameter tamper  -> the build token /panel reveals when a parameter is added
TOKEN 4  header tamper      -> the status codes /secure returns without and with a header
```

**This lab is 100% local.** Both targets are bound to `127.0.0.1` only. Never point any tool in this
module at a host, IP or site you do not own. No remote or third-party targets, ever.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` ≥ v2). The lab pulls:
  - `bkimminich/juice-shop:v17.1.1` (pinned) — realistic target on `127.0.0.1:3000`
  - `nginx:1.27-alpine` (pinned) — instrumented target on `127.0.0.1:8081`
- An **intercepting proxy**: Burp Suite Community (pre-installed on Kali) **or** OWASP ZAP (`zaproxy`,
  the FOSS alternative). Either works for every exercise.
- A browser you can point at the proxy — ideally a **dedicated profile** (Firefox) or the proxy's
  built-in browser. Do not use your personal browsing profile.
- Command-line HTTP clients: `curl` (always present) and optionally **HTTPie** (`sudo apt install httpie`).
- A content-discovery fuzzer: **ffuf** (`sudo apt install ffuf`); `gobuster` / `feroxbuster` work too.
- Files shipped beside this README:
  - `docker-compose.yml` — the two local targets.
  - `nginx.conf` + `site/` — the instrumented target (hidden directory + two tamper endpoints).
  - `wordlist.txt` — a small, self-contained content-discovery wordlist (no SecLists required).

Roughly 1 GB of disk for the Juice Shop image on first pull. No special hardware.

## Setup

From this `lab/` directory:

```bash
docker compose up -d                 # pull + start both targets
docker compose ps                    # confirm m01-juice and m01-discovery are Up

# sanity-check both targets answer on loopback
curl -s -o /dev/null -w 'juice     %{http_code}\n' http://127.0.0.1:3000/
curl -s -o /dev/null -w 'discovery %{http_code}\n' http://127.0.0.1:8081/
```

Both should return `200`. Then start your proxy and point the browser at it:

- **Burp Community:** launch → *Temporary project* → *Use Burp defaults*. Proxy listens on
  `127.0.0.1:8080`. Use *Proxy → Open Browser* (its pre-configured Chromium) or set Firefox's proxy to
  `127.0.0.1:8080`.
- **OWASP ZAP:** run `zaproxy`; its proxy listens on `127.0.0.1:8080`. Point the browser there.

The lab targets are plain HTTP, so you do **not** need the proxy CA for these exercises. Install it
anyway (Burp: browse to `http://burp` and download the CA; ZAP: *Options → Network → Server
Certificates*) to practise the step you will need against real HTTPS targets.

## Network diagram

```
   your host (127.0.0.1 only)
   +-------------------------------------------------------------------+
   |                                                                   |
   |   assessment browser ──> proxy 127.0.0.1:8080 ──┐                 |
   |   (Burp Community / OWASP ZAP)                   │                 |
   |        curl / HTTPie / ffuf ────────────────────┤                 |
   |                                                  v                 |
   |            ┌─────────────────────────┐   ┌──────────────────────┐ |
   |            │ m01-juice  :3000         │   │ m01-discovery :8081   │ |
   |            │ OWASP Juice Shop (HTTP)  │   │ nginx + instrumented  │ |
   |            │ realistic app           │   │  /internal-backup/    │ |
   |            └─────────────────────────┘   │  /panel  /secure      │ |
   |                                          └──────────────────────┘ |
   +-------------------------------------------------------------------+
   Nothing is published off-host. Both containers listen on loopback only.
```

## Exercises

Work in order; each builds on the last, and Exercise 6 combines everything.

### Exercise 1 — Proxy a request and read it (warm-up)

Route the assessment browser through your proxy and visit `http://localhost:3000/` (Juice Shop). Let
the site load, then browse to one product so the app issues a REST request.

**Success condition:** in the proxy's **HTTP history** (Burp) / **History** (ZAP) you can locate the
`GET /` request to `localhost:3000` with its `200 OK` response, *and* at least one
`GET /rest/...` or `/api/...` request the page made. You can open either and read the full
request and response headers.

### Exercise 2 — Content discovery on the instrumented target

Point `ffuf` at the discovery target using the shipped `wordlist.txt`. Exactly one of the paths it
reports is an **unlinked directory** that is *not* mentioned in `robots.txt` and *not* linked from the
home page. Find it and open it.

```bash
ffuf -w wordlist.txt -u http://localhost:8081/FUZZ -mc 200,301,302,403
```

**Success condition:** you identify the unlinked directory (returns a redirect/`200`, not in
`robots.txt`), browse to it, and retrieve **TOKEN 1**, the access token printed in that directory's
page (format `BKP-XXXX-XXXX`).

### Exercise 3 — Decode the hidden value (Decoder)

The directory's HTML source contains an encoded "migration note" in a comment. Copy the encoded blob
into your proxy's **Decoder** (Burp) / **Encode/Decode/Hash** (ZAP) and peel off the encoding layers
until you reach readable text.

**Success condition:** you recover **TOKEN 2**, the decoded plaintext (it looks like a short
`name:value?...` hint), and you can state the two encoding layers you removed and in which order.

### Exercise 4 — Parameter tampering with Repeater

The decoded hint from Exercise 3 points at the `/panel` endpoint. Request `http://localhost:8081/panel`
through the proxy, send it to **Repeater**, and modify the request so the server takes its *other*
branch (the hint tells you which **parameter** to add). Send it and read the response.

**Success condition:** from a single Repeater tab you can show the plain `GET /panel` response (no
token) and the tampered request that makes the server return **TOKEN 3**, the build token
(format `TMPR-XXXX-XXXX`).

### Exercise 5 — Header tampering and status codes

Request `http://localhost:8081/secure` through the proxy and observe the status code. The endpoint is
gated on a **request header**, not a parameter. Use Repeater to add the header the server expects
(inspect the `/panel` and `/secure` behaviour and the site's JS comment for the clue, or reason from
the response) and resend.

**Success condition:** you capture **TOKEN 4** — the two status codes `/secure` returns: one *without*
the required header and one *with* it (e.g. `403` then `200`) — and you can name the exact header you
added to flip it.

### Exercise 6 — Reproduce and compare on the command line (capstone)

Combine the skills. Using the browser's **DevTools → Network → Copy as cURL** as a starting point,
reproduce Exercises 4 and 5 entirely from the shell with `curl` (and/or HTTPie). Then load the two
`/secure` responses (the denied one and the allowed one) into the proxy's **Comparer** and diff them.
Finally, write up all four tokens as an organised evidence table.

**Success condition:** you produce (a) working `curl`/HTTPie one-liners that return TOKEN 3 and TOKEN 4
without using the browser, (b) a Comparer (or `diff`) output showing exactly what changed between the
`403` and `200` `/secure` responses, and (c) a short findings table with columns
*path · method · parameter/header changed · status · observation (token)* covering all four tokens.

## Teardown

```bash
docker compose down            # stop and remove both containers and the lab network
# optional: reclaim the pulled images
docker rmi bkimminich/juice-shop:v17.1.1 nginx:1.27-alpine
```

Also undo the browser changes: turn the proxy off in your browser profile (or close the proxy's
built-in browser), and remove the proxy CA from any trust store where you installed it if you used a
shared profile.
