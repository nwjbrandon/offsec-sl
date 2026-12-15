# Lab: Introduction to Web Applications — map and enumerate a local web range

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 05 · Level 200 (OSCP)

## Goal

Build a complete picture of two web applications **you run and own**, using the exact workflow the
module teaches: read raw HTTP, drive an intercepting proxy, enumerate hidden content, and fingerprint
the stack. You will produce a **web map** (routes, methods, cookies, technologies, trust boundaries)
and collect **five flag values** that each prove you exercised one core skill.

Everything is **local, legal and self-contained**. Three containers sit on one private Docker
network: a pinned **Kali attacker** for CLI tools, a small custom **PHP/Apache portal**
(`pen200-m05-webapp`, which carries the flags), and a pinned **OWASP Juice Shop**
(`pen200-m05-juice`, a realistic single-page app to map). The two web targets are published to
**loopback only** (`127.0.0.1`) so a browser and intercepting proxy on your own machine can reach
them — they are **not** exposed to your LAN or the internet. Point your tools at these two targets and
**nothing else, ever**.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  Docker Desktop on Windows/macOS, Docker Engine on Linux.
- About **2.5 GB of disk** (Kali + a Debian build + the Juice Shop image) and ~1 GB RAM free.
- **An intercepting proxy on your host:** Burp Suite Community **or** OWASP ZAP (both free). You drive
  the browser exercises through it. A browser you can point at a proxy (Burp's bundled Chromium or
  ZAP's bundled browser is easiest).
- A text editor on your host for your deliverable, `web-map.md`. Record every fact with the command or
  click that produced it.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

By hand:

```bash
docker compose up -d --build
docker compose ps        # pen200-m05-kali, pen200-m05-webapp, pen200-m05-juice all "Up"
```

Give **Juice Shop ~20–30 seconds** to finish booting (it is a Node app). Then confirm both targets:

```bash
curl -s -o /dev/null -w 'webapp %{http_code}\n' http://127.0.0.1:8081/
curl -s -o /dev/null -w 'juice  %{http_code}\n' http://127.0.0.1:3000/   # expect 200 each
```

Install the CLI tooling inside Kali (the base image is minimal):

```bash
docker exec -it pen200-m05-kali bash
# inside Kali:
apt-get update && apt-get install -y curl whatweb gobuster feroxbuster ffuf wordlists
# wordlists installs /usr/share/wordlists (dirb/common.txt etc.)
```

**Two access paths — use both:**

- **Browser + proxy (host):** `http://127.0.0.1:8081/` (portal) and `http://127.0.0.1:3000/` (Juice
  Shop), browsed through Burp/ZAP on `127.0.0.1:8080`. Use this for dev tools and request interception.
- **CLI (Kali):** `http://pen200-m05-webapp/` and `http://pen200-m05-juice:3000/`. Use this for
  `curl`, `whatweb`, `gobuster`, `feroxbuster`, `ffuf`.

> **Reproducibility / pinning.** The `webapp` image builds from
> `debian:bookworm-20241202-slim` (a date-pinned base). Juice Shop is pinned to `v16.0.0`. The Kali
> tag is `latest` — a *rolling* release that moves over time. For an exactly reproducible run, pin the
> digests:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' bkimminich/juice-shop:v16.0.0
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # put the ...@sha256:<hash> into docker-compose.yml's "image:" fields
> ```

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +-----------------------------------------------------------------------------+
  |  Browser + Burp/ZAP  --proxy 127.0.0.1:8080-->  loopback-published targets   |
  |        |                                                                     |
  |        |   http://127.0.0.1:8081  -------------------+                       |
  |        |   http://127.0.0.1:3000  ---------------+   |                       |
  |  Docker Engine                                   |   |                       |
  |                                                  v   v                       |
  |   private bridge network: pen200-m05-web                                     |
  |                                                                              |
  |   +------------------------+   +---------------------------+                 |
  |   | pen200-m05-kali        |   | pen200-m05-webapp         |  portal.acme.lab|
  |   | ATTACKER (Kali CLI)    |-->|  80/tcp  PHP/Apache portal |  (flags live here)
  |   | curl/whatweb/gobuster  |   +---------------------------+                 |
  |   | feroxbuster/ffuf       |   +---------------------------+                 |
  |   +------------------------+-->| pen200-m05-juice          |                 |
  |                                |  3000/tcp OWASP Juice Shop |                 |
  |   docker exec -it pen200-m05-kali bash   +----------------+                  |
  +-----------------------------------------------------------------------------+

  In scope: pen200-m05-webapp and pen200-m05-juice ONLY (via loopback from the
  host, or by container name from Kali). Your LAN, the internet and any public
  IP are OUT of scope.
```

## Exercises

Do them in order; each builds the skill the next relies on. Record every answer — with the command or
the proxy action that produced it — in `web-map.md` on your host. "Success condition" is how you know
you are done. There are **five flag values** of the form `FLAG-<KIND>-<hex>` on the `webapp` target;
collecting all five and finishing the map is the capstone. Do not read `answers/` until you have
attempted all six.

### Exercise 1 — Read a raw HTTP request and response

From Kali, make a plain request to the portal and read the **whole exchange**: your request line and
headers, and the server's status line and response headers. Identify the method, the status code, and
every response header the server sends — including the cookie it sets.

- **Success condition:** `web-map.md` records, for `http://pen200-m05-webapp/`: the **request method**
  and **status code**, the **`Server`** and **`X-Powered-By`** values, and the **`Set-Cookie`** header
  (name and attributes). Note in one line which security-relevant cookie attributes
  (`HttpOnly`/`Secure`/`SameSite`) are **present or missing**.

### Exercise 2 — Fingerprint the stack of both apps

Fingerprint `pen200-m05-webapp` and `pen200-m05-juice`. Use header evidence, body markers and a
fingerprinting tool, and (for the SPA) the browser. State the web server, the server-side language or
framework, and any version string for each app.

- **Success condition:** `web-map.md` names, for **each** target: the **web server**, the
  **language/framework**, and a **version or build string**, each attributed to the evidence that
  revealed it (a header, a cookie name, a body marker, or tool output). Note which single HTTP
  **response header** on the portal would disappear if the admin set `ServerTokens Prod`.

### Exercise 3 — Inspect with the browser developer tools, and decode the session cookie

Browse the portal at `http://127.0.0.1:8081/` with dev tools (F12) open. Use the **Network** tab to
see the requests, the **Application/Storage** tab to read the cookie, and view source for developer
comments. The portal's session cookie encodes state on the client — **decode it**.

- **Success condition:** `web-map.md` contains (a) the raw value of the **`session`** cookie as seen in
  the Application tab, (b) its **decoded** contents, and (c) the **cookie flag** (`FLAG-COOKIE-...`)
  recovered from the decoded value. Note in one line why encoding state in a client cookie (rather than
  using an opaque server-side session ID) is a weakness.

### Exercise 4 — Content and directory enumeration

Enumerate the portal's **unlinked** surface. Read `robots.txt` by hand, then brute-force directories
and files with `gobuster`, `feroxbuster` **or** `ffuf`. Two different flags live behind paths you were
never shown: one is **disclosed by `robots.txt`**, the other is **only** found by brute forcing.

- **Success condition:** `web-map.md` records (a) the path(s) listed in **`robots.txt`** and the
  **robots flag** (`FLAG-ROBOTS-...`) retrieved from the disclosed path; (b) a brute-force run (with the
  tool and wordlist named) that discovers an **unlinked directory not mentioned in `robots.txt`**, and
  the **hidden flag** (`FLAG-HIDDEN-...`) inside it. Note the status code each discovered path returned
  and why a `403` would still be worth recording.

### Exercise 5 — Find a flag in a response header

One endpoint on the portal is referenced only in an HTML comment on the home page and returns its
secret in a **response header**, not in the body. Find the endpoint, then read its headers.

- **Success condition:** `web-map.md` records the **endpoint path** (and where you found the reference
  to it), and the **header flag** (`FLAG-HEADER-...`) read from the custom response header that endpoint
  returns. Show the command or dev-tools view that revealed the header.

### Exercise 6 — Intercept and modify a request to break access control (capstone)

Drive the portal's login form through your intercepting proxy. Submit it, **catch the request**, and
read the body. The form sends a hidden `role` field. Change it so the server treats you as an
administrator, forward the modified request, and read the privileged response. Then finish your map.

- **Success condition:** `web-map.md` contains (a) the **original** intercepted `POST /login.php`
  request (method, body, cookie), (b) the **exact modification** you made to reach the admin response,
  and (c) the **admin flag** (`FLAG-ADMIN-...`) from the privileged response. Finish the file as a
  complete, sourced **web map**: for the portal, its routes/methods, cookies and attributes,
  technologies, all **five flags** (each attributed to the skill and command that produced it), and a
  3–5 line summary of the top issues a defender should fix first (client-trusted role, leaky headers,
  insecure cookie, exposed backup, robots disclosure).

## Teardown

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the lab images and reclaim disk:

```bash
./teardown.sh --purge    # or:  docker compose down && \
                         #      docker rmi pen200-m05-webapp:1.0 \
                         #                 bkimminich/juice-shop:v16.0.0 \
                         #                 kalilinux/kali-rolling:latest
```

Your `web-map.md` lives on your host, so teardown does not touch it — keep it as proof you completed
the module and as the input to Module 06 (Common Web Application Attacks).
