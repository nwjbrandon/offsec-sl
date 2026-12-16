# Lab: Common Web Application Attacks — from a parameter to a shell

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 06 · Level 200 (OSCP)

## Goal

Take the web map you learned to build in Module 05 and turn it into a **foothold**. Against a web app
**you run and own**, you will exploit the four server-side classes that most often yield code
execution — **directory traversal**, **file inclusion (LFI/RFI)**, **malicious file upload**, and **OS
command injection** — escalate a read primitive to a shell, and collect **six flag values** that each
prove one skill.

Everything is **local, legal and self-contained**. Three containers sit on one private Docker network:
a pinned **Kali attacker** (`pen200-m06-kali`, also used to *host* the RFI payload from a box you
control), a small custom **PHP/Apache app** (`pen200-m06-webapp`, which carries all the flags), and a
pinned **DVWA** (`pen200-m06-dvwa`, a realistic second target for practising at selectable security
levels). The web targets are published to **loopback only** (`127.0.0.1`) so a browser and
intercepting proxy on your own machine can reach them — they are **not** exposed to your LAN or the
internet. Point your tools at these two targets and **nothing else, ever**.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  Docker Desktop on Windows/macOS, Docker Engine on Linux.
- About **3 GB of disk** (Kali + a Debian build + DVWA) and ~1 GB RAM free.
- Optional but recommended: **Burp Suite Community** or **OWASP ZAP** on your host for the upload
  interception exercise (the same proxy skill from Module 05).
- A text editor on your host for your deliverable, `foothold.md`. Record every flag with the exact
  command or proxy action that produced it.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

By hand:

```bash
docker compose up -d --build
docker compose ps        # pen200-m06-kali, pen200-m06-webapp, pen200-m06-dvwa all "Up"
```

Confirm both targets answer:

```bash
curl -s -o /dev/null -w 'webapp %{http_code}\n' http://127.0.0.1:8086/
curl -s -o /dev/null -w 'dvwa   %{http_code}\n' http://127.0.0.1:8088/   # 200 / 302 are both fine
```

Install the CLI tooling inside Kali (the base image is minimal); this is also where you host the RFI
payload:

```bash
docker exec -it pen200-m06-kali bash
# inside Kali:
apt-get update && apt-get install -y curl netcat-traditional python3 ffuf gobuster seclists
```

**DVWA first run:** browse `http://127.0.0.1:8088`, click **Create / Reset Database**, log in as
`admin` / `password`, then set **DVWA Security** to **Low** to begin and raise it to **Medium**/**High**
to practise bypasses.

**Two access paths — use both:**

- **CLI (Kali):** `http://pen200-m06-webapp/` and `http://pen200-m06-dvwa/`. Use this for `curl`,
  `ffuf`, `nc`, and for hosting the RFI payload with `python3 -m http.server`.
- **Browser + proxy (host):** `http://127.0.0.1:8086/` (portal) and `http://127.0.0.1:8088/` (DVWA),
  browsed through Burp/ZAP on `127.0.0.1:8080`. Use this for the upload interception exercise.

> **Reproducibility / pinning.** The `webapp` image builds from `debian:bookworm-20241202-slim` (a
> date-pinned base). The Kali and DVWA tags are *rolling* (`latest`) and move over time. For an exactly
> reproducible run, pin the digests:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/digininja/dvwa:latest
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # put the ...@sha256:<hash> into docker-compose.yml's "image:" fields
> ```

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +-----------------------------------------------------------------------------+
  |  Browser + Burp/ZAP  --proxy 127.0.0.1:8080-->  loopback-published targets   |
  |        |                                                                     |
  |        |   http://127.0.0.1:8086  -------------------+                       |
  |        |   http://127.0.0.1:8088  ---------------+   |                       |
  |  Docker Engine                                   |   |                       |
  |                                                  v   v                       |
  |   private bridge network: pen200-m06-web                                     |
  |                                                                              |
  |   +------------------------+   +---------------------------+                 |
  |   | pen200-m06-kali        |   | pen200-m06-webapp         |  support.acme.lab
  |   | ATTACKER (Kali CLI)    |-->|  80/tcp  PHP/Apache app    | (ALL flags here)|
  |   | curl/ffuf/nc +         |   |  traversal/LFI/RFI/upload  |                 |
  |   | python3 http.server    |   |  /command injection        |                 |
  |   | (hosts RFI payload)    |   +---------------------------+                 |
  |   +------------------------+-->| pen200-m06-dvwa           |                 |
  |                                |  80/tcp  DVWA (practice)   |                 |
  |   docker exec -it pen200-m06-kali bash   +----------------+                  |
  +-----------------------------------------------------------------------------+

  In scope: pen200-m06-webapp and pen200-m06-dvwa ONLY (via loopback from the
  host, or by container name from Kali). Your LAN, the internet and any public
  IP are OUT of scope. Host the RFI payload ONLY on pen200-m06-kali.
```

## Exercises

Do them in order; each builds the skill the next relies on. Record every answer — with the command or
proxy action that produced it — in `foothold.md` on your host. "Success condition" is how you know you
are done. There are **six flag values** of the form `FLAG-<CLASS>-<hex>` on the `webapp` target;
collecting all six and writing the foothold path is the capstone. Do not read `answers/` until you have
attempted all six.

The portal's features are linked from its home page (`http://pen200-m06-webapp/`): a download endpoint
(`download.php?file=`), an article viewer (`include.php?file=`), a connectivity check (`ping.php?host=`)
and an avatar upload (`upload.php`). Each hides a different flaw.

### Exercise 1 — Directory traversal: read a file outside the web root

The download endpoint serves files from a fixed directory. Determine whether it lets you escape that
directory, then read two files the application never intended to serve: the system password file, and a
protected flag file stored at `/opt/secrets/traversal.flag` (outside the web root; it is never served
by a normal request).

- **Success condition:** `foothold.md` shows (a) the request that returns the contents of `/etc/passwd`
  through the download endpoint, and (b) the **traversal flag** (`FLAG-TRAVERSAL-...`) read from
  `/opt/secrets/traversal.flag`. Note the `../` depth you needed and one encoded variant you would try
  if a filter stripped `../`.

### Exercise 2 — LFI: read source and recover a hard-coded secret

The article viewer loads pages with PHP's `include()`. Confirm it is a **local file inclusion** (not
just a file read), then use the right PHP wrapper to obtain the **source code** of the application's
`config.php` — reading it directly would execute it and show nothing. A secret is hard-coded in that
source.

- **Success condition:** `foothold.md` shows (a) a request proving LFI (e.g. the viewer disclosing
  `/etc/passwd`), (b) the wrapper request that returns `config.php`'s source, and (c) the **LFI flag**
  (`FLAG-LFI-...`) recovered from that source. State in one line why `include()` is more dangerous than
  the read in Exercise 1.

### Exercise 3 — File upload: plant and execute a web shell

The avatar uploader claims to accept images only. Work out what it actually validates, bypass it to
upload a minimal PHP **web shell**, then execute operating-system commands through the uploaded file to
read the protected flag at `/opt/secrets/upload.flag`.

- **Success condition:** `foothold.md` shows (a) the upload request that bypassed the validation (name
  the check you defeated), (b) the URL of the uploaded shell and a command executed through it (e.g.
  `id`), and (c) the **upload flag** (`FLAG-UPLOAD-...`) read via the shell. Confirm the upload
  directory actually executes PHP (show the proof you used).

### Exercise 4 — Command injection: run a command through a parameter

The connectivity check pings a host you supply. Determine whether your input reaches a shell, then
inject an additional command to read the protected flag at `/opt/secrets/cmdi.flag`.

- **Success condition:** `foothold.md` shows the request that injects a command and returns the
  **command-injection flag** (`FLAG-CMDI-...`). Also show one way you would **confirm** the injection if
  the command's output were *not* reflected in the response (a blind technique), and name the shell
  metacharacter you used to break out.

### Exercise 5 — RFI: execute a payload you host

The article viewer will include a **remote URL** because the lab's PHP has `allow_url_include` enabled.
From the Kali container (a machine you control, inside the lab network — **never** anything external),
host a PHP payload over HTTP and make the viewer fetch and execute it to read the protected flag at
`/opt/secrets/rfi.flag`.

- **Success condition:** `foothold.md` shows (a) the payload you hosted and the command that served it
  from `pen200-m06-kali`, (b) the viewer request that includes your remote URL and executes it, and
  (c) the **RFI flag** (`FLAG-RFI-...`). State the single PHP setting that makes RFI possible and its
  secure default.

### Exercise 6 — Capstone: chain LFI to an interactive reverse shell, then transfer the skill

Combine what you have. The portal writes every request's `User-Agent` into the Apache access log, and
the article viewer can `include()` that log. **Poison** the log with PHP, include it to get code
execution **without** RFI or an upload, and upgrade that to an **interactive reverse shell** caught on
a listener in the Kali container. Then prove the technique transfers: reproduce **one** class of your
choice (traversal/LFI, upload, or command injection) against **DVWA at Medium security**, noting what
changed versus Low.

- **Success condition:** `foothold.md` contains (a) the two requests of the log-poisoning chain (the
  poisoning request and the include that runs a command), (b) evidence of an **interactive reverse
  shell** from `webapp` to your Kali listener (e.g. `id` and `hostname` run in the caught session), and
  (c) a short reproduction of one attack class against **DVWA at Medium**, describing the extra step
  Medium required. Finish `foothold.md` as a complete, sourced **foothold write-up**: for each of the
  six flags, the class, the request/payload, and the sink that made it possible; plus a 4–6 line
  summary of the top fixes a defender should apply first (allowlist file access, no `include()` of
  input + `allow_url_include=Off`, upload allowlist + store outside web root, argument-array exec, least
  privilege).

## Teardown

```bash
./teardown.sh            # or:  docker compose down
```

Any web shell you uploaded lived only inside the `webapp` container and is destroyed here; a fresh
`setup.sh` gives a clean target. To also delete the lab images and reclaim disk:

```bash
./teardown.sh --purge    # or:  docker compose down && \
                         #      docker rmi pen200-m06-webapp:1.0 \
                         #                 ghcr.io/digininja/dvwa:latest \
                         #                 kalilinux/kali-rolling:latest
```

Your `foothold.md` lives on your host, so teardown does not touch it — keep it as proof you completed
the module and as a template for the web foothold section of a real engagement report.
