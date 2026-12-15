# Lab: Introduction to Security Assessments

Course: PEN-103 (Kali Linux Revealed) · Module 11 · Level 100 (KLCP)

## Goal

Walk a complete, **authorized, non-intrusive** security assessment from end to end — the workflow,
not the exploitation. Against a deliberately vulnerable web application you stand up on your own
machine, you will: write a scope / rules-of-engagement (RoE) document, confirm you are pointed only at
the in-scope host, enumerate its services with `nmap`, fingerprint the web stack with `whatweb` /
`curl` / `nikto`, turn your observations into a rated, evidence-backed **findings table**, and finally
assemble a one-page **assessment report**. Every exercise ends in a concrete, checkable deliverable: a
completed document, a confirmed IP, a named service and port, a findings table with real evidence, and
a report with all five sections.

This is the course-closing module, so it ties PEN-103 together: you are using the Kali box you learned
to install, configure, secure and script (Modules 04-09), running it with the authorization discipline
of Module 10, to do the job Kali exists for.

> **This lab stops at enumeration and analysis — on purpose.** You will NOT log in, brute-force,
> inject or exploit anything. That is a vulnerability-assessment posture (and PEN-200's job begins
> where this lab ends). Keeping it non-intrusive also keeps it unambiguously safe and legal.

Everything is **local and self-contained**: your Kali attacker box and a vulnerable target container,
on a private Docker network you own. Nothing is published to your host and nothing leaves your machine.
The target is OWASP Juice Shop — an MIT-licensed application that is *intentionally* insecure and
designed exactly for this kind of practice.

> **LEGAL — read once.** Every command in this lab is aimed at a container **you own** on a private
> network **you control**. That is what makes it legal. Never point `nmap`, `nikto`, `whatweb` or any
> other tool at a machine, IP or URL you do not own and have written permission to test.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this means Docker Desktop; on Linux, Docker Engine.
- **Outbound internet access at build time only** — to build the Kali image (it installs `nmap`,
  `whatweb`, `nikto`, `curl`, `dnsutils`) and to pull the pinned target image. After that the
  exercises run entirely on the private lab network.
- About **2.5 GB of disk** (Kali image + tools + the target image) and ~1.5 GB RAM.
- A text file on your host, `findings.txt`, where you record each answer as you go — **or** keep your
  deliverables inside the Kali box at `/root/engagement` (recommended; copy them out before teardown
  if you want to keep them).

> **Kali VM fallback.** If you prefer, run the attacker commands from a Kali **VM** (Module 04) instead
> of the `kali` container: install `nmap whatweb nikto curl` in the VM, start **only** the `target`
> service (`docker compose up -d target`), find the target's address, and point the VM's tools at it.
> The workflow is identical. Snapshot the VM first if you like, though this lab changes nothing on the
> attacker box.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

That builds the Kali attacker image, pulls and starts the pinned target, and waits for the web app to
come up. Then enter the attacker box:

```bash
docker exec -it pen103-m11-kali bash
```

By hand instead of the script:

```bash
docker compose up -d --build
# wait ~15s for Juice Shop to boot, then:
docker exec -it pen103-m11-kali bash
```

Inside, your workspace is `/root/engagement`. Fill-in templates for your deliverables are provided on
your host at `lab/templates/` — copy their contents into files inside the box as the exercises direct
(e.g. create `/root/engagement/scope.md` and `/root/engagement/report.md`).

> **Reproducibility / pinning.** The attacker image builds `FROM kalilinux/kali-rolling:latest` and the
> target is pinned to `bkimminich/juice-shop:v15.0.0`. Kali is a *rolling* release, so `latest` moves
> over time; for a run you can reproduce exactly, record and pin the digests you pulled:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> docker image inspect --format '{{index .RepoDigests 0}}' bkimminich/juice-shop:v15.0.0
> # -> put each ...@sha256:<hash> in the Dockerfile / compose file to pin exactly
> ```
> Exact header strings and the app's version banner depend on the pinned tag, so your findings are
> described by **method** (what to look for) rather than by a fixed byte string.

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +----------------------------------------------------------------------+
  |  Docker Engine                                                       |
  |                                                                      |
  |   private bridge network  pen103-m11-net   (172.30.0.0/24)           |
  |   +--------------------------------------------------------------+   |
  |   |                                                              |   |
  |   |  kali  (hostname kali-assess)        target (hostname target)|   |
  |   |  172.30.0.10                         172.30.0.20             |   |
  |   |  built FROM kali-rolling (pinned)    OWASP Juice Shop (pinned)|   |
  |   |  nmap/whatweb/nikto/curl             HTTP :3000               |   |
  |   |  PID1: sleep infinity                (IN SCOPE)              |   |
  |   |  (OUT of scope as a target)                                  |   |
  |   |        |                                                     |   |
  |   |        |  authorized, non-intrusive enumeration  --------->  |   |
  |   +--------|-----------------------------------------------------+   |
  |            ^  docker exec -it pen103-m11-kali bash                   |
  +------------|---------------------------------------------------------+
               |
            you, at a terminal   (no ports published to the host;
                                  internet used only at build/pull time)
```

## Exercises

Record each answer/deliverable in `findings.txt` on your host, or in files under `/root/engagement`
inside the box. "Success condition" is how you know you got it right. All commands run **inside** the
Kali box (`docker exec -it pen103-m11-kali bash`) unless they start with `docker`. Do the exercises
**in order** — each phase feeds the next. Keep everything **non-intrusive**. Do not read `answers/`
until you have attempted all six.

### Exercise 1 — Scope and authorize the engagement (Phase 0)

Before running any tool, write your rules of engagement. Copy `lab/templates/roe-template.md` into
`/root/engagement/scope.md` and fill in **every** field for this lab. It must:

- name the single **in-scope** host (the target web app) and nothing else;
- explicitly place the **Kali box, your host laptop, your LAN and all third parties out of scope**;
- list only **non-intrusive** allowed activities (host discovery, port scanning, web fingerprinting)
  and explicitly forbid exploitation, login/brute-force and denial-of-service;
- include a testing window, a stop condition, data-handling and an authorization statement.

- **Success condition:** `/root/engagement/scope.md` exists with all ten template fields completed; it
  names exactly one in-scope host, and it explicitly excludes the Kali attacker box and your own
  network. You can state, in one sentence, what you are and are not permitted to do.

### Exercise 2 — Confirm the in-scope target (don't scan the wrong thing)

Resolve the in-scope host to its address and confirm your own address, so you can prove you will scan
**only** what scope allows.

1. Resolve the in-scope hostname to its IP (`getent hosts target`).
2. Show your own interface address(es) (`ip -brief address show`).
3. Write down which address is **in scope** and which is **out of scope**.

- **Success condition:** `findings.txt` records the target's lab IP, your Kali box's lab IP, and a
  one-line note stating that only the target IP is in scope. The target IP you record is the one every
  later exercise is aimed at.

### Exercise 3 — Enumerate the target's services (Phase 1→2)

Run a service/version scan of the in-scope host and identify what is listening.

- Use `nmap` with host-up assumption and version detection against `target`.
- From the output, identify the open TCP **port**, the **service** and the detected **version/stack**.

- **Success condition:** `findings.txt` records the open TCP port number, the service name, and the
  detected application stack (framework). Include the exact `nmap` command you ran.

### Exercise 4 — Fingerprint the web service (Phase 2, analysis)

Deepen the enumeration of the web service you just found, without logging in or attacking it.

1. Fingerprint the app with `whatweb` against its URL.
2. Fetch the raw HTTP response headers yourself with `curl -sSI`.
3. From both, record: the **application name/title**, the **framework/server** it reveals, and at
   least **two security-relevant headers that are present or missing** (e.g. is the service plain HTTP
   with no `Strict-Transport-Security`? Is there a `Content-Security-Policy`?).

- **Success condition:** `findings.txt` records the application name, the framework/server fingerprint,
  and at least two header observations (present or missing), each with the command that produced it.

### Exercise 5 — Build a rated, evidence-backed findings table (Phase 2, VA deliverable)

Turn your observations into findings. Run a safe automated web-server check for extra raw material,
then catalogue findings.

- Run `nikto -host http://target:3000 -nointeractive` and skim its output.
- Build a findings table with **at least 3 rows**. Each row must have: an **ID** (F-01, …), a **title**,
  a **severity** (Low / Medium / High, with a one-line justification), and **evidence** (the exact
  command output or header that proves it).
- Every finding must trace back to something you actually observed in Exercises 3-5 — no invented
  issues, no issues that would require exploitation to confirm.

- **Success condition:** `findings.txt` (or a file in `/root/engagement`) contains a findings table of
  ≥3 rows, each with ID, title, severity (+justification) and reproducible evidence. At least one
  finding comes from the header/fingerprint analysis and at least one from the service enumeration.

### Exercise 6 — Capstone: write the assessment report (Phase 3)

Assemble the one-page report that is the real deliverable. Copy `lab/templates/report-template.md` into
`/root/engagement/report.md` and complete all five sections:

1. **Executive summary** — 2-4 plain-English sentences (what you tested, how many issues by severity,
   overall risk).
2. **Scope & methodology** — drawn from Exercise 1, stating the test was non-intrusive.
3. **Findings** — your table from Exercise 5, ordered **highest severity first**.
4. **Recommendations** — a concrete fix for **every** finding.
5. **Appendix** — the exact commands/output so the client could reproduce you.

Finally, confirm you stayed in scope: re-read `scope.md` and verify every command you ran named only
`target` (no out-of-scope host was ever touched).

- **Success condition:** `/root/engagement/report.md` contains all five sections; the findings are
  ordered by severity; every finding has a matching recommendation; the scope and methodology match
  `scope.md`; and you can confirm no out-of-scope host was contacted during the whole engagement.

## Teardown / reset

From this `lab/` directory, on your host:

```bash
./teardown.sh            # stops and removes both containers + the private network
# or, to also delete the locally built Kali image:
./teardown.sh --purge
```

Teardown removes the containers and the private network, and with them everything under
`/root/engagement` — which is deliberate: destroying engagement data at the end is part of good
assessment hygiene (Module 10). If you want to keep your `scope.md` / `report.md`, copy them out of the
container first:

```bash
docker cp pen103-m11-kali:/root/engagement ./my-engagement   # run on your host, BEFORE teardown
```

To start fresh, run `./setup.sh` again. If you used the Kali VM fallback, nothing on the VM was changed
(the lab only reads from the target), so no rollback is needed — just stop the `target` container.
