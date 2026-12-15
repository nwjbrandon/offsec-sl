# Lab: Introduction to Cybersecurity — stand up a local engagement and work the methodology

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 01 · Level 200 (OSCP)

## Goal

Build the smallest complete penetration-testing engagement **on your own machine** and rehearse the
*workflow* every later module reuses: scope it, confirm you can reach the target, enumerate lightly,
and record a finding in report-ready form. You will not run a real exploit here — the skill this
module certifies is the disciplined, documentation-first methodology, not any single attack.

Everything is **local, legal and self-contained**: a pinned **Kali attacker** container and a local,
MIT-licensed, intentionally vulnerable **target** (OWASP Juice Shop) on a private Docker network. The
target is never published to your host or LAN, and you point tools at **nothing else, ever**.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
  On Windows/macOS this is Docker Desktop; on Linux, Docker Engine. A Kali VM also works for the
  attacker side, but the compose file is the intended path because it wires up the private network
  and the target for you.
- About **2 GB of disk** for the two images and a few hundred MB of RAM.
- A text editor on your host. You will create and keep two files **on your host** (not in the repo):
  `engagement-note.md` and `findings.md`. These are your deliverables.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

The script pulls the pinned images, starts both containers on the private network, and prints the
next commands. To do it by hand:

```bash
docker compose up -d
docker compose ps        # both pen200-m01-kali and pen200-m01-target should be "Up"
```

Enter the attacker when you need a shell:

```bash
docker exec -it pen200-m01-kali bash
```

> **Reproducibility / pinning.** The compose file pins `kalilinux/kali-rolling:latest` and
> `bkimminich/juice-shop:v17.1.1`. Because Kali is a *rolling* release, `latest` moves over time. For
> a run you can reproduce exactly, record and pin the digests you actually pulled:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> docker image inspect --format '{{index .RepoDigests 0}}' bkimminich/juice-shop:v17.1.1
> # put each ...@sha256:<hash> into docker-compose.yml's "image:" fields
> ```

## Network diagram

```
  Your host machine (Windows / macOS / Linux)
  +-------------------------------------------------------------+
  |  Docker Engine                                              |
  |                                                             |
  |   private bridge network: pen200-m01-engagement            |
  |   +---------------------------+   +----------------------+  |
  |   | pen200-m01-kali (ATTACKER)|   | pen200-m01-target    |  |
  |   | kalilinux/kali-rolling    |-->| bkimminich/juice-shop|  |
  |   | sleep infinity            |   | listens on tcp/3000  |  |
  |   +---------------------------+   | (NOT published)      |  |
  |            ^                      +----------------------+  |
  +------------|------------------------------------------------+
               |  docker exec -it pen200-m01-kali bash
          you, at a terminal
```

The attacker reaches the target as `pen200-m01-target:3000`. Nothing outside Docker can reach the
target. **In scope: `pen200-m01-target` only.** Everything else — the Docker host, your LAN, the
internet — is out of scope.

## Exercises

Do them in order; each builds on the last. Record every answer, with the command that produced it,
in `engagement-note.md` or `findings.md` on your host. "Success condition" is how you know you are
done. Do not read `answers/` until you have attempted all five.

### Exercise 1 — Write the scoped engagement note (warm-up, do this before touching the target)

Before you send a single request, create `engagement-note.md` on your host and fill in the scope of
this engagement. Treat it as the authorization and rules-of-engagement document.

- **Success condition:** `engagement-note.md` exists and contains, each clearly labelled: the
  engagement name, the tester, an **authorization** statement (you own all in-scope systems), the
  testing **window**, the **in-scope** target named exactly (`pen200-m01-target`, tcp/3000), an
  explicit **out-of-scope** statement (host, LAN, internet, any public IP), the **allowed** and
  **forbidden** techniques, and a **stop condition**. Nothing below may touch anything not listed
  in scope.

### Exercise 2 — Bring the lab up and confirm both roles are running

Start the engagement scaffold and confirm Docker reports both the attacker and the target as
running.

- **Success condition:** `docker compose ps` shows both `pen200-m01-kali` and `pen200-m01-target`
  with state `Up` (or `running`). Record both lines in `engagement-note.md`.

### Exercise 3 — Confirm connectivity to the in-scope target

From inside the attacker container, prove you can resolve and reach the target, and that its web
service answers. (Juice Shop can take several seconds to finish starting — retry if needed.)

- **Success condition:** `engagement-note.md` records (a) the target's IP as resolved on the private
  network, and (b) the **HTTP status code** returned by the target's root URL, which should be `200`.
  Each line names the command that produced it. This is your confirmed-connectivity record.

### Exercise 4 — Light enumeration: what does the target volunteer about itself?

Still from the attacker, interrogate the one in-scope service for anything it discloses about its
stack — response headers, a page title, a version string. Do not attack it; just observe and record.

- **Success condition:** `engagement-note.md` records at least **two** distinct facts the server
  volunteers (for example: an HTTP response header that names the server/framework, and the page
  `<title>` or a version string), each with the exact command used to obtain it.

### Exercise 5 — Record a structured finding (combines everything)

Pick one observation from Exercise 4 that a defender would want to fix (an information-disclosure
issue is the obvious candidate) and write it up in `findings.md` as a single, report-ready finding.

- **Success condition:** `findings.md` contains one finding with all five fields populated and
  correct for your running target: **Title**, **Severity**, **Affected asset**
  (`pen200-m01-target` tcp/3000), **Evidence** (the exact command output that proves it),
  **Reproduction steps**, **Impact**, and **Remediation**. The evidence must match the command
  recorded in Exercise 4. This finding, plus your engagement note, is the deliverable for the module.

## Teardown

When you are finished, remove the containers and the private network:

```bash
./teardown.sh            # or:  docker compose down
```

To also delete the downloaded images and reclaim the disk:

```bash
./teardown.sh --purge    # or:  docker compose down && \
                         #      docker rmi kalilinux/kali-rolling:latest bkimminich/juice-shop:v17.1.1
```

Your `engagement-note.md` and `findings.md` live on your host, so teardown does not touch them —
keep them as the proof you completed the module.
