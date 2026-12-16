# Lab: Linux Server-Side Attacks — Detection

Course: SOC-200, Module 08 · Builds on Module 07's Linux endpoint telemetry model (processes, users,
`/var/log`, journald, **auditd**) and the kill-chain position from Modules 01/03.

This lab is **build-then-detect** and **defensive**. In **local Docker containers you own** (pinned
images) you generate *benign* telemetry that has the **same shape** as each server-side-attack family in
`content.md`, then you find and triage it. Where running a live stand-in is awkward (the auditd execve
half needs a host whose kernel runs auditd), you triage **synthetic sample logs** in `samples/` instead.
Every exercise's success condition is **a record you located or a detection you wrote and fired** — never
a service you left compromised.

> **Legal / safety scope.** Everything runs in **local Docker containers on a host you own**, or against
> the `samples/` files. All lab network bindings are **`127.0.0.1` only**; nothing is exposed off your
> machine and nothing is uploaded. The provided scripts are **defensive**: they drive your own lab with
> *harmless* actions (a few wrong SSH passwords then the right one; a **benign marker** "webshell" whose
> only payload is `echo`; a shell wired to a listener **you** run on localhost). **No working exploit,
> brute-force tool or reverse shell is shipped.**

## Goal

Prove you can: confirm the telemetry is actually live; generate benign telemetry of each family and
locate exactly what you made; triage mixed logs to separate real compromise from scanner noise and benign
administration; correlate the **request** (access log) with its **execution** (auditd) and its
**callback** (socket); and assemble a **technique → artefact → data source → detection → mitigation**
matrix, honestly marking which rows you **reproduced** and which are **[reasoned from samples]**.

## Requirements

Host (pick what your machine can run):

- **Docker Engine 27.x + Compose v2** on a Linux host or VM you own, for the AUTH-log and WEB-log halves.
- For the **auditd execve** half: a throwaway **Linux VM/host you own** running `auditd` (audit 3.x),
  serving the benign site locally. Snapshot it first. Auditd watches the **host kernel's** syscalls, so
  a Docker-only setup on macOS/Windows cannot show container execve records faithfully — hence the samples.
- **No Linux/auditd host?** Every triage exercise can be completed against the `samples/` logs with any
  text editor / `grep` / `awk`. The success conditions are written so the sample path is first-class.

Software (pin these):

- Images pinned in `docker-compose.yml`: **`php:8.2.26-fpm-alpine3.21`**, **`debian:12.8-slim`**.
- **auditd / audit 3.x**, **`ausearch`/`aureport`**, **`ss`**, **`curl`**, optionally **`sshpass`**.

Provided files (this directory — **defensive only**):

```
lab/
  docker-compose.yml               # pinned, localhost-only web + sshd containers
  www/
    index.php, about.php           # the benign site "manifest" (the only files that belong)
  configs/
    audit-ssa.rules                # auditd rules: execve, web-root watch, outbound connect
  scripts/
    gen-benign-telemetry.sh        # emit BENIGN telemetry of each family (tagged LABSIM-SSA)
    triage.sh                      # READ-ONLY detection queries (live or against samples/)
  samples/
    auth.log                       # synthetic sshd auth log (noise + one brute-force success)
    nginx-access.log               # synthetic combined access log (scan noise + the exploit that landed)
    nginx-error.log                # synthetic error log (correlates the exploit)
    auditd-execve.log              # synthetic `ausearch -i` output (benign + the RCE/webshell/revshell)
    webshell-benign.php            # BENIGN marker "webshell" (echo only; ignores all input)
```

## Network / host diagram

```
   Your host (you own it)
        │  snapshot the auditd VM before starting
        ▼
  ┌─────────────────────────────────────────────────────────────┐
  │  127.0.0.1 only — nothing exposed off the host                │
  │   ssa-web  (php 8.2.26)   127.0.0.1:8080   -> access/error log │
  │   ssa-sshd (debian 12.8)  127.0.0.1:2222   -> auth log         │
  │   [auditd VM]  audit-ssa.rules -> execve / webroot / connect   │
  └─────────────────────────────────────────────────────────────┘
        OR (no auditd host):  samples/*  ->  text triage via scripts/triage.sh
```

## Honest limitations

- **Auditd needs a real kernel.** On Docker Desktop (macOS/Windows) the engine runs in a VM and
  per-container auditd execve capture is unreliable. Run the auditd exercises on a Linux VM you own, or
  use `samples/auditd-execve.log`. This is called out again where it bites.
- The containers reliably produce the **auth** and **web** telemetry; the **auditd** and **outbound
  socket** halves are covered by the samples and by the localhost reverse-shell *shape* in the generator.

## Exercises

Ordered easy → hard. Each gives a scenario and a measurable success condition; no solutions here (see
`../answers/`).

### Exercise 1 — Prove the telemetry is live

Scenario: you cannot detect what was never recorded.

1. `docker compose up -d`; confirm both containers are up and that a request (`curl 127.0.0.1:8080`) and
   an SSH attempt appear in `docker compose logs`.
2. On your auditd host: load `configs/audit-ssa.rules` (`auditctl -R configs/audit-ssa.rules`) and verify
   with `auditctl -l`. Run `id` and confirm an `execve` record appears via `ausearch -k exec -i`.

**Success:** you can show, for each source — {sshd auth log, nginx access log, nginx error log, auditd
`exec` key, auditd `webroot` key} — a live example line, and explain why an un-configured auditd (**no
execve rule**) means the RCE signal is simply absent — `NOT-SET` is not `safe`.

### Exercise 2 — Generate and find benign telemetry

Scenario: create one benign artefact of each family and prove you can locate exactly what you made.

1. `./scripts/gen-benign-telemetry.sh`.
2. Triage with `./scripts/triage.sh auth <authlog>`, `./scripts/triage.sh web <accesslog>`, and (auditd
   host) `./scripts/triage.sh exec`.

**Success:** you locate the four benign artefacts the generator produced — the **failed-then-accepted**
SSH pattern, the **off-manifest** `/uploads/status.php` access-log hit, the **web-root write** of that
file (auditd `webroot`), and the **execve** it caused (parent = the web server) plus the localhost
reverse-shell **socket** (`ss -tnp`) — and name, for each, the field that gives it away. All carry the
`LABSIM-SSA` marker.

### Exercise 3 — SSH brute force ending in success (samples or live)

Scenario: triage `samples/auth.log`, which mixes scanner noise with one real compromise.

**Success:** you identify the **source IP whose failed-login burst ends in an `Accepted`**, give the
account and the failure count, and explain why the three-attempt `invalid user` burst from the other IP is
*not* the compromise. State the one-line mitigation.

### Exercise 4 — Scan noise vs. an exploit that landed (samples or live)

Scenario: `samples/nginx-access.log` is full of exploit-shaped requests; only one sequence executed.

**Success:** you separate the **scanner** (all 404, no execution) from the request that **landed**, name
the endpoint and the parameter that carried the injection, and state the single piece of *other*
telemetry you would need to **prove** it ran (and where to find it).

### Exercise 5 — Prove the RCE with auditd (samples or live)

Scenario: correlate the access log with `samples/auditd-execve.log`.

**Success:** you point to the **`execve` whose PPID resolves to the web server** (`ppid=711` = php-fpm),
read off its `comm`, `uid` and `auid`, and explain what each tells you; then you match it by **timestamp**
to the causing access-log request. You state why the benign `ls` (parent = bash, real `auid`) and the
`logrotate` (parent = cron, root) records are **not** alerts.

### Exercise 6 — Webshell drop (samples or live)

Scenario: a new `.php` appeared under the web root.

**Success:** you identify `/uploads/status.php` as off-manifest (not in `www/index.php`'s known
endpoints), cite the **auditd `webroot` write** that created it and the process that wrote it, and show
the **repeating** access-log hits carrying `cmd=` that prove it is being driven. State the mitigation
(read-only/`noexec` web root, FIM). **MITRE T1505.003.**

### Exercise 7 — Reverse shell: execve + outbound socket (live shape, or samples)

Scenario: reconstruct the callback.

**Success:** you identify the `bash -c "... /dev/tcp/...”` **execve** (web-server parent, `www-data`,
`auid=unset`) in the sample, name the destination it would connect to, and describe the **matching
`ss -tnp` socket** you produced against your own localhost listener in Exercise 2. Explain why a web
server initiating an **outbound** connection is itself the anomaly. **MITRE T1059.004.**

### Exercise 8 — Capstone: write a correlation detection and the matrix

Scenario: combine everything into the deliverables a report would carry.

1. Write a **correlation rule** for the RCE/webshell pattern: *an auditd `execve` whose PPID is a web
   server* **AND** *an access-log request to an off-manifest `.php` within N seconds*. Express it as a
   pseudo-SIEM rule (fields + condition) and fire it against `samples/` (and/or your live telemetry).
2. Build the matrix: one row per family (SSH brute force, web RCE, webshell, reverse shell, vulnerable
   daemon) with columns **technique → MITRE ID → unavoidable artefact → data source → detection logic →
   mitigation**, each row marked **[reproduced]** or **[reasoned from samples]**.

**Success:** a written rule that hits the `09:42–09:44` `web01` chain and **not** the 403/404 scanner
noise, plus the completed matrix mapping to **T1190 / T1505.003 / T1059 / T1110**.

## Teardown / reset

- `docker compose down -v` stops and removes the lab containers and volumes.
- Delete the benign drop the generator made: `rm -f www/uploads/status.php` (and `rmdir www/uploads`).
- On the auditd VM: `auditctl -D` clears the loaded rules; surest reset is to **revert the snapshot**.
- The `samples/` files are read-only inputs — nothing to clean up.
