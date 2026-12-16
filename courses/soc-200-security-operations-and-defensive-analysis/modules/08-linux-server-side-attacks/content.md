# Linux Server-Side Attacks — Detection

Course: SOC-200, Module 08 · Level 200 (OSDA) · Builds on Module 01 (attacker methodology — server-side
exploitation is the **initial access + execution** stage, *before* privilege escalation and lateral
movement), Module 03 (the *Windows* server-side equivalent — same kill-chain position, different
telemetry) and especially Module 07 (the Linux endpoint — processes, users, `/var/log`, systemd-journald,
and **auditd** as the Linux answer to Sysmon). Where Module 03 watched `w3wp.exe` spawn a shell, this
module watches **a web-server process (`nginx`/`php-fpm`/`apache2`) spawn `/bin/sh`** — the single most
important idea in the module.

**This is a defensive module.** SOC-200 trains you to *detect*, not to exploit. Server-side attacks are
how an external adversary first gets code running on a Linux host: they reach a listening service (SSH, a
web app, a vulnerable daemon) across the network and turn a request into execution. That transition is
loud in Linux telemetry — it touches **auth logs**, **web access/error logs**, **auditd execve records**,
**new files in the web root**, and **outbound network connections** — so this module follows a
**build-then-detect** pattern: in **local Docker containers you own** (pinned images) you generate
*benign* telemetry that has the **same shape** as a real intrusion, then you find and triage it. Where a
stand-in is awkward, you work from **small synthetic sample logs** shipped in `lab/samples/`.

> **Scope and honesty.** Everything here runs in **local Docker containers on a host you own** or against
> the **synthetic sample logs** in `lab/samples/`. Nothing targets a machine, IP, service or account you
> do not own, and nothing is uploaded. We **do not ship working exploits, brute-force tools or reverse
> shells.** The lab's build step emits only *representative, benign* telemetry — a scripted burst of
> failed SSH logins against your own container, a **marker** "webshell" file whose only payload is
> `echo`, a process that connects outbound to a listener **you** run on localhost — each tagged so you
> can find your own handiwork. The exploitation *techniques themselves* are described **conceptually**:
> enough to know what artefact each one cannot avoid, which is all a detector needs.

## Learning objectives

By the end of this module you should be able to:

1. Place server-side exploitation in the attacker methodology as the **initial-access/execution** stage,
   and name the five Linux telemetry sources that record it: **auth logs** (`/var/log/auth.log` /
   `journald`), **web access + error logs**, **auditd `execve`** records, **outbound connection**
   evidence, and **file creation in web roots**.
2. For each technique family — **SSH brute force / password spray** (T1110), **web-application
   exploitation → RCE** (T1190), **webshell drop** (T1505.003), **reverse shell** (T1059.004), and
   **exploitation of a vulnerable daemon** (T1190) — state the single mechanism it abuses and the **one
   artefact it cannot avoid**.
3. Read and correlate the native Linux records: `sshd` auth lines (`Failed password`, `Accepted
   password`, `Invalid user`), nginx/apache **combined access** and **error** logs, and auditd `execve`
   syscall records (via `ausearch`/`aureport`), including the decisive **parent = web-server process**
   relationship.
4. Turn each artefact into a **triage question** — *is this login burst a human or a tool? is this web
   request a scan or a working exploit? should this daemon ever have a child process? is this outbound
   connection expected?* — and separate benign administration and scanning noise from a real compromise.
5. Build and fire at least one detection per family in your own Docker lab (or against the sample logs),
   and assemble a **technique → artefact → data source → detection → mitigation** matrix, honestly
   marking which rows you **reproduced** and which are **[reasoned from samples]**.
6. Map every technique to its MITRE ATT&CK ID (**T1190**, **T1505.003**, **T1059**, **T1110**) and state
   the control that would have prevented or exposed it.

## Background

### Where server-side attacks sit, and why they are loud

Module 01 framed the intrusion as a sequence. A **server-side** attack is the opening move against an
*externally reachable service*: the attacker sends network input to a daemon that is **listening and
waiting for it** — `sshd` on 22, `nginx`/`apache2` on 80/443, a database or application daemon on its
port — and converts that input into **code execution** on the host. Contrast this with Module 04's
*client-side* attacks, which need a user to open something; a server-side attack needs **no user at all**,
only a reachable port and a flaw or weak credential.

The defender's advantage is that the service in question **exists to be logged**. SSH authentications are
written to the auth log. Every HTTP request is written to the web access log, and every server error to
the web error log. And the moment the attacker turns a request into a *process*, that process is a child
of the daemon — a relationship auditd records on execve. A packet that merely crashes a service is rare;
a packet that gets the attacker a shell almost always produces **a web-server process with a shell
child**, which is as unnatural as it sounds.

### The five Linux telemetry sources you will read

```
  attacker action                      recorded in
 ──────────────────────────────────────────────────────────────────────────
  SSH login attempts         →   /var/log/auth.log  (journald: _COMM=sshd)
                                 "Failed password", "Accepted password",
                                 "Invalid user", "Connection closed [preauth]"
  web request (scan/exploit) →   access log (combined): ip, time, "METHOD url",
                                 status, bytes, referer, user-agent
  app/exploit error          →   error log: PHP errors, stack traces, 500s
  code execution (RCE)       →   auditd execve: a command run, WITH its PPID →
                                 parent = nginx/php-fpm/apache2 is the tell
  webshell / dropped file    →   auditd FILE watch on the web root; new .php in
                                 /var/www; access-log hits on an odd filename
  reverse shell / C2         →   outbound TCP from a server process; auditd
                                 execve of `bash -i`, `nc`, `python -c ...socket`
```

Module 07 introduced auditd as "the Linux Sysmon." Here it earns its keep: the **`execve` record with its
parent process** is to Linux server-side detection what the parent→child integrity jump was to Windows
escalation in Module 05. A normal web server **forks workers and serves files**; it does **not** run
`id`, `uname`, `whoami`, `curl`, `wget`, `/bin/sh -c` or `python -c`. When it does, a request became a
command.

### The auditd execve record — the detector's primary signal

A minimal, reader-friendly auditd `execve` record (as `ausearch -i` renders it) looks like:

```
type=SYSCALL  ... syscall=execve success=yes ppid=812 pid=1147
      auid=4294967295 uid=33 gid=33 comm="sh" exe="/usr/bin/dash"
type=EXECVE   ... argc=3 a0="sh" a1="-c" a2="id"
type=PROCTITLE ... proctitle=sh -c id
```

Three fields decide everything:

- **`exe` / `comm`** — *what ran* (`sh`, `bash`, `id`, `curl`, `nc`, `python3`).
- **`ppid` and its command** — *who launched it*. Resolve the PPID: if it is `php-fpm`, `nginx`,
  `apache2` or `httpd`, a **web request spawned a process**, which is the core RCE signal.
- **`uid`/`auid`** — *as whom*. Web daemons run as an unprivileged service user (`www-data` uid 33 on
  Debian, `nginx`, `apache`). `auid=unset` (`4294967295`) means the process has **no login session
  behind it** — it did not descend from an interactive login, which is exactly what RCE-spawned
  processes look like, versus an admin's `sudo` command that carries a real `auid`.

### The two foothold shapes (the thread from Modules 03–05)

Which follow-on an attacker reaches for is set by *what they landed as*:

- **SSH credential foothold** (brute force / spray / stolen key succeeds): the attacker arrives as a
  **real user with a login session** — a clean `Accepted password`/`Accepted publickey`, a PTY, a
  populated `auid`. Their telemetry looks almost like a sysadmin's, so the signal is in the **approach**
  (the failed-login burst, odd source, odd hour) and the **behaviour after** (immediate enumeration,
  new SSH keys, outbound connections).
- **Web/service foothold** (RCE via a web app or daemon): the attacker arrives as the **service
  account** (`www-data`), **with no login session** (`auid=unset`), as a **child of the web server**.
  This is the noisy, unmistakable shape — and the one Module 05 (Linux privilege escalation detection,
  if present) picks up afterwards when `www-data` tries to become root.

Keep these two columns in mind: they tell you *which logs carry the story* for a given intrusion.

## Technique walkthroughs

Each walkthrough is written for the **detector**. The "how it works" is conceptual; the weight is on
**what it looks like in telemetry** and **how you triage it**. The lab's benign generator emits an event
of each shape, tagged with the marker `LABSIM-SSA` so you can find what you made.

### 1. SSH brute force and password spraying (T1110)

**What it abuses (conceptually).** `sshd` accepts password (or keyboard-interactive) authentication from
anywhere it is reachable. An attacker tries many passwords against one account (**brute force**) or one
password against many accounts (**password spraying**), or works a stolen credential list. Success yields
an interactive login as a real user.

**The artefact it cannot avoid.** Every attempt is written to the auth log by `sshd`:

- **`Failed password for <user> from <ip> port <p>`** — a wrong password. A dense burst of these from one
  source is the brute-force signature.
- **`Failed password for invalid user <user> …`** / **`Invalid user <user> from <ip>`** — the account
  does not exist; spray/enumeration tools generate these heavily (`admin`, `test`, `oracle`, `git`, …).
- **`Connection closed by <ip> port <p> [preauth]`** — aborted before auth completes; common with
  scanners.
- The one that matters most: **`Accepted password for <user> from <ip>`** (or `Accepted publickey`) —
  a *successful* login. A brute-force story is **a long run of `Failed password` from one IP, then an
  `Accepted password` for the same source/user** — that transition is the compromise.

**How you triage it.** Count failures **per source IP and per account** over a window. Ask: (a) *rate and
volume* — humans mistype a few times; tools produce dozens per minute. (b) *Does the burst end in an
`Accepted`?* Failures alone are background internet noise; failures **followed by success from the same
IP** is an incident. (c) *Is the source and the hour expected* — a login from an unfamiliar country at
03:00 for an account that normally logs in from the office is suspicious even if the burst was short
(stolen-credential / spray case). (d) After a suspicious `Accepted`, pivot to **what that session did**
(auditd, new `~/.ssh/authorized_keys`, `sudo`).

### 2. Web-application exploitation leading to RCE (T1190)

**What it abuses (conceptually).** A web application mishandles attacker-controlled input and turns it
into a command, a file operation or a query: **OS command injection** (user input reaches a shell),
**unrestricted file upload** (attacker uploads executable code), **deserialization / template injection**,
**path traversal**, or exploitation of a **known CVE** in the app or a component. The payoff is
**arbitrary code running as the web-server user**.

**The artefact it cannot avoid.** The request is in the access log; the execution is in auditd:

- **Access log (combined format):** the malicious request itself — a long, odd query string with shell
  metacharacters (`;`, `|`, `` ` ``, `$(`, `%0a`), traversal (`../`), or a `POST` to an upload endpoint;
  often an **anomalous User-Agent** (`curl`, `python-requests`, a scanner banner) and a burst of 404s as
  the attacker probes, followed by a **200/500 on the endpoint that worked**.
- **Error log:** PHP warnings, stack traces, or 500s generated as the exploit lands — frequently the
  first sign that input reached code it should not have.
- **The decisive one — auditd `execve` whose PPID resolves to the web server:** `php-fpm`/`nginx`/
  `apache2` → `sh -c "id"`, `uname -a`, `curl …`, `wget …`. **A web server does not run shell commands.**
  This single parent→child fact separates a *working* exploit from the thousands of *attempted* ones in
  the access log.

**How you triage it.** Correlate **time**: find the auditd `execve` with a web-server parent, note its
timestamp and the `www-data` uid/`auid=unset`, then pull the **access-log line(s) at the same second** to
recover the request that caused it. The access log tells you *what they sent*; auditd proves *it ran*.
Beware: scanners fill the access log with exploit-shaped requests that never execute — **without the
execve, a scary-looking request is a scan, not a compromise.**

### 3. Webshell drop (T1505.003)

**What it abuses (conceptually).** Having achieved a write primitive (upload, command injection with
redirection, or a path-traversal write), the attacker drops a small script — a **webshell** — inside the
web root. Thereafter any HTTP request that reaches that file runs their commands through the normal web
stack, giving durable, "living-off-the-web-server" access with no new listening port.

**The artefact it cannot avoid.** A new executable file appears in a served directory, and it is then
*requested*:

- **A new/modified file under the web root** (`/var/www/html`, an `uploads/` dir): auditd **FILE watch**
  (a `-w /var/www -p wa` rule) records the write with the creating process; `find -newer` / `stat` show
  an interpreter file (`.php`, `.jsp`, `.aspx`, or a `.php` with an innocuous name) with a **recent
  mtime** that does not match the application's deployment.
- **Access-log hits on that file** — requests to an endpoint that is **not part of the application**
  (`/uploads/x.php`, `/images/logo.php`, a random-looking name), typically with a **command passed as a
  query/POST parameter** (`?cmd=id`), and recurring from the **same source**.
- **auditd `execve` with a web-server parent each time it is used** — same signal as family 2, but
  **repeating** on each request to the shell, because every use re-spawns a command.

**How you triage it.** Two questions: (a) *Is this file part of the app?* Diff the web root against the
known deployment (package manifest, git, a baseline hash list); a `.php` that is not in the manifest, has
a recent mtime, and lives in a normally-static directory (`uploads/`, `images/`) is the webshell. (b)
*Is it being driven?* Access-log requests to that file carrying `cmd=`/`c=`/base64 parameters, especially
with an automation User-Agent, confirm live use. Correlate each hit with its auditd execve.

### 4. Reverse shell / outbound C2 (T1059.004)

**What it abuses (conceptually).** Once the attacker can run one command, they usually want an
*interactive* shell, and firewalls typically allow **outbound** traffic even when inbound is locked down.
So the first command **connects back out** to a listener the attacker controls and wires a shell to it —
the classic one-liners built on `bash -i >& /dev/tcp/…`, `nc`, `python -c "...socket..."`, `perl`, or
`socat`. T1059 (Command and Scripting Interpreter; `.004` is the Unix shell) is the execution; the
outbound leg is what makes it a *shell*.

**The artefact it cannot avoid.** The spawn and the connection both show:

- **auditd `execve`** of the shell/tool with telltale arguments: `bash -i`, `sh -i`,
  `bash -c "…/dev/tcp/…"`, `nc -e`, `python3 -c "import socket,subprocess,os;…connect…"`,
  `socat … EXEC:`, and again a **web-server or `www-data` parent** with `auid=unset` for the web-foothold
  case.
- **An outbound TCP connection from a process that should not make one.** A web server *accepts* inbound
  connections; it does not *initiate* outbound ones to arbitrary hosts/ports. Evidence: `ss -tnp` /
  `netstat` showing an ESTABLISHED socket owned by `sh`/`bash`/`python` to an external IP on an unusual
  port; auditd `connect` syscalls if you audit them; firewall/netflow egress records (Module 09 goes
  deeper on the network view).
- The reverse-shell process is frequently **detached from a TTY** or re-parented, and its later commands
  all share the same unusual lineage.

**How you triage it.** The combination is the detection: **a shell interpreter spawned by a server
process (auditd) + a matching outbound connection (ss/netflow) in the same moment.** Either alone has
benign cousins (an admin's interactive `bash`; a server legitimately calling an update mirror), but a
`www-data`/`auid=unset` `bash -i` **plus** an ESTABLISHED socket to a non-corporate IP on a high port is
a reverse shell. Baseline your servers' legitimate egress (package mirrors, APIs) so the anomalous
destination stands out.

### 5. Exploitation of a vulnerable daemon (T1190)

**What it abuses (conceptually).** Not every server-side attack goes through a web app. Any
network-listening daemon with a memory-safety bug, an authentication-bypass CVE, or a dangerous default
(an exposed admin interface, a database with no password, a management port) can be exploited directly.
SOC-200 treats the exploit itself as out of scope; what matters is that this path, too, leaves artefacts.

**The artefact it cannot avoid.** The service's own logs and the resulting process:

- **The daemon's log / journald unit** shows the anomaly: a crash and restart (`systemd` records the
  service exiting abnormally and respawning), an auth-bypass connection, a malformed-request error.
- **auditd `execve` with the *daemon* as parent** — the same "a server that serves data suddenly runs a
  command" signal, now with a database or application daemon as the PPID instead of a web server.
- A **new listening port** or an outbound connection appearing right after the service event.

**How you triage it.** Correlate the service log's anomaly timestamp with any `execve` whose parent is
that daemon, and with new network sockets. This row is often the one you mark **[reasoned from samples]**
— you triage a provided sample rather than exploit a real CVE. The general rule holds: *a daemon that
exists to answer requests should not be launching shells or opening outbound connections.*

## Tools reference

Defensive tooling only. All of these **read** telemetry or **enable auditing**; none exploit anything.
Versions are pinned in the lab.

| Tool | Role | One-line example |
|------|------|------------------|
| **auditd / `auditctl`** (audit 3.x) | The richest Linux telemetry source: syscall (`execve`), file-watch, `connect` records | `auditctl -a always,exit -F arch=b64 -S execve -k exec` |
| **`ausearch` / `aureport`** | Query and render audit records human-readably | `ausearch -k exec -i --start recent` |
| **`journalctl`** (systemd 252) | Read service/auth logs from the journal | `journalctl -u ssh --since "-1h" -o short-iso` |
| **`grep` / `awk` / `jq`** | Slice plain-text logs (auth, nginx) at scale | `grep "Failed password" auth.log \| awk '{print $(NF-3)}' \| sort \| uniq -c` |
| **`ss` / `lsof`** | Enumerate sockets and the process that owns each | `ss -tnp state established` |
| **`find` / `stat` / `sha256sum`** | Spot new/modified files in web roots; baseline-diff | `find /var/www -name '*.php' -newermt '-1 day'` |
| **Docker Engine 27.x + Compose v2** | Run the pinned, disposable lab services | `docker compose up -d` |
| **Provided lab scripts** | Emit benign telemetry; help triage | see `lab/scripts/` |

The lab also provides a pinned **auditd rule set** (`lab/configs/audit-ssa.rules`) tuned to the events in
this module, and **synthetic sample logs** (`lab/samples/`) for triage without Docker.

## Common pitfalls

- **Alerting on failed SSH logins alone.** Internet-facing `sshd` sees constant brute-force noise. The
  signal is **failures followed by an `Accepted` from the same source**, or an `Accepted` from an
  anomalous source/hour — not the raw failure count.
- **Mistaking scanning for compromise.** Access logs are full of exploit-shaped requests from scanners
  that never executed. **No auditd execve with a web-server parent = no RCE**, however frightening the
  request string looks.
- **Auditd was never configured.** On a stock host there are **no execve or file-watch rules** — the
  single most important signal in this module simply is not recorded. `NOT-SET` is not `safe`; enable the
  rules first (lab Exercise 1).
- **Not resolving the PPID.** An `execve` of `id` is meaningless until you know its parent. The whole
  detection is *who launched it* — always resolve `ppid` to a process name.
- **Ignoring `auid`.** `auid=unset` (`4294967295`) means "no login session behind this process" — the
  fingerprint of a web/service-spawned command, versus an admin command that carries a real login id.
- **Treating web-server outbound as normal.** Servers mostly *accept* connections. An **outbound** socket
  from `nginx`/`www-data`/`php` to an arbitrary host is abnormal; baseline the few legitimate egress
  destinations so the exception is visible.
- **Reading one log in isolation.** The strongest findings **correlate**: access log (the request) +
  auditd (the execution) + `ss`/netflow (the callback), aligned by timestamp.

## Detection and mitigation

This is the module's core deliverable: for each technique family, the data source, the record(s) that
carry the unavoidable artefact, the triage logic, and the control that prevents or exposes it. Build at
least one of these in your Docker lab (or against `lab/samples/`) in the lab.

### Record / log quick reference

**Auth (`/var/log/auth.log`, or `journald _COMM=sshd`):**

| Log line | Meaning | Relevance |
|----------|---------|-----------|
| `Failed password for <u> from <ip>` | Wrong password | Brute-force burst (count per IP/user) |
| `Failed password for invalid user <u>` / `Invalid user <u>` | Account does not exist | Spray / enumeration |
| `Connection closed by <ip> [preauth]` | Aborted pre-auth | Scanner noise |
| `Accepted password`/`Accepted publickey for <u> from <ip>` | **Successful login** | The compromise, if it follows a burst or comes from an odd source |

**Web (nginx/apache combined access + error logs):**

| Field / line | Meaning | Relevance |
|--------------|---------|-----------|
| request line `"METHOD /url?… HTTP/1.1"` | What was sent | Metacharacters/traversal/upload = exploit attempt |
| status code | Outcome | 404 bursts = probing; 200/500 on the odd endpoint = it landed |
| user-agent | Client | `curl`/`python-requests`/scanner banner = automation |
| error-log stack trace / PHP error | Server fault | Exploit touching code it should not |

**auditd (rules in `lab/configs/audit-ssa.rules`):**

| Record / key | Meaning | Relevance |
|--------------|---------|-----------|
| `execve` (`-k exec`) | A command ran | **PPID = web server / daemon** is the RCE signal; `comm`=`sh`,`nc`,`python` |
| file watch `-w /var/www -p wa` (`-k webroot`) | Web-root write | **Webshell drop**: new `.php`, which process wrote it |
| `connect` (optional, `-k netconn`) | Outbound connection | Reverse-shell callback from a server process |
| `auid` / `uid` on any of the above | Session + identity | `auid=unset` + `www-data` = web-spawned, no login |

### Family-by-family detection and mitigation

1. **SSH brute force / spray (T1110).**
   *Detect:* threshold on `Failed password`/`Invalid user` **per source IP and per account**; the
   decisive rule is **a burst from one IP followed by `Accepted` from that IP**. *Mitigate:* key-only
   auth (`PasswordAuthentication no`), restrict `sshd` exposure (allow-list/VPN/bastion), `fail2ban`/rate
   limiting, MFA, and alert on first-seen source geolocation.

2. **Web app exploitation → RCE (T1190).**
   *Detect:* **auditd `execve` whose PPID is `php-fpm`/`nginx`/`apache2`**, correlated by timestamp to the
   causing access-log request; error-log stack traces. *Mitigate:* patch the app and components; input
   validation / parameterised APIs; run the web stack as a **least-privileged** user; WAF; drop the
   service's ability to spawn shells (seccomp/AppArmor/`NoNewPrivileges`).

3. **Webshell drop (T1505.003).**
   *Detect:* auditd **file-watch** write of a new interpreter file under the web root + **access-log hits
   on an off-manifest filename** carrying a `cmd=` parameter + the repeating execve. *Mitigate:* make the
   web root **read-only** / mount `uploads/` `noexec`; deny the interpreter from executing uploaded dirs;
   file-integrity monitoring (AIDE) against a deployment baseline.

4. **Reverse shell / C2 (T1059.004).**
   *Detect:* auditd `execve` of `bash -i`/`nc`/`python -c …socket…` with a server/`www-data` parent,
   correlated with an **outbound ESTABLISHED socket** (`ss -tnp`) to an unexpected destination.
   *Mitigate:* **egress filtering** (default-deny outbound, allow-list mirrors/APIs); AppArmor/SELinux
   confinement of the web stack; EDR execve rules; alert on any server-process outbound to a new host.

5. **Vulnerable-daemon exploitation (T1190).**
   *Detect:* the daemon's journald unit showing a crash/restart or auth-bypass, correlated with an
   `execve` whose parent is that daemon and with new sockets. *Mitigate:* patch; remove/firewall exposed
   management ports; strong auth on every service; least-privilege service accounts. *(Often
   **[reasoned from samples]**.)*

### MITRE ATT&CK mapping

| Family | ATT&CK technique |
|--------|------------------|
| Exploit public-facing application / vulnerable daemon | **T1190** |
| Server software component — Web Shell | **T1505.003** |
| Command and Scripting Interpreter — Unix Shell (reverse shell) | **T1059** (.004) |
| Brute Force (password guessing / spraying) | **T1110** (.001 / .003) |

### Cross-cutting controls

Three controls blunt this whole stage: **attack-surface reduction** (expose only the ports you must; put
SSH behind a bastion/VPN; patch listening services), **least privilege + confinement** (the web stack
runs as an unprivileged user under AppArmor/SELinux/seccomp, so even successful RCE cannot spawn a shell
or write the web root), and **telemetry + baselining** (auditd execve/file-watch rules are *on* and
shipping; you know each server's normal egress, normal web endpoints, and deployed web-root manifest, so
the *new* command, file, or connection stands out).

## Key takeaways

- Server-side attacks are the **initial-access/execution** stage against a *listening service*; they need
  no user, only a reachable port — and that service exists to be logged.
- The single most reusable signal is **a web-server/daemon process with a shell or tool child** — the
  Linux auditd `execve`-with-web-parent, the direct analogue of Module 05's parent→child integrity jump.
- Five sources tell the story: **auth logs** (SSH), **web access + error logs** (the request), **auditd
  execve** (the execution), **outbound sockets** (the callback), **web-root file writes** (the webshell).
- **Correlate, don't count:** failed logins matter only when followed by `Accepted`; a scary request
  matters only when a matching **execve** proves it ran.
- `auid=unset` + `www-data` fingerprints a **web-spawned** command with no login session behind it.
- **Audit that is off leaves no trace** — enable the execve/file-watch rules first, then detect.

## Further reading

Public references only.

- MITRE ATT&CK: [T1190](https://attack.mitre.org/techniques/T1190/),
  [T1505.003](https://attack.mitre.org/techniques/T1505/003/),
  [T1059](https://attack.mitre.org/techniques/T1059/) and
  [T1059.004](https://attack.mitre.org/techniques/T1059/004/),
  [T1110](https://attack.mitre.org/techniques/T1110/).
- The Linux Audit documentation: `auditctl(8)`, `ausearch(8)`, `aureport(8)`, `audit.rules(7)`, and the
  upstream `linux-audit` project wiki.
- `sshd(8)` / `sshd_config(5)` manual pages; OpenSSH logging behaviour.
- nginx `log_format`/`access_log` and Apache `mod_log_config` documentation (the combined log format).
- OWASP: *Command Injection*, *Unrestricted File Upload*, and the *Web Shell* detection guidance.
- systemd `journalctl(1)` and service-hardening directives (`NoNewPrivileges`, `ProtectSystem`,
  `SystemCallFilter`); AppArmor and SELinux project documentation.
- Neil Fraser / public auditd rule sets (e.g. the `Neo23x0/auditd` best-practice rules) as *reference
  baselines* for the keys used here — adapt, do not copy wholesale.
