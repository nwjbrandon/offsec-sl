# Linux Endpoint Introduction

Course: SOC-200, Module 07 · Level 200 (OSDA) · Follows Module 06 (Windows Persistence) and precedes
Module 08 (Linux Server-Side Attacks).

Modules 02–06 taught you to read a Windows endpoint: channels, Event IDs, Sysmon, logon types,
parent/child lineage. This module crosses to the other half of the estate. The *questions* a SOC
analyst asks are identical — who logged in, from where, what ran, what did it touch, what persisted —
but Linux answers them with a completely different and far more fragmented set of sources. There is no
single "Security channel" and no Event ID 4688. Instead you stitch together **auditd**, **syslog /
journald**, the **authentication logs**, **process accounting**, **shell history**, and live
**`/proc`** inspection. This module is about knowing which of those holds the answer to a given
question, and reading each one correctly.

The official module description is framed offensively ("common attack vectors used to target Linux
endpoints, their security mechanisms, and potential vulnerabilities"). We keep that scope but stand on
the **defender's** side of it, exactly as Module 02 did for Windows: for each attacker action we ask
*what telemetry does this generate on a Linux host, where does it land, and what does a clean baseline
look like so the malicious event stands out.* You are not here to attack the host — you generate benign
and benign-looking-but-suspicious activity on a container you own, then **locate and interpret** the
events it produces.

Two blunt truths shape everything below. First, like Windows, **a stock Linux host records far less
than you want.** `sshd`, `sudo`, and `cron` write to the auth log by default, but process execution,
file access, and network activity are invisible until you deploy and tune **auditd**. Second — and this
is the honesty note for the lab — **some of the best Linux telemetry cannot be produced inside an
ordinary Docker container.** auditd talks to a *host-wide* kernel subsystem, not a per-container one;
`journald` needs `systemd` running as PID 1, which a slim container does not have. So the lab splits in
two: the reproducible sources (auth logs, shell history, `/proc`, and — kernel permitting — process
accounting) you generate live in a pinned **`debian:12.8-slim`** container; the host-wide sources
(**auditd** records, a **journald** export) ship as small **synthetic sample logs** you read and
interpret. Where a VM would let you reproduce the sample for real, we say so.

## Learning objectives

By the end of this module you should be able to:

1. **Map the Linux logging landscape** — name the major telemetry sources (auditd, syslog/rsyslog,
   journald, the auth log, process accounting, shell history, `/proc`), state what each does and does
   not record, and pick the right one to answer a given investigative question.
2. **Read the authentication logs** — parse `sshd`, `sudo`, `su`, and PAM messages in
   `/var/log/auth.log` (Debian) or `/var/log/secure` (RHEL); recognise an SSH brute-force burst, the
   success that follows it, and a privilege-escalation to root.
3. **Interpret auditd records** — explain the `type=` record families (SYSCALL, EXECVE, PATH, CWD,
   PROCTITLE, USER_CMD, USER_AUTH/USER_LOGIN, CONFIG_CHANGE), join the records of one event by their
   `audit(timestamp:serial)` id, reconstruct an executed command from an EXECVE record, and use the
   **`auid`** (login uid) and **`key`** fields to attribute and triage.
4. **Inspect a live process** through `/proc` — read `cmdline`, the `exe` symlink, `environ`, `status`,
   `maps`, and `fd` to recover what a running process actually is, even when its on-disk file is gone or
   its shell history is empty.
5. **Use process accounting and shell history** — read `lastcomm`/`sa` output, and explain precisely
   why `~/.bash_history` is weak, easily-defeated evidence and what process accounting or auditd give
   you that it does not.
6. **Design detection and baselines** — write auditd watch and syscall rules with meaningful `-k` keys,
   state what "normal" looks like for each source, and recommend a minimum logging posture and a
   centralisation strategy for a Linux fleet.

## Background

### The fragmented Linux telemetry landscape

On Windows, one service (`EventLog`) collects almost everything into named channels. Linux has no such
centre. Telemetry comes from several independent subsystems that overlap partially and must be read
together:

```
  ┌─────────────┐   messages    ┌───────────────┐
  │ applications│──────────────▶│ syslog         │  ──▶ /var/log/{auth.log,syslog,secure,messages}
  │ (sshd,sudo, │   (RFC 5424)  │ (rsyslog)      │
  │  cron, su)  │               └───────────────┘
  └─────────────┘        or     ┌───────────────┐
                                │ systemd-       │  ──▶ journalctl (binary journal, structured)
                                │ journald       │
                                └───────────────┘
  ┌─────────────┐  audit netlink ┌───────────────┐
  │ KERNEL audit│──────────────▶│ auditd / Laurel│  ──▶ /var/log/audit/audit.log  (ausearch/aureport)
  │ (syscalls,  │  (host-wide!)  └───────────────┘
  │  watches)   │
  └─────────────┘
  ┌─────────────┐  acct(2)       ┌───────────────┐
  │ KERNEL BSD  │──────────────▶│ process acct   │  ──▶ /var/log/account/pacct  (lastcomm/sa)
  │ accounting  │               └───────────────┘
   live state:  /proc/<pid>/{cmdline,exe,environ,status,maps,fd}   shell: ~/.bash_history
```

The analyst's core skill here is **source selection**: each box above answers a different question, and
asking the wrong source wastes time or gives a false negative. A quick orientation:

| Source | Answers | Default on? | Key weakness |
|---|---|---|---|
| **auth log** (`auth.log`/`secure`) | Who authenticated, from where, `sudo`/`su` use | Yes | Only auth-related; no arbitrary execution |
| **syslog / journald** | Service and system messages, unit activity | Yes | Apps must choose to log; verbosity varies |
| **auditd** | Syscalls, execs, file access, config changes — with attribution | **No** (must deploy+tune) | Host-wide; noisy; config is the whole game |
| **process accounting** | Every command that ran, by user/tty, with timing | **No** | Command *name* only — no arguments |
| **shell history** | Interactive commands a user typed | Partial | Trivially bypassed/cleared; no reliable time |
| **`/proc`** | Live truth about a *running* process | n/a (live) | Gone when the process exits |

### syslog vs. journald — the two logging stacks

Most of what is not auditd flows through one (or both) of two stacks:

- **syslog**, implemented today by **`rsyslog`**, writes plain-text files under `/var/log`. Messages
  carry a **facility** (`auth`, `authpriv`, `cron`, `daemon`, `kern`…) and a **severity** (`emerg`…
  `debug`). `authpriv` is routed to the protected **auth log** — `/var/log/auth.log` on Debian/Ubuntu,
  `/var/log/secure` on RHEL/CentOS/Fedora. Plain text means `grep`, `awk`, and your eyes work directly.
- **`systemd-journald`** stores a **structured binary journal** read with `journalctl`. Each entry is a
  set of fields (`_SYSTEMD_UNIT`, `_PID`, `_UID`, `SYSLOG_IDENTIFIER`, `MESSAGE`, `_HOSTNAME`,
  `__REALTIME_TIMESTAMP`…), queryable like `journalctl -u ssh -S today -o json`. On most modern distros
  journald receives everything and *forwards* a copy to rsyslog, so the same `sshd` line often exists in
  both places. Know both: you will meet hosts configured either way.

### auditd — the Linux analyst's process and file telemetry

auditd is the closest Linux equivalent to "Sysmon-grade" visibility, and it is the heart of this
module. The **kernel audit subsystem** emits records to a userspace daemon (`auditd`) over a netlink
socket; `auditd` writes them to `/var/log/audit/audit.log`. You read them with **`ausearch`** (query)
and **`aureport`** (summarise), not by eyeballing the raw file — though you must understand the raw
shape.

Three ideas you must internalise:

1. **One logical event is several records**, tied together by the field
   **`msg=audit(<epoch>.<ms>:<serial>)`**. A single `execve` typically emits a **SYSCALL** record (the
   call itself, result, uids), an **EXECVE** record (the argv), one **PATH** record per file touched, a
   **CWD** record, and a **PROCTITLE** record (the full command, often hex-encoded). All share the same
   `:<serial>`. `ausearch -i` ("interpret") joins and decodes them for you.
2. **`auid` (the login uid, a.k.a. loginuid) is the crown jewel.** When `deploy` logs in and then
   `sudo`s to root, the `uid`/`euid` become `0`, but **`auid` stays `1005` (deploy)** for the whole
   session. That is how auditd attributes a root action back to the human who logged in — something the
   auth log alone cannot do once the session escalates. The session id **`ses`** ties records to one
   login session.
3. **Rules decide what is recorded, via two forms.** A **watch** (`-w /etc/shadow -p r -k
   shadow-access`) fires on access to a path; a **syscall rule** (`-a always,exit -F arch=b64 -S execve
   -k exec`) fires on a system call. Every rule should carry a **`-k <key>`** so you can retrieve just
   those events with `ausearch -k shadow-access`. Without rules, auditd records almost nothing useful.

### Attacker action → Linux telemetry (the map you are learning)

| Attacker action | Where it shows up on a Linux endpoint |
|---|---|
| SSH password guessing / spray | Auth log: burst of `Failed password` (`sshd`); auditd `USER_AUTH res=failed` |
| The guess lands | Auth log `Accepted password …`; auditd `USER_LOGIN res=success`, new `ses` |
| Running a tool or payload | auditd **EXECVE/SYSCALL** (`syscall=execve`); process accounting (`lastcomm`) |
| Reading a sensitive file (`/etc/shadow`) | auditd **PATH** + SYSCALL via a `-w` watch (`key=shadow-access`) |
| Privilege escalation via sudo/su | Auth log `sudo: … COMMAND=`; auditd **USER_CMD**; `auid` ≠ `euid` |
| Download / C2 (`curl`, `wget`, raw socket) | auditd EXECVE of the tool; `connect` syscall rule; `/proc/<pid>/fd` sockets |
| Modifying identity files | auditd watch on `/etc/passwd`,`/etc/sudoers` → PATH write / **CONFIG_CHANGE** |
| cron / systemd persistence | Auth/`cron` syslog; auditd watch on `/etc/crontab`, `/etc/cron.*` |
| Clearing tracks | Shell history truncated/`unset HISTFILE`; auditd **CONFIG_CHANGE** / log deletion |

Keep this beside you; the walkthroughs read each row.

## Technique walkthroughs

Each walkthrough is *generate → locate → interpret*. The reproducible sources you generate live in the
`debian:12.8-slim` container from the lab; the host-wide sources (auditd, journald) you read from the
provided samples. Commands assume you are `root` (or using `sudo`) inside the container unless noted.

### 1. Turning the telemetry on, and proving it works

A plain container ships with none of these daemons running. The lab's `setup-endpoint.sh` installs and
starts the reproducible ones; conceptually:

```bash
apt-get install -y rsyslog openssh-server sudo acct   # pinned via the base image
rsyslogd                       # start syslog (no systemd/PID1 here, so start the daemon directly)
ssh-keygen -A && /usr/sbin/sshd   # start sshd so logins generate auth telemetry
accton /var/log/account/pacct  # enable process accounting (kernel permitting)
```

Prove each works:

```bash
logger -p authpriv.info "soc200 test"      # then:  tail -n1 /var/log/auth.log
ssh deploy@localhost                        # a login appears in /var/log/auth.log
id; uptime                                  # then:  lastcomm | head   (process accounting)
```

> **Honesty note.** You *cannot* start `auditd` meaningfully in the container: the kernel audit
> subsystem is host-wide and needs `CAP_AUDIT_CONTROL`; auditing inside a container either fails or
> records the Docker host. Likewise `journald` needs `systemd` as PID 1, absent from the slim image.
> For those two sources the lab provides `samples/audit.log` and `samples/journal.json`. On a full
> Linux VM you own, `systemctl enable --now auditd` and the rules in the Detection section reproduce
> the audit sample for real.

### 2. Authentication telemetry — `sshd`, `sudo`, `su`, PAM

The auth log is default-on and the first place you look. The lines that matter:

```
sshd[2101]: Failed password for deploy from 203.0.113.37 port 40112 ssh2
sshd[2101]: Failed password for invalid user admin from 203.0.113.37 port 40114 ssh2
sshd[2140]: Accepted password for deploy from 203.0.113.37 port 40210 ssh2
sshd[2140]: pam_unix(sshd:session): session opened for user deploy(uid=1005) by (uid=0)
sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
```

Read them like this:

- **`Failed password` vs `Accepted password`** — a *burst* of failures for one or many users from one
  source IP, then an `Accepted` for one of them, is the brute-force-then-success pattern (the Linux twin
  of the Windows 4625→4624 story from Module 02). **`invalid user`** means the account does not exist —
  spray/guessing noise, but also a signal of an untargeted scan.
- **`Accepted password` vs `Accepted publickey`** — on a server where humans and automation normally
  authenticate with **keys**, a *password* login is itself suspicious. The method is in the log line.
- **`sudo: … COMMAND=`** gives you the exact command run as another user, the invoking user, the tty,
  and the working directory — a high-value, default-on execution signal (but only for `sudo`, not for
  everything).
- **`su`** entries (`su: (to root) deploy on pts/0`) and `pam_unix` session open/close lines frame the
  escalation and the session lifetime.

Filter quickly:

```bash
grep -E 'Failed password|Accepted|sudo:|su\[' /var/log/auth.log
journalctl -u ssh -S today            # same data via journald on a systemd host
```

### 3. auditd records — joining, reading, and attributing

auditd is where arbitrary execution and file access become visible. Take one event from the sample —
`deploy` running `cat /etc/shadow` through `sudo`. Raw, it is several records sharing one serial:

```
type=SYSCALL  msg=audit(1797329200.512:4523): arch=c000003e syscall=59 success=yes exit=0
    ppid=2208 pid=2210 auid=1005 uid=0 gid=0 euid=0 suid=0 comm="cat"
    exe="/usr/bin/cat" subj=unconfined key="shadow-access"
type=EXECVE   msg=audit(1797329200.512:4523): argc=2 a0="cat" a1="/etc/shadow"
type=CWD      msg=audit(1797329200.512:4523): cwd="/home/deploy"
type=PATH     msg=audit(1797329200.512:4523): item=0 name="/etc/shadow" inode=... mode=0100640
    ...nametype=NORMAL
type=PROCTITLE msg=audit(1797329200.512:4523): proctitle=636174002F6574632F736861646F77
```

Interpretation, field by field:

- **The join:** every record carries `audit(1797329200.512:**4523**)`. Serial `4523` *is* the event.
  `ausearch -i` or the lab's `parse-audit.py` groups them so you read one event, not five lines.
- **SYSCALL:** `syscall=59` is `execve` on x86-64 (`arch=c000003e` = `b64`); `success=yes exit=0`. The
  process is `comm="cat"`, `exe="/usr/bin/cat"`.
- **Attribution:** `uid=0 euid=0` (running as root) but **`auid=1005`** — the *login* user is `deploy`.
  This is the single most important field for triage: it survives `sudo`/`su` and ties the root action
  to the human. `ppid=2208` is the invoking `sudo`.
- **EXECVE:** `argc=2 a0="cat" a1="/etc/shadow"` reconstructs the command: `cat /etc/shadow`. (When an
  argument contains spaces or control bytes, auditd hex-encodes it; `ausearch -i` decodes.)
- **PATH:** the file actually touched, `/etc/shadow`, with its inode and mode — the evidence the *shadow
  file was read*.
- **PROCTITLE:** the full command line, here hex-encoded: `636174002F6574632F736861646F77` →
  `cat\0/etc/shadow`. Decode with `xxd -r -p` or let the helper do it.
- **`key="shadow-access"`:** the label from the rule `-w /etc/shadow -p r -k shadow-access`. Retrieve
  every such event with `ausearch -k shadow-access`.

Common queries:

```bash
ausearch -k shadow-access -i          # every shadow-file access, interpreted
ausearch -ua deploy -i                # everything attributed to login user deploy (by auid)
ausearch -m USER_CMD -ts today -i     # all sudo-style command records today
aureport -x --summary                 # top executables run (from execve records)
aureport -au                          # authentication report
```

Record families you will meet: **USER_AUTH / USER_LOGIN / CRED_ACQ** (authentication, credential
acquisition — the auditd view of what `sshd`/PAM also log), **USER_CMD** (a command run via `sudo`),
**USER_START / USER_END** (session boundaries), **CONFIG_CHANGE** (an audited file or rule changed),
and **DAEMON_START/ROTATE** (auditd's own lifecycle — gaps here mean someone stopped auditing).

### 4. `/proc` — the live truth about a running process

auditd and the logs are *historical*. When you have a *suspicious process still running* — say
`parse-audit.py` flags a `curl` beaconing out, or `ps` shows an odd PID — `/proc/<pid>/` is the ground
truth, and it beats shell history and even the on-disk binary:

```bash
cat   /proc/<pid>/cmdline | tr '\0' ' '   # the exact argv (NUL-separated → spaces)
ls -l /proc/<pid>/exe                     # symlink to the real binary — shows "(deleted)" if unlinked
cat   /proc/<pid>/environ | tr '\0' '\n'  # environment (proxies, creds, LD_PRELOAD)
cat   /proc/<pid>/status                  # Uid/Gid (real,eff,saved,fs), PPid, state, capabilities
ls -l /proc/<pid>/fd                      # open files AND sockets (socket:[inode] → ss -p to map)
cat   /proc/<pid>/maps                    # mapped libraries — spot an injected/odd .so
```

Two things `/proc` gives you that nothing else does. First, **`exe` surviving deletion**: a common
anti-forensic move is to run a payload and `rm` it; the file is gone from disk but `/proc/<pid>/exe`
still points at it (and you can recover it with `cp /proc/<pid>/exe /evidence/recovered.bin` while the
process lives). Second, **`fd` showing live sockets**: `socket:[12345]` entries cross-referenced with
`ss -tanp` reveal the C2 connection a process holds open right now. The catch, of course: it all
vanishes when the process exits, so `/proc` is a *live-response* tool, not a historical one.

### 5. Process accounting and shell history — and why history is weak

**Process accounting** (`acct`/`psacct`, enabled with `accton`) records *every* command that executes
— not just interactive ones — into `/var/log/account/pacct`, read with **`lastcomm`** and summarised
with **`sa`**:

```bash
lastcomm deploy          # every command run by deploy, with flags (S=su root, F=fork), tty, time
sa -u                    # per-user command summary
```

Its strength over shell history: it is kernel-driven and **captures commands run by scripts, cron, and
non-interactive sessions** that never touch a shell history file. Its weakness versus auditd: it records
the command **name only, never the arguments** — `lastcomm` shows `curl` ran, not the URL. So pacct
answers "did `nc`/`curl`/`wget`/`python` run and when," and you pivot to auditd EXECVE for the arguments.

**Shell history** (`~/.bash_history`) is the source beginners over-trust. Read it, but know its limits:

- It is written **on clean shell exit**, so a killed or still-open session may show nothing.
- It carries **no timestamps** unless `HISTTIMEFORMAT` was set *before* the commands ran.
- It is **trivially defeated**: `unset HISTFILE`, `export HISTSIZE=0`, `kill -9 $$`, a leading space
  (with `HISTCONTROL=ignorespace`), `ln -sf /dev/null ~/.bash_history`, or simply using `sh`/`dash`.
- It is **user-writable** — the suspect can edit or truncate it.

Treat an *empty or truncated* history as a **finding**, not an absence of activity: cross-check auditd
(by `auid`) and process accounting, which the user cannot edit.

### 6. journald — structured, queryable system logs

On a systemd host, `journalctl` is often faster than grepping files because the journal is structured:

```bash
journalctl -u ssh.service -S "today" -o short-iso     # one unit, since midnight
journalctl _COMM=sudo -o json | jq '.MESSAGE'         # structured filter by command
journalctl -k -p err                                   # kernel ring buffer, error+ only
journalctl --since "10:00" --until "10:15"             # tight time window across all units
```

The lab ships `samples/journal.json` (one JSON object per line, as `journalctl -o json` emits) so you
can practise field-based reading — `_SYSTEMD_UNIT`, `_PID`, `_UID`, `__REALTIME_TIMESTAMP` (microseconds
since epoch) — without a systemd host. Remember the journal and the auth log frequently hold the *same*
`sshd` events; cite whichever your environment centralises, but know both exist.

### 7. Correlating into one timeline

As on Windows, an intrusion is a *sequence* across sources. From an anchor (an `Accepted password` from
an external IP, or an auditd EXECVE of `curl`) you walk outward by shared keys: same **`auid`/`ses`**
(auditd), same **user/source IP** (auth log), same **tty** (auth log ↔ pacct), same **time window**,
and — while it is alive — the live process in **`/proc`**. The capstone hands you auditd + auth + pacct
for one scenario and asks for exactly this reconstruction with ATT&CK mapping.

## Tools reference

| Tool | Purpose | Key usage |
|---|---|---|
| **`ausearch`** | Query the audit log | `ausearch -k shadow-access -i`; `-ua deploy` (by auid); `-ts today -te now`; `-i` interprets/joins records |
| **`aureport`** | Summarise audit data | `aureport -x --summary` (top execs); `aureport -au` (auth); `aureport --failed` |
| **`auditctl`** | Load/inspect audit rules at runtime | `auditctl -l` (list); `auditctl -s` (status); `auditctl -w /etc/shadow -p r -k shadow-access` |
| **`augenrules`** | Compile `/etc/audit/rules.d/*.rules` into the active set | `augenrules --load` |
| **`journalctl`** | Read the systemd journal | `-u <unit>`, `-S/-U` time bounds, `-o json`, `_COMM=`, `-k` (kernel), `-p` (priority) |
| **`lastcomm` / `sa`** | Read process accounting | `lastcomm <user>`; `sa -u`; needs `accton` enabled first |
| **`last` / `lastb`** | Logins / bad logins (`wtmp`/`btmp`) | `last -F`; `lastb` (failed logins); `-i` to show IPs |
| **`aulast` / `ausyscall`** | auditd-native last; syscall ↔ name | `aulast`; `ausyscall 59` → `execve`; `ausyscall --dump` |
| **`ss`** | Live sockets, map to PID | `ss -tanp` — cross-reference `/proc/<pid>/fd` `socket:[inode]` |
| **`grep`/`awk`/`jq`/Python** | Parse text/JSON logs off-host | lab ships `parse-audit.py` so the audit sample is readable without a Linux host |

## Common pitfalls

- **Reading the raw `audit.log` line-by-line.** Each line is a fragment; the *event* is all records
  sharing one `:serial`. Always use `ausearch -i` (or the helper) to join and decode — never conclude
  from a lone SYSCALL record.
- **Trusting `uid`/`euid` for attribution.** After `sudo`/`su` those are `0`. The field that names the
  human is **`auid`** (loginuid); use `ausearch -ua <user>`. Mis-attributing root actions is the
  classic Linux triage error.
- **Over-trusting `~/.bash_history`.** No timestamps by default, written only on clean exit, and
  user-editable. An empty history is a *finding*, not proof of inactivity — corroborate with auditd and
  pacct.
- **Forgetting Debian vs RHEL paths.** Auth events are `/var/log/auth.log` on Debian/Ubuntu but
  `/var/log/secure` on RHEL/CentOS/Fedora; the main log is `syslog` vs `messages`. Checking the wrong
  path reads as "no data."
- **Confusing PID with what you think ran.** PIDs are reused; a renamed/deleted binary lies about its
  name in `ps`. `/proc/<pid>/exe` and auditd `exe=` are authoritative; `comm` can be set by the process.
- **Assuming auditd is on.** Unlike the auth log, auditd records *nothing useful* without rules. Check
  `auditctl -s` (enabled? how many rules?) and `auditctl -l` before concluding "there's no audit event."
- **Expecting container auditd/journald.** auditd is host-wide (not namespaced); journald needs systemd
  PID 1. In a plain container those sources are absent by design, not broken — use a VM or the samples.
- **Ignoring log gaps.** `auditd` `DAEMON_START`/rotate records, a truncated history, or a missing
  `wtmp` window can mean an attacker stopped logging. The gap itself is evidence.

## Key takeaways

- Linux telemetry is **fragmented**: there is no single channel. Source selection — auth log vs auditd
  vs pacct vs `/proc` — is the first skill, because each answers a different question.
- The auth log is default-on and tells you **who/from where/how** (`Failed`/`Accepted`, `password` vs
  `publickey`, `sudo`/`su`); it is the Linux twin of Windows 4625/4624.
- **auditd** is the process-and-file engine: one event is many records joined by `:serial`, and
  **`auid`** attributes actions across privilege changes. It records nothing without tuned, `-k`-keyed
  rules.
- **`/proc`** is live ground truth — `cmdline`, `exe` (survives deletion), `environ`, `fd` sockets — but
  only while the process runs.
- **Process accounting** catches *every* command (name only); **shell history** is weak, user-editable,
  and defeated in a dozen ways — treat an empty one as a finding.
- Normalise to **UTC**, join on **`auid`/`ses`/user/tty/time**, and read structured **journald** fields
  rather than grepping where you can.

## Further reading

- MITRE ATT&CK: **T1110** (Brute Force), **T1078** (Valid Accounts), **T1059.004** (Unix Shell),
  **T1548.003** (Sudo and Sudo Caching), **T1003.008** (`/etc/passwd` and `/etc/shadow`),
  **T1070.003** (Clear Command History), **T1053.003** (Cron). Data sources **DS0009 Process**,
  **DS0022 File**, **DS0017 Command**.
- The Linux Audit documentation: `auditd.conf(5)`, `auditctl(8)`, `ausearch(8)`, `aureport(8)`,
  `audit.rules(7)` (Linux man-pages project / the `linux-audit` project).
- Neo23x0 **`auditd` best-practice ruleset** and the CIS Benchmarks' audit sections — study as worked
  examples, not drop-in truth.
- `systemd-journald.service(8)` and `journalctl(1)` (freedesktop.org systemd docs).
- The Linux kernel `proc(5)` man page (the authoritative reference for every `/proc/<pid>` file).
- `acct(5)`, `lastcomm(1)`, `sa(8)` for process accounting; `pam.d(5)` and `sshd_config(5)` for the
  auth pipeline.
- **Laurel** (threat-hunting-oriented auditd event post-processor) and **go-audit** — for turning raw
  auditd into SIEM-friendly structured JSON.

## Detection and mitigation

This module's subject *is* detection, so this closing section is the reusable one: the **minimum Linux
logging posture**, the **auditd rules** that make execution and file access visible, and the
**baselines** that let a real detection surface.

**Minimum endpoint logging posture (baseline this on every Linux host you defend):**

1. **auditd deployed and immutable.** Install `auditd`, load a version-controlled ruleset from
   `/etc/audit/rules.d/`, and end it with **`-e 2`** (immutable until reboot) so an attacker cannot
   silently flush rules. Treat the ruleset as code; every rule carries a **`-k`** key. A practical
   starter set:

   ```
   -a always,exit -F arch=b64 -S execve -k exec        # every program execution (and -F arch=b32)
   -w /etc/shadow -p wra -k shadow-access               # reads/writes of the shadow file
   -w /etc/passwd -p wa  -k identity                    # account changes
   -w /etc/sudoers -p wa -k identity                    # sudoers tampering
   -w /etc/sudoers.d/ -p wa -k identity
   -w /etc/crontab -p wa -k cron                        # + /etc/cron.* , /var/spool/cron
   -a always,exit -F arch=b64 -S connect -F a2=16 -k net-connect   # outbound IPv4 connects
   -w /var/log/audit/ -p wa -k auditlog                 # tampering with the audit trail itself
   -e 2
   ```

   Tune `execve` auditing for volume (it is chatty); scope `connect` to high-risk contexts if needed.

2. **Authentication and sudo logging intact.** Ensure `authpriv` reaches a protected auth log, forward
   it off-host, and prefer **key-based SSH** (so any `Accepted password` is anomalous) with
   `PermitRootLogin no`. Enable **`sudo` I/O logging** (`log_input,log_output` in `sudoers`) on
   high-value hosts to capture full sessions.

3. **Process accounting on** (`acct`/`psacct`) as a cheap, hard-to-edit backstop to shell history —
   especially valuable because it catches non-interactive and scripted execution.

4. **Centralise and protect.** Forward auth log, syslog/journald, and auditd (ideally enriched via
   **Laurel/go-audit** into JSON) to the SIEM you build in Modules 15–16. Centralisation is what
   survives an attacker who truncates `~/.bash_history`, `rm`s a payload, or stops `auditd` locally —
   and the **absence** of expected forwarded events (an `auditd` `DAEMON_END`, a silent host) becomes
   its own high-fidelity alert. Protect `/var/log` and the audit trail with restrictive permissions and
   append-only forwarding.

**What to baseline, per source, before you hunt:**

- *Auth log:* which accounts log in, from where, and **by which method** (key vs password), and who
  legitimately uses `sudo`/`su` and for what. A password login on a key-only host, a new source IP for a
  service account, or `sudo` by an account that never escalates is the deviation — not raw volume.
- *auditd execve:* the normal set of programs and parents for the host's role (a web server runs its
  app and its package manager, not `nc`/`curl`-to-the-internet/`python -c`). Interactive shells spawned
  by service accounts (`www-data`, `postgres`) are high-signal anomalies.
- *File watches:* normal writers of `/etc/passwd`, `/etc/sudoers`, `/etc/cron.*`, and SSH
  `authorized_keys`. Any write by an interactive session is suspect; a *read* of `/etc/shadow` outside
  backup/password tooling is a finding.
- *Process accounting / history:* the commands a user role normally runs, so that recon one-liners
  (`id`, `uname -a`, `whoami`, `netstat`), download cradles, and an *empty* history stand out.
- *`/proc` / sockets:* which processes should hold network sockets and to where — an outbound connection
  from a process whose on-disk file is `(deleted)` is near-certain malice.

**Mitigation, briefly** (expanded in Module 08): key-only SSH with rate-limiting (`fail2ban`), least
privilege and tightly-scoped `sudoers`, removal of unneeded interpreters and SUID binaries, and
file-integrity monitoring on the identity and cron files above. But the mitigation that matters most
here is the same one as for Windows: **you cannot detect, scope, or respond to what you never recorded.**
Deploy auditd with real rules, keep the auth log and accounting on, and forward all of it off the host —
*then* hunt.
