# Lab: Linux Endpoint Introduction

Course: SOC-200, Module 07 · Level 200 (defensive / OSDA).

This is a **build-then-detect** lab. You own everything in it: a disposable **`debian:12.8-slim`**
container for the telemetry you can generate live, plus small **synthetic sample logs** (hand-made for
this module, not captured from any real system) for the two host-wide sources a container cannot
produce. Your job is the SOC analyst's job on Linux: enable the right sources, generate benign and
benign-looking-but-suspicious activity, then **locate and correctly interpret** the resulting events.
A success condition below is met only when your answer identifies the **exact source and line(s)** and
reads the **right fields** — not just "something happened."

> **Legal / ethical scope.** Everything runs on a container and sample files you own. No real hosts,
> captures, credentials, or third-party systems. IPs use the RFC 5737 documentation range
> (`203.0.113.0/24`) and RFC 1918 internal space on purpose. The "attacker" activity is benign
> commands run against your own container; you are practising *detection*, not intrusion.

## Goal

Prove you can: pick the correct Linux source for a question; read `sshd`/`sudo`/`su`/PAM auth events;
join and interpret auditd records (and attribute them by `auid`); inspect a live process through
`/proc`; use process accounting and judge shell history honestly; read structured journald fields; and
correlate several sources into one timeline of a single incident with ATT&CK mappings.

## Requirements

- **Docker** with Compose v2 (`docker compose version` ≥ 2.x) for exercises 1, 4, 5 (live parts).
- **Python 3.12** for `scripts/parse-audit.py` (read-only auditd joiner; standard library only).
- `jq` (optional) for the journald JSON exercise — `grep`/Python work too.
- No internet, no VM required. **Optional:** a Linux VM you own (any distro with `auditd` and
  `systemd`) if you want to reproduce the auditd/journald samples *for real* — the content's Detection
  section lists the exact rules.

## What is reproducible where (read this first)

| Source | Exercise | Reproducible in the container? |
|---|---|---|
| Auth log (`sshd`/`sudo`/`su`) | 1, 2 | **Yes** — `rsyslogd` + `sshd` you start |
| Shell history, `/proc` | 4 | **Yes** |
| Process accounting (`lastcomm`) | 5 | **Maybe** — needs `CONFIG_BSD_PROCESS_ACCT`; sample reasoning if not |
| **auditd** records | 3, 7 | **No** — host-wide kernel subsystem; use `samples/audit.log` or a VM |
| **journald** export | 6 | **No** — needs systemd PID 1; use `samples/journal.json` or a VM |

This split is by design, not breakage. See the honesty note in `content.md`.

## Provided files

```
lab/
  README.md                 (this file)
  docker-compose.yml        pinned debian:12.8-slim endpoint (hostname web01)
  scripts/
    setup-endpoint.sh       install + start rsyslog, sshd, process accounting (run in container)
    generate-benign.sh      produce benign activity to locate (run in container)
    parse-audit.py          read-only: join auditd records by serial, decode EXECVE/PROCTITLE
  samples/
    audit.log               synthetic /var/log/audit/audit.log for host web01 (the incident)
    auth.log                synthetic /var/log/auth.log for the same incident
    journal.json            synthetic `journalctl -o json` export (one object per line)
```

## Environment the data describes

```
   external                         CORP internal (10.10.10.0/24)
  203.0.113.37  ──SSH brute force──▶  web01 (10.10.10.60, Debian, public-facing)
       │                                 user deploy (uid/auid 1005), admin asmith (1001)
       └── guess lands 10:05:22 ──▶  deploy session 57: sudo cat /etc/shadow, curl download,
                                      crontab persistence, append to /etc/passwd
   baseline: nightly CI at 10.10.10.50 logs in as deploy with a KEY (09:58)
```

## Setup

```bash
docker compose up -d
docker compose exec endpoint bash /opt/lab/scripts/setup-endpoint.sh   # starts rsyslog + sshd
docker compose exec endpoint bash                                      # work interactively
```

The samples need no setup — read them directly, or with the helper:

```bash
python3 -I scripts/parse-audit.py samples/audit.log
```

Record all times in **UTC**. Do not read `answers/` until you have worked an exercise.

### Exercise 1 — Enable and prove the telemetry (warm-up, container)

Run `setup-endpoint.sh`, then prove each reproducible source works: generate one benign event per
source and locate it.

1. Write an `authpriv` message with `logger` and find it in the auth log.
2. From another terminal, `ssh deploy@localhost` with a wrong password then the right one
   (`Sup3rSecret!`), and find **both** the failure and the success in the auth log.
3. Run `generate-benign.sh`; confirm process accounting recorded a command (or confirm your kernel
   lacks it and say how you confirmed).

**Success condition:** you can name the file each event landed in and quote the line, and you can state
*why* auditd and journald produced nothing in the container.

### Exercise 2 — Read the authentication log (`samples/auth.log`)

Using only `samples/auth.log`, answer:

1. Identify the **brute-force burst**: source IP, which accounts were tried, how you tell an
   `invalid user` attempt from a real-account failure, and the time window.
2. Identify the **login that succeeded** and the single property of that line that should alarm you on
   this host (hint: compare it to the 09:58 baseline login).
3. Identify the **privilege escalation** and the exact command run as root.

**Success condition:** correct source IP and account for the success, the **`password` vs `publickey`**
observation stated explicitly, and the `sudo … COMMAND=` line quoted — each with the line that proves it.

### Exercise 3 — Join and interpret auditd records (`samples/audit.log`)

Raw auditd is fragments; the event is all records sharing one `audit(...:serial)`. Using the raw file
and/or `parse-audit.py`:

1. Find the event where `/etc/shadow` was read. Give its **serial**, the **`key`**, the **`auid`** and
   **`euid`**, and explain what the `auid`≠`euid` combination tells you about attribution.
2. Reconstruct the full command of the `curl` event from its **EXECVE** record (all `a0..aN`).
3. Decode the PROCTITLE hex `636174002F6574632F736861646F77` by hand (or show the command you used)
   and confirm it matches the EXECVE you read in (1)'s neighbouring `exec` event.
4. List every event attributable to login user `deploy` and name the auditd query that would retrieve
   them on a real host.

**Success condition:** correct serial + key + `auid=1005`/`euid=0` for the shadow read with a correct
one-sentence attribution explanation; the curl command fully reconstructed; the hex decoded to
`cat /etc/shadow`; and `ausearch -ua deploy` (or `--key`) named.

### Exercise 4 — Live process inspection via `/proc` (container)

`generate-benign.sh` leaves a `sleep 600` running and prints its PID. With that PID:

1. Recover the exact argv from `/proc/<pid>/cmdline` (remember the NUL separators).
2. From `/proc/<pid>/status`, give the process's real and effective **Uid** and its **PPid**.
3. Explain, in one or two sentences, what `/proc/<pid>/exe` would show if the binary had been deleted
   after launch, and why that is more trustworthy than `~/.bash_history` for "what is this process."

**Success condition:** the argv recovered as readable text, the correct Uid/PPid from `status`, and a
correct statement about `exe` surviving deletion (`… (deleted)`) and recoverability while the process
lives.

### Exercise 5 — Process accounting vs. shell history (container)

If process accounting is available (`setup-endpoint.sh` tells you), run a couple of commands as
`deploy`, then:

1. Show the command appears in `lastcomm deploy` **and** explain what `lastcomm` does *not* tell you
   about it that auditd's EXECVE would.
2. Clear `deploy`'s history (`cat /dev/null > ~/.bash_history` or `unset HISTFILE`) and run another
   command; show that history now hides it but process accounting still has it.
3. List three distinct ways a user can keep a command out of `~/.bash_history`.

(If your kernel lacks process accounting, answer 1 and 3 from the content and the samples — the point
is the comparison, not the live capture.)

**Success condition:** a command shown present in `lastcomm` but absent from a cleared history, the
"name only, no arguments" limitation of pacct stated, and three valid history-evasion techniques.

### Exercise 6 — Read the structured journal (`samples/journal.json`)

`samples/journal.json` is one JSON object per line, as `journalctl -o json` emits.

1. Using `jq` or Python, list every entry whose `SYSLOG_IDENTIFIER` is `sshd`, in time order
   (`__REALTIME_TIMESTAMP` is microseconds since epoch — convert to UTC).
2. Find the entry that indicates the audit trail itself was touched, and say why that entry matters to
   an analyst even though its `PRIORITY` looks routine.
3. State one thing the journal gives you here that grepping `auth.log` does not.

**Success condition:** the sshd entries listed in correct UTC order, the `auditd … rotating log files`
entry identified as a potential tamper / log-gap signal, and one correct advantage of structured fields
(e.g. `_SYSTEMD_UNIT`/`_UID`/`_PID` querying) named.

### Exercise 7 — Capstone: correlate the incident and recommend detection

Combine `samples/audit.log` + `samples/auth.log` (+ `journal.json` to corroborate). Run:

```bash
python3 -I scripts/parse-audit.py samples/audit.log
```

Produce:

1. A single **chronological timeline** (UTC) of the incident on `web01`, each row giving the time,
   source(s), the stage, the **ATT&CK technique ID**, and the one-line evidence — from the brute force
   through the shadow read, download, cron persistence, and the `/etc/passwd` backdoor.
2. A 3–5 sentence **incident summary** an IR handler could act on, ending with a containment action.
3. A short **detection recommendation**: two `auditd` rules (with `-k` keys) that catch the two
   highest-value actions here, and the **one** change to `sshd` that would have prevented the initial
   access — tying back to the content's Detection section.

**Success condition:** a timeline covering brute force → valid-account login → privilege escalation /
credential access (shadow) → ingress tool transfer → persistence (cron) → account manipulation, each
with a correct technique ID and cited line(s); a summary naming `deploy`, `web01`, and `203.0.113.37`
correctly; and detection recommendations that include a `-w /etc/shadow` watch (or equivalent) and
**key-only SSH** (`PasswordAuthentication no`) as the preventive control.

## Teardown / reset

```bash
docker compose down            # removes the container; nothing persists (image stays cached)
```

The sample files mutate no system state — to "reset" the analysis exercises, just discard your notes.
`parse-audit.py` is read-only and writes nothing. To rebuild the live endpoint from scratch, rerun
`docker compose up -d` and `setup-endpoint.sh`.
