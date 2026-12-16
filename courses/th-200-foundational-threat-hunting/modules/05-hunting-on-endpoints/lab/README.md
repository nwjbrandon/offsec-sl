# Lab: Hunting on Endpoints

Course: TH-200, Module 05 · Level 200 (OSTH)

## Goal

A CrowdStrike-style endpoint fleet has one intrusion buried in a day of benign
activity. Working only from exported process telemetry and a stdlib stacking tool,
you will **hunt the intrusion out of the noise**, reconstruct the full chain across
both Windows and Linux, and document it with evidence and MITRE ATT&CK mappings —
exactly as you would hand to IR and detection engineering (Module 03).

You get no signatures and no IoC list to match. You get a hypothesis and the
least-frequency-of-occurrence technique. That is the point.

### The hypothesis (your starting point)

> Carrying forward the TLP:AMBER "CRIMSON TARPON" ransomware advisory from the
> Module 03 scenario: **an affiliate gained initial access via a malicious Office
> document on a finance workstation, used living-off-the-land binaries to establish
> persistence and steal credentials, moved laterally to the file server, and may
> have pivoted to the internet-facing Linux web application.** Test it against the
> endpoint telemetry below.

## Requirements

- Python **3.8+** (standard library only — no packages, no internet, no SIEM).
- The two sample logs in `data/` and the tools in `scripts/`. Nothing to install.
- Runs on any OS (Linux/macOS/Windows). All commands use `python3 -I`.

Everything here is **original synthetic data**. Hostnames, users, and the C2 IP
(from the RFC 5737 documentation range `198.51.100.0/24`) are fictional. No real
systems are involved; nothing is OffSec material.

## What the data is, and how it differs from a live fleet

| File | Represents | Honest simplifications |
|------|-----------|------------------------|
| `data/sysmon.ndjson` | Windows Sysmon events exported to JSON (one event per line): EID 1 process create, EID 3 network, EID 10 process access, EID 11 file create, EID 13 registry | One day, ~70 events, 6 hosts. A real fleet is millions/day. Hashes/GUIDs omitted for readability. |
| `data/auditd.ndjson` | Linux auditd `execve`, **already normalized** (one JSON object per execution: `exe`, `comm`, `pexe`, `pcomm`, `uid`, `pid`, `ppid`, `cmdline`) | Real auditd splits each exec across `SYSCALL`+`EXECVE` records you must join (see `content.md`). We pre-joined them so you hunt, not parse. |

To generate your own on a VM you own: Sysmon **v15.15** + a community config on
Windows; auditd **3.x** with `-a always,exit -F arch=b64 -S execve -k exec` on
Linux. `scripts/gen_telemetry.py` reproduces *this* dataset deterministically.

## The environment being monitored

```
                         CORP domain (Windows)                 DMZ (Linux)
  +-------------+   +-------------+   +-------------+     +----------------+
  | FIN-WS-04   |   | FIN-WS-07   |   | HR-WS-02    |     | WEB-APP-01     |
  | mbrown      |   | alee        |   | ksingh      |     | nginx, www-data|
  +------+------+   +-------------+   +-------------+     +--------+-------+
         |                                                        |
         | (lateral)                                              | (public)
  +------v------+   +-------------+   +-------------+     +--------v-------+
  | FIN-FS-01   |   | FIN-WS-12   |   | DC01        |     | BUILD-01 DB-01 |
  | file server |   | jdoe        |   | domain ctrl |     | deploy / ubuntu|
  +-------------+   +-------------+   +-------------+     +----------------+
                 Telemetry -> data/sysmon.ndjson        -> data/auditd.ndjson
```

## The tool: `scripts/stack.py`

Stacking / least-frequency-of-occurrence over either log. It groups by the
field(s) you choose, counts, and sorts **rarest-first** (the hunt surface is the
tail). Derived fields `pair` (parent>child), `img`, `cmd`, `cmdlen`, `user`, `host`
are computed for both platforms; raw fields (`EventID`, `DestinationIp`,
`TargetObject`, `SourceImage`, ...) work too.

```
python3 -I scripts/stack.py --help
python3 -I scripts/stack.py sysmon --field pair --where EventID=1     # rarest first
python3 -I scripts/stack.py sysmon --field img  --where EventID=1 --bottom 12
python3 -I scripts/stack.py sysmon --field cmd  --where 'cmdlen>150'
python3 -I scripts/stack.py auditd --field pair
python3 -I scripts/stack.py sysmon --field host --field img --top 10  # most common
```

Filters (`--where`, repeatable, ANDed): `F~V` contains · `F=V` equals · `F!=V` not ·
`F>N` / `F<N` numeric. You may of course also read the raw lines with any tool you
like (`grep`, `jq`, Python) — `stack.py` just makes LFO one command.

> Run the generator once if `data/` is empty:
> `python3 -I scripts/gen_telemetry.py`

## Exercises

Each exercise has a measurable success condition. Do not read `answers/` until you
have a candidate for each. Record, for every finding, the **evidence** (host, time,
the exact event) and the **ATT&CK technique ID** — you will need both for the final
write-up and it is how real hunts are scored.

### Exercise 1 — Baseline the fleet (warm-up)

Before hunting anomalies you must know "normal". Stack the Windows parent→child
pairs and identify the **three most common** chains; explain in one line each why
they are benign. Do the same for the Linux pairs.

**Success:** you can name the fleet's baseline tall stacks and state, specifically,
why `sh` being spawned by `cron` and `powershell` being spawned by `gpscript.exe`
are *expected* here (so you will not chase them later).

### Exercise 2 — Find the initial-access chain

Using parent→child stacking, find the single Windows chain that represents a
malicious document executing code, and the single Linux chain that represents a web
shell.

**Success:** you identify the two anomalous pairs, the hosts and users they ran as,
and the ATT&CK technique for each (one is execution-from-document, one is a
server-side web shell).

### Exercise 3 — Surface the LOLBins and read their intent

Stack the Windows process images and inspect the rare tail. For each rare binary,
decide from its **command line** whether it is abuse or legitimate admin use. One
rare binary in this data is benign — find it and justify clearing it.

**Success:** a list of the abused LOLBins with the ATT&CK technique each maps to
(download, scriptlet load, shadow-copy deletion, credential dump), plus the one
rare-but-benign binary you cleared and why.

### Exercise 4 — Decode the stager and find the payload drop

Find the encoded PowerShell command line (hint: it is the length outlier) and the
LOLBin download that follows it. Identify the dropped file path and the network
destination the stager contacted.

**Success:** the C2 IP and port, the downloaded filename, and the two ATT&CK
techniques (encoded execution + ingress tool transfer). You do not need to decode
the base64 — explain what signals make it malicious regardless.

### Exercise 5 — Hunt persistence and credential access

Find how the intrusion persists on the finance workstation (there are **two**
mechanisms) and how it steals credentials (an in-memory indicator, not a new
process alone).

**Success:** the two persistence artifacts with their ATT&CK sub-techniques and the
masquerading names they use; and the credential-access event, the source process,
the target, and why the `GrantedAccess` value matters.

### Exercise 6 — Pivot across hosts and platforms

Take the single strongest shared indicator you have and pivot with it. Show that the
Windows intrusion and the Linux web-shell activity are **the same campaign**, and
find the lateral movement from the workstation to the file server.

**Success:** the one indicator that links Windows and Linux; the lateral-movement
event (what ran on FIN-FS-01, with what parent, and the technique); and the
ransomware-prep action on the file server.

### Exercise 7 — Write the hunt finding (capstone)

Combine everything. Produce a short hunt write-up for this intrusion in the
Module 03 format: hypothesis + verdict, a **time-ordered chain** per platform,
each stage tagged with its ATT&CK ID, affected assets, confidence, and a one-line
detection recommendation for the two highest-value findings.

**Success:** a single page that lets an IR analyst scope the incident without
re-running your queries — and that another hunter could reproduce from your
listed commands. This is the deliverable; the earlier exercises are its evidence.

## Teardown / reset

Nothing persists outside this folder and no services are started. To reset the
sample logs to their shipped state, regenerate them deterministically:

```
python3 -I scripts/gen_telemetry.py
```

If you built your own Sysmon/auditd VM to practice, revert it to a clean snapshot
and, if you no longer need the logging, remove the auditd rule
(`auditctl -D`) and uninstall Sysmon (`Sysmon64.exe -u`).
