# Lab: Threat Hunting Concepts and Practices — Run the Hunt Loop

Course: TH-200, Module 01 · Builds on `content.md` from this module (the hunt loop, hunt types, the
Pyramid of Pain, ATT&CK data sources).

This lab is **defensive and synthetic**. You do not attack anything. You are handed a slice of a
company's telemetry — endpoint process-creation events and network logs — covering one afternoon. A
*representative* intrusion is buried in it, surrounded by ordinary user activity and benign look-alikes
that will trip a careless filter. Your job is to **run the hunt loop**: form a hypothesis, decide which
data would settle it, query that data, confirm or deny, and produce a **structured hunt write-up** with
ATT&CK mappings. Every exercise's success condition is a **correct confirm/deny decision backed by the
specific log evidence** — never an attack you launched.

> **Legal / safety scope.** Everything runs against the fabricated logs in `telemetry/` (reproducible
> with `scripts/gen_telemetry.py`, seed 200). Internal hosts are **RFC1918** (`10.10.20.0/24`);
> "external" hosts are **RFC5737 TEST-NET** (`198.51.100.0/24`, `203.0.113.0/24`) and resolve to
> nothing; domains are **RFC 2606** reserved names. **No malware, implant, or C2 tool is shipped** —
> the intrusion is a set of log lines shaped like real artefacts. The provided scripts only *generate*
> benign logs or *read* them. Nothing is captured from a real network and nothing is uploaded.

## Goal

Prove you can run one full hunt loop and write it up: (1) turn an intel snippet into a **testable
hypothesis** with an ATT&CK anchor; (2) name the **data source and fields** that would confirm or deny
it; (3) **query** the telemetry and separate the real activity from the benign traffic that imitates
it; (4) **pivot** a single confirmed lead into the full intrusion chain across endpoint *and* network
data; (5) **scope** the activity (host, user, timeline); and (6) deliver a **hunt write-up** that maps
each step to ATT&CK and ends with a **durable detection** and the hunt's **data requirements**.

## Requirements

- **Python 3.8+** for the two helper scripts (standard library only — nothing to install). Pinned
  reference interpreter: **CPython 3.12.7**.
- A shell with `grep`, `awk`, `sort`, `uniq` (or PowerShell `Select-String` / `Group-Object`).
- A text editor for the write-up. Copy `templates/hunt_writeup.md` to start.
- **Optional:** Docker, to run the helpers in a pinned offline box (`python:3.12.7-alpine3.20`). Not
  required; the lab is pure local file analysis.

Provided files (this directory — **defensive only**):

```
lab/
  telemetry/                      # SYNTHETIC logs — the only thing you query
    process_creation.log          #   endpoint process-creation events (Sysmon EID 1 shape)
    network_conn.log              #   network connection summaries (Zeek conn.log shape)
    dns.log                       #   DNS queries (Zeek dns.log shape)
  scripts/
    gen_telemetry.py              # (re)generate the logs deterministically (seed=200)
    hunt_helpers.py               # READ-ONLY: parent/child analysis + beacon (cv) ranking
  templates/
    hunt_writeup.md               # the deliverable structure you fill in
```

The committed `telemetry/` is the seed-200 snapshot of `gen_telemetry.py`. Re-running it reproduces the
files; change `--seed` for a fresh variant (the *shape* of the intrusion stays, the exact bytes/ports
change).

## The telemetry schema

All three logs are tab-separated with a Zeek-style three-line header (`#separator`, `#path`,
`#fields`). Skip the first 3 lines when querying (`awk 'NR>3'`).

- `process_creation.log` fields: `ts host user pid ppid parent_image image command_line`
- `network_conn.log` fields: `ts uid orig_h orig_p resp_h resp_p proto service duration orig_bytes
  resp_bytes conn_state`
- `dns.log` fields: `ts uid orig_h resp_h query qtype answer`

Timestamps are UTC ISO-8601 so endpoint and network events can be correlated directly.

## Network / host diagram

```
   Analyst workstation (host OS)  -- python3 + shell; reads telemetry/, never a live network
        │  reads (never modifies)
        ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │  lab/telemetry/  (one afternoon of synthetic sensor + endpoint output) │
  │                                                                        │
  │  internal workstations (RFC1918)        "external" (RFC5737 TEST-NET)  │
  │   10.10.20.52  WIN-JSMITH  (jsmith) ─┬─►  203.0.113.42  payload stager │
  │        ^ patient zero                ├─►  198.51.100.77  C2 beacon      │
  │                                      └─►  198.51.100.200 CDN (benign)   │
  │   10.10.20.41  WIN-ALOPEZ   (benign) ───► 203.0.113.11  NTP (benign)    │
  │   10.10.20.47  WIN-RPATEL   (benign) ───► 198.51.100.150 update(benign) │
  │   10.10.20.60  WIN-ADMIN01  (benign) ───► ...                           │
  │   10.10.20.10  internal DNS resolver   10.10.20.5  domain controller    │
  └──────────────────────────────────────────────────────────────────────┘
```

Convention: **exactly one host is "patient zero."** Finding *which* one, and proving it, is the point —
do not assume it from this diagram; confirm it from the data. The three other workstations exist to
produce benign activity that looks superficially like the intrusion (an admin PowerShell, a
`GoogleUpdate` scheduled task, periodic NTP, chatty CDN browsing).

## Exercises

Ordered easy → hard. Each gives a scenario and a measurable success condition; **no solutions here** —
see `../answers/`. Commands assume you are in the `lab/` directory.

### Exercise 1 — Orient: read your data sources

Scenario: you cannot hunt in data you cannot read.

1. Open each file in `telemetry/`. Identify the `#fields` line and what each field means.
2. List the distinct internal hosts in `process_creation.log` and the distinct external destinations
   (`resp_h`) in `network_conn.log`.

**Success:** you can state, per log, which field carries (a) the process parent/child relationship,
(b) the command line, (c) the network destination and port, (d) connection timing and byte volume,
(e) the DNS query name — and you can list the four internal workstations and the external hosts they
contact. No verdict yet.

### Exercise 2 — Frame a testable hypothesis from intel

Scenario: your CTI team forwards one line: *"Commodity loaders arrive as macro-enabled Office
documents; the macro launches PowerShell to fetch a second stage."*

1. Rewrite it as a **hunt hypothesis** that names the behaviour, the data source, the exact fields,
   and a decision rule (what a confirming row looks like).
2. Map it to ATT&CK tactic(s) and technique ID(s).

**Success:** a one- or two-sentence hypothesis of the form *"a <parent> process spawns a <child>
process on a workstation,"* naming `process_creation.log` and the `parent_image`/`image` fields, with
at least the IDs **T1566 / T1204.002 / T1059.001**. You should be able to describe the confirming row
before querying.

### Exercise 3 — Test the hypothesis (endpoint)

Scenario: settle H2 against the data.

1. Query `process_creation.log` for processes whose **parent** is an Office application and whose
   **child** is a shell/script host. (`awk`, or `python3 -I scripts/hunt_helpers.py parents
   telemetry/process_creation.log`.)
2. Decide: confirm or deny? On which host and user, and at what time?
3. Explain why filtering on the child alone (`image = powershell.exe`) would have been wrong — point to
   the specific benign row it would have false-flagged.

**Success:** you confirm the hypothesis with the **single** matching event (host, user, timestamp,
pid/ppid), and you name the benign PowerShell row elsewhere in the data that a child-only filter would
have wrongly surfaced. State the ATT&CK technique for the confirmed event.

### Exercise 4 — Pivot the lead into a chain

Scenario: one odd process is a thread, not the whole story.

1. Using the confirmed PowerShell's `pid` as a parent, find its child processes; using its `ppid`,
   confirm its parent.
2. Order everything that process tree did on patient zero into a timeline.
3. Map each step to an ATT&CK tactic → technique.

**Success:** an ordered chain (document → shell → download → persistence → discovery) with a timestamp,
the command-line evidence, and an ATT&CK ID for each step (expect **T1204.002, T1059.001, T1105,
T1053.005, T1033, T1087.002**). Note the one benign scheduled-task registration elsewhere in the data
and say why it is *not* part of the chain.

### Exercise 5 — Analytics-driven hunt: find the C2 beacon

Scenario: different hypothesis, different method. *"The foothold maintains an automated C2 channel that
checks in on a timer."* This one you test by the **shape** of the traffic, not a known indicator.

1. Rank egress channels by inter-arrival regularity: `python3 -I scripts/hunt_helpers.py beacons
   telemetry/network_conn.log`.
2. Identify the beacon. Justify it from **three** signals beyond "it's regular": destination, byte
   volume/symmetry, and how it differs from the benign periodic traffic.
3. Explain, specifically, why **NTP** has an even lower cv yet is not your beacon, and why the **CDN**
   browsing is not either.
4. Pivot: find the `dns.log` query that resolved the C2 destination, and tie the beacon's start time to
   the endpoint chain from Exercise 4.

**Success:** you name the C2 channel (`orig_h`, `resp_h:port`), quote its approximate period, cv, and
connection count, and give the three corroborating signals; you correctly exclude NTP and the CDN with
reasons; and you link the DNS lookup and the beacon start to patient zero's process chain. ATT&CK:
**T1071.001** (and **T1105** for the stager download).

### Exercise 6 — Capstone: scope, correlate, write it up, and operationalise

Scenario: deliver the hunt.

1. Produce a single **timeline** that merges the endpoint chain (Ex. 4) and the network activity
   (Ex. 5) on patient zero, with the DNS lookup in its place.
2. Fill in `templates/hunt_writeup.md`: hypotheses, data sources + fields, queries run, findings
   (confirm/deny), the **ATT&CK technique → data source/field → evidence → detection** matrix, and the
   scope (host, user, window).
3. Write **one durable detection** (aim high on the Pyramid of Pain) and state the hunt's **data
   requirements** — the fields without which this hunt could not have been run.
4. Mark each matrix row **[reproduced]** (you confirmed it in `telemetry/`) or **[reasoned]** (you are
   inferring it, e.g. the initial phishing email itself, which is not in this dataset).

**Success:** a completed `hunt_writeup.md` that (a) identifies `10.10.20.52` / `WIN-JSMITH` /
`corp\jsmith` as patient zero with a correct ordered timeline; (b) maps every stage to the right ATT&CK
ID and the log/field that evidences it; (c) proposes at least one *behavioural* detection (not just the
C2 IP/domain/hash) and justifies its pyramid level; and (d) lists the data requirements and honestly
marks what is reproduced vs. reasoned. This is the deliverable the rest of TH-200 builds on.

## Teardown / reset

- Nothing to clean up: the exercises only **read** `telemetry/`. No services, no containers, no network.
- To restore a pristine dataset after experimenting, regenerate it:
  `python3 -I scripts/gen_telemetry.py --seed 200` (reproduces the committed files exactly).
- Optional Docker box leaves no state; the image tag is pinned. `docker rmi python:3.12.7-alpine3.20`
  if you want to reclaim the space.
