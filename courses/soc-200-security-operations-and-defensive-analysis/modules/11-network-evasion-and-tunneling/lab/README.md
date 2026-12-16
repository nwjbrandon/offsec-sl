# Lab: Network Evasion and Tunneling — Detection

Course: SOC-200, Module 11 · Builds on Module 09's network-sensor model (Zeek `conn/dns/ssl/http`
logs, flow metadata, signatures vs. anomaly detection).

This lab is **build-then-detect** and **defensive**. You work over **synthetic Zeek-style logs** that
contain *benign* traffic shaped exactly like each covert-channel family in `content.md`, then you write
and fire detections that separate the suspicious shapes from the benign traffic that imitates them.
Every exercise's success condition is **a detection you ran/wrote and the correct identification it
produced** — never a channel you opened.

> **Legal / safety scope.** Everything runs against the fabricated logs in `logs/` (reproducible with
> `scripts/gen_zeek_logs.py`) or an **offline Docker box on an RFC1918 private network you own**. All
> "external" addresses are **RFC5737 TEST-NET** ranges and resolve to nothing; nothing is captured from
> a real network and nothing is uploaded. The provided scripts are **defensive**: they generate benign
> logs or compute statistics over them. **No working C2, tunnel, or domain-fronting tool is shipped.**

## Goal

Prove you can: surface **beacons** (even with jitter) and reject benign periodic traffic; surface **DNS
tunneling** by volume × entropy and reject CDNs; catch **ICMP tunneling** by payload size; catch
**protocol/port mismatch** and **HTTP C2** from Zeek's `service` field and `http.log`; reason about
**domain fronting** and **JA3** anomalies; and assemble a **technique → artefact → data source →
detection → mitigation** matrix, marking each row **[reproduced]** or **[reasoned]**.

## Requirements

- **Python 3.8+** (standard library only — no packages to install). That is enough for every exercise.
- A text editor / `grep` / `awk` (or PowerShell `Select-String`) for field triage.
- **Optional:** Docker, to run the offline lab box (`docker/docker-compose.yml`, pinned
  `python:3.12.7-alpine3.20`; Zeek `6.0.3` for the advanced live-PCAP path). Not required.

Provided files (this directory — **defensive only**):

```
lab/
  logs/                         # SYNTHETIC Zeek-style TSV logs (benign + evasion shapes)
    conn.log                    #   connections: beacons, ICMP tunnel, protocol mismatch
    dns.log                     #   DNS: tunneling vs. CDN vs. normal
    ssl.log                     #   TLS: SNI + JA3 (rare JA3 on the covert channels)
    http.log                    #   HTTP: C2 User-Agent/URI, domain-fronting inner Host
  scripts/
    gen_zeek_logs.py            # (re)generate the logs deterministically (seed=200)
    beacon_analyzer.py          # READ-ONLY: rank conn.log channels by inter-arrival cv
    dns_entropy.py              # READ-ONLY: flag DNS tunneling by volume x entropy
  docker/
    docker-compose.yml          # optional offline lab box (pinned)
```

The committed `logs/` are a snapshot produced by `gen_zeek_logs.py`. Re-running it reproduces them; edit
the knobs/seed in that script for fresh variants.

## Network / host diagram

```
   Analyst workstation (host OS)  -- python3 only, or optional offline Docker box
        │
        ▼  reads (never modifies)
  ┌──────────────────────────────────────────────────────────────┐
  │  lab/logs/  (synthetic Zeek sensor output, one egress point)   │
  │                                                                │
  │  internal (RFC1918)        "external" (RFC5737 TEST-NET)        │
  │   10.10.10.25  victim  ───►  203.0.113.50   (beacon/ICMP C2)    │
  │   10.10.10.25  victim  ───►  203.0.113.60   (HTTP C2 on 443)    │
  │   10.10.10.25  victim  ───►  198.51.100.200 (domain fronting)   │
  │   10.10.10.25  victim  ───►  10.10.10.53    (DNS tunnel)        │
  │   10.10.10.30  normal  ───►  198.51.100.x   (benign contrast)   │
  └──────────────────────────────────────────────────────────────┘
```

Convention: **`10.10.10.25` is "patient zero"** — nearly every covert shape originates there.
**`10.10.10.30`** is a well-behaved host that produces the benign look-alikes.

## Exercises

Ordered easy → hard. Each gives a scenario and a measurable success condition; no solutions here (see
`../answers/`). All commands assume you are in `lab/scripts/` (adjust the log path otherwise).

### Exercise 1 — Orient: read the sensor output

Scenario: you cannot detect in logs you cannot read. Open each log and identify its fields.

1. Open `../logs/conn.log`, `dns.log`, `ssl.log`, `http.log`. Note the `#fields` header line.
2. List the distinct internal hosts (`id.orig_h`) and the "external" destinations they talk to.

**Success:** you can state, per log, which fields carry (a) the beacon timeline, (b) the protocol/port
mismatch, (c) DNS record type, (d) the SNI and JA3, (e) the HTTP User-Agent/Host — and you can name the
one internal host that talks to the most distinct suspicious destinations.

### Exercise 2 — Beacon hunting (and rejecting benign periodicity)

Scenario: find automated check-ins without alerting on NTP.

1. Run `python3 -I beacon_analyzer.py ../logs/conn.log`.
2. Read the `cv` column (inter-arrival jitter) and the `service` column.

**Success:** you name every channel the tool flags `BEACON?`, you explain why the **NTP** channel is
*not* a beacon alert despite its very low `cv`, and you explain why the normal web-browsing channel has
a high `cv`. State, for one flagged beacon, the two `conn.log` fields (besides timing) that corroborate
C2 (byte volume/symmetry).

### Exercise 3 — DNS tunneling vs. CDN

Scenario: one parent domain is a tunnel; another is just a chatty CDN.

1. Run `python3 -I dns_entropy.py ../logs/dns.log`.
2. Compare the flagged parent domain against the high-volume-but-benign one.

**Success:** you identify the tunnel parent domain and justify it from **three** signals (query volume,
average label entropy, record type), and you explain precisely why the CDN domain — despite similar
query volume — is **not** a tunnel. State the mitigation.

### Exercise 4 — ICMP tunneling (the one the beacon tool misses)

Scenario: the beacon analyzer rated the victim's ICMP channel "irregular". It is still a tunnel.

1. Filter `conn.log` for `proto=icmp` (e.g. `awk -F'\t' '$7=="icmp"' ../logs/conn.log`).
2. Compare the victim's ICMP payload sizes and volume against the benign ping.

**Success:** you identify the ICMP tunnel by **payload size and volume**, you state the approximate
benign-ping baseline you are comparing against, and you explain in one sentence why **interval/`cv`
analysis is the wrong detector** for this family. State the mitigation.

### Exercise 5 — Protocol mismatch & HTTP C2 over 443

Scenario: something is speaking the wrong protocol on a trusted port.

1. In `conn.log`, find rows where `service` disagrees with `id.resp_p`.
2. Pivot the matching `uid`s into `http.log` and inspect `user_agent`, `method`, `uri`.

**Success:** you identify the protocol/port-mismatch channel from the `service` field, and you justify
"HTTP C2" from **two** `http.log` tells (anomalous/outdated User-Agent and repetitive method+URI) plus
its beacon timing. Contrast with the benign HTTP-on-80 browsing. State the mitigation.

### Exercise 6 — Domain fronting & JA3 anomaly

Scenario: a connection's TLS SNI names an allowed CDN, but the inner request does not.

1. For the victim's `198.51.100.200` connections, read `ssl.log` `server_name` and the **JA3**.
2. Join the same `uid`s to `http.log` and read the `host` header.

**Success:** you identify the domain-fronting connections from the **SNI (`ssl.log`) ≠ Host
(`http.log`) mismatch** on the same `uid`, you note that the same **rare JA3** appears here and on the
beacon channel (and never on benign browsing), and you state honestly **which part is only detectable
with TLS inspection** (the inner Host) and what you would fall back to without it. State the mitigation.

### Exercise 7 — Write a detection and fire it

Scenario: turn one family's artefact into a reusable rule and prove it fires correctly.

1. Pick one: the **beacon** rule (low `cv` + small symmetric bytes + non-whitelisted destination) **or**
   the **DNS-tunnel** rule (volume × entropy × data-record type). Express it as a `beacon_analyzer.py` /
   `dns_entropy.py` threshold run, or as a pseudo-SIEM rule (fields + condition).
2. Fire it against `logs/`: confirm it flags the real covert channel **and not** the benign contrast
   (NTP / CDN / normal browsing). Tune a threshold (`--max-cv`, `--min-entropy`) and observe the effect.

**Success:** a written rule, a true-positive identification, and a stated reason it does **not** fire on
the named benign contrast. Bonus: regenerate a variant with `gen_zeek_logs.py` (new seed) and confirm
your rule still fires.

### Exercise 8 — Capstone: reconstruct patient zero and build the matrix

Scenario: tie every shape back to one host and produce the report deliverable.

**Success:** (a) a short timeline showing that `10.10.10.25` is the common origin of the beacon, the DNS
tunnel, the ICMP tunnel, the HTTP-C2/protocol-mismatch channel, and the domain-fronting channel, with
the rare JA3 linking the TLS ones; and (b) a table with one row per family (beacon, DNS tunnel, ICMP
tunnel, HTTP C2 / protocol mismatch, domain fronting, JA3) and columns **technique → MITRE ID →
unavoidable artefact → data source/field → detection logic → mitigation**, each row marked
**[reproduced]** (you ran it against `logs/`) or **[reasoned]** (e.g. the inner-Host half of fronting
without a TLS proxy, live JA3 computation). Map IDs to **T1071 / T1573 / T1572 / T1095 / T1048 /
T1090.004**.

## Teardown / reset

- Nothing to clean up: the exercises only **read** `logs/`. To restore a pristine snapshot after editing,
  run `python3 -I scripts/gen_zeek_logs.py` (seed=200 reproduces the committed logs).
- If you used the Docker box: `docker compose -f docker/docker-compose.yml down` removes the container
  and its isolated network. The image tag is pinned; no state persists.
