# Lab: SIEM Part Two — Reconstruct a Multi-Stage Intrusion (Capstone)

Course: SOC-200, Module 16 · Builds on **Module 15** (your ELK stack and ingest skills) and the whole
course (Sysmon/Windows endpoint, Linux, Zeek network, Active Directory tradecraft).

This is the course's **capstone detection challenge**. You are handed a **synthetic, multi-source
intrusion dataset** — ~950 ECS-normalized events from five log sources — in which a single adversary
runs a full kill chain against the CORP.LOCAL estate, buried in benign baseline noise. Your job is to
**ingest it, detect each stage, correlate the stages into one narrative, and reconstruct the intrusion
as an incident timeline**. Success is **detections firing at every stage** and a **timeline that
reconstructs the chain** — not any single alert.

> **Legal / safety scope.** Everything runs against the fabricated `data/events.ndjson` (reproducible
> with `scripts/gen_intrusion_logs.py`, seed=216) on a **local single-node ELK you own**, or fully
> offline with `scripts/hunt.py`. No event describes a real host, user or capture; all internal
> addresses are RFC1918 and every "external" address is RFC5737 TEST-NET and resolves to nothing. The
> provided scripts are **defensive**: they generate benign data, load it into *your* local index, or
> compute detections over it. **No attack tool, C2, or exploit is shipped.** The stack runs with
> **security disabled on localhost** as a throwaway teaching shortcut — never expose its ports and
> never put real data in it.

## Goal

Prove you can, against one dataset: (1) **ingest and verify** it in a SIEM; (2) write a **detection per
kill-chain stage**; (3) **correlate** across endpoint, network, AD and Linux by principal/host/IP/time;
(4) separate the intrusion from the benign baseline using **enrichment/allowlists**; and (5) deliver an
**incident timeline** mapping each stage to MITRE ATT&CK, plus a short **coverage/gap analysis**.

## Requirements

- **Python 3.8+** (standard library only). This alone completes every exercise via `scripts/hunt.py`.
- **Optional but recommended: Docker + Docker Compose**, to run the real SIEM
  (`docker/docker-compose.yml`, pinned `elasticsearch:8.15.3` + `kibana:8.15.3`). **Budget ~4 GB free
  RAM**; on Linux set `sudo sysctl -w vm.max_map_count=262144`. If you cannot spare the RAM, do the
  whole lab offline with `hunt.py` — it reproduces every detection.
- `jq` is handy for ad-hoc triage of the NDJSON but is not required.

Provided files (this directory — **defensive only**):

```
lab/
  data/
    events.ndjson            # SYNTHETIC multi-source dataset (~950 ECS events), seed=216 snapshot
    README.md                # data dictionary: sources, ECS fields, estate
  scripts/
    gen_intrusion_logs.py    # (re)generate the dataset deterministically
    load_elastic.py          # READ-the-file / bulk-load it into your LOCAL Elasticsearch
    hunt.py                  # READ-ONLY offline detection harness (one hunt per stage)
  docker/
    docker-compose.yml       # optional local ELK (pinned ES 8.15.3 + Kibana 8.15.3)
```

## Network / estate diagram

```
   Analyst (host OS): python3  +  optional local ELK (localhost:9200 / :5601)
        │  ingest + query (never modifies the dataset)
        ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │  data/events.ndjson  — five sources, one ECS index                     │
  │                                                                        │
  │   DC01   10.10.10.10   domain controller + resolver (CORP.LOCAL)       │
  │   WS01   10.10.10.21   CORP\jsmith  ── PATIENT ZERO ──┐                 │
  │   WS02   10.10.10.22   benign workstation             │ every stage     │
  │   FS01   10.10.10.30   file server   (lateral target) │ originates here │
  │   SQL01  10.10.10.40   SQL server    (kerberoast)     │                 │
  │   WEB01  10.10.10.50   Linux jump box (SSH pivot)     │                 │
  │   C2     203.0.113.50  pretend C2 (TEST-NET-3) ◄──────┘ beacon + exfil  │
  └──────────────────────────────────────────────────────────────────────┘
```

Convention: **`jsmith` on `WS01` (10.10.10.21)** is patient zero — every malicious stage ties back to
that principal/host. `WS02`, benign SSH to `WEB01`, NTP, and a chatty CDN-like DNS parent are the
**benign look-alikes** your detections must *not* fire on.

## Setup

**Offline path (no Docker):** nothing to set up. Verify the dataset:
```
cd lab/scripts
python3 -I hunt.py --list                 # list the per-stage hunts
python3 -I hunt.py                         # run them all (or re-generate: gen_intrusion_logs.py)
```

**SIEM path (Docker):**
```
cd lab
docker compose -f docker/docker-compose.yml up -d        # wait ~60-90s for ES "green"
python3 -I scripts/load_elastic.py --recreate            # bulk-load events.ndjson -> soc200-mod16
# Kibana http://localhost:5601 -> Stack Management -> Data Views -> create "soc200-mod16*",
#   time field @timestamp. Set the time range to 2025-03-11 12:30-13:40 UTC. Use Discover + Lens.
```

## Exercises

Ordered easy → hard. Each gives a scenario and a **measurable success condition**; no solutions here
(see `../answers/`). Offline commands assume you are in `lab/scripts/`; SIEM queries are KQL for Kibana
Discover unless noted.

### Exercise 1 — Ingest and verify the pipeline

Scenario: you cannot detect in data you have not confirmed landed and parsed.

1. Either load into ELK (`load_elastic.py --recreate`) or run `hunt.py --list` offline.
2. Confirm all **five** `event.dataset` values are present and the event count is ~950. In Kibana,
   confirm `@timestamp` parses and `source.ip`/`destination.ip` are typed as `ip` (CIDR queries work).

**Success:** you can state the five sources and their counts, the overall time range (UTC), and you can
name which fields carry (a) a Windows event code, (b) a process parent/child, (c) a TLS JA3, (d) a
Kerberos ticket encryption type, (e) a Linux auth outcome.

### Exercise 2 — Find patient zero (cross-source pivot)

Scenario: triage a tip that "something is odd with jsmith."

1. Query everything one principal did across all sources: `user.name : "jsmith"` (sort by time).
2. Add the host/origin view: `host.name : "WS01" or source.ip : "10.10.10.21"`.

**Success:** you identify `jsmith` / `WS01` / `10.10.10.21` as patient zero and can list, in time order,
at least six distinct suspicious actions it is responsible for across **at least three different
sources** (endpoint, network, AD).

### Exercise 3 — Detect initial access and execution

Scenario: how did they get in and run code?

1. Hunt for an Office application spawning a shell (`process.parent.name` ∈ Office apps,
   `process.name` = `powershell.exe`), and for encoded/hidden PowerShell.
2. Tie it to the phishing-document download that precedes it.

**Success:** you name the exact parent→child process event (with timestamp and host), quote the
encoded-PowerShell command line, and identify the delivery (the downloaded `.doc` and its host). Map to
**T1566.001 / T1204.002 / T1059.001**.

### Exercise 4 — Detect the C2 beacon (and reject NTP)

Scenario: one outbound channel is an implant; one is just NTP.

1. Over `zeek.conn`, group by `(source.ip, destination.ip, destination.port)` and compute inter-arrival
   regularity (coefficient of variation). `hunt.py --only beacon` does this.
2. Compare the flagged channel against the NTP channel.

**Success:** you identify the beacon to `203.0.113.50:443` (low CV over many small symmetric flows, rare
JA3 `e7d705…`) and explain precisely why the **NTP** channel — which has an even *lower* CV — is **not**
an alert. Map to **T1071.001 / T1573**.

### Exercise 5 — Detect persistence and credential access

Scenario: they want to survive a reboot and steal secrets.

1. Hunt `windows.sysmon` for a Run-key write (code 13) and a scheduled-task create; corroborate with
   Security `4698`.
2. Hunt code 10 (process access) for a non-system process opening `lsass.exe`.

**Success:** you identify the Run key + scheduled task (name and payload path) and the LSASS access
(source process, `granted_access`, suspicious `call_trace`). Map to **T1547.001 / T1053.005 /
T1003.001** and state the response from the runbook.

### Exercise 6 — Detect AD enumeration and lateral movement

Scenario: the foothold reaches for the domain.

1. Hunt for discovery commands (`net group "Domain Admins"`, `nltest`) and the burst of `4662` LDAP
   directory reads on **DC01** from a single principal.
2. Hunt for the lateral move: a **type-3 NTLM** `4624` plus a `7045` service install on **FS01** driven
   *from* 10.10.10.21, and the **SSH pivot + `sudo cat /etc/shadow`** on the Linux **WEB01**.

**Success:** you identify the AD-recon burst (and dedupe the 28 events into one logical alert), the
NTLM/PSEXESVC lateral move onto FS01 with its origin IP, and the Linux pivot. Explain why `source.ip`
(not just `host.name`) was essential. Map to **T1087.002 / T1069.002 / T1021.002 / T1570**.

### Exercise 7 — Detect the AD attack and AD persistence

Scenario: the domain itself is now the target.

1. Hunt `4769` for **RC4 (`0x17`)** ticket encryption (Kerberoasting) and `4662` for **replication**
   access (`DS-Replication-Get-Changes[-All]`, the DCSync GUIDs) by a non-DC principal.
2. Hunt `4720` + `4728` for a new account added to **Domain Admins**.

**Success:** you identify the Kerberoast TGS requests (and the SPNs targeted), the DCSync replication
reads from `jsmith`@10.10.10.21, and the `svc_helpdesk` account creation + Domain Admins addition. Map
to **T1558.003 / T1003.006 / T1136.002 / T1098**. State why DCSync from a workstation user is
impossible-by-role (enrichment).

### Exercise 8 — Detect exfiltration

Scenario: data is leaving.

1. Hunt `zeek.conn` for an outlier `source.bytes` to an external destination.
2. Hunt `zeek.dns` for a high-entropy TXT-record burst to a single parent domain.

**Success:** you identify the ~48 MB egress to `203.0.113.50` (same rare JA3 as the beacon) and the DNS
exfil parent, and explain why the benign CDN-like DNS parent — despite high query volume — is **not**
exfil (entropy + record type). Map to **T1041 / T1048**.

### Exercise 9 — Write a correlation rule and fire it

Scenario: turn two single-event hunts into one high-confidence detection.

1. Express a **correlation/sequence rule**: e.g. "Office→PowerShell on a host, **then** a new
   low-CV beacon from that host within 10 minutes" — or "LSASS access **then** a Kerberoast/DCSync by
   the same principal." Write it as an EQL `sequence by host.name with maxspan=…` (SIEM path) or as a
   pair of `hunt.py` outputs joined on host/user (offline path).
2. Fire it against the dataset and confirm it flags the real chain **and not** the benign baseline.

**Success:** a written correlation rule, a true-positive firing on the intrusion, and a stated reason it
does **not** fire on the benign look-alikes (NTP, CDN DNS, benign SSH, routine logons).

### Exercise 10 — Capstone: reconstruct the chain and write the report

Scenario: produce the incident deliverable.

**Success:** (a) an **incident timeline** — one row per stage with `timestamp (UTC) · source ·
event/evidence · ATT&CK technique · action`, in attack order, all tied to `jsmith`/`WS01`/10.10.10.21,
with the shared rare JA3 linking the C2 beacon and the exfil; and (b) a **coverage / gap analysis**:
a table of the ten stages each marked **[reproduced]** (a detection fired against `data/`) or
**[reasoned]** (only inferable, e.g. live JA3, an intel feed, in-memory execution, un-audited DCSync),
with the one telemetry/auditing prerequisite each gap needs. Reconstructing the full chain **is** the
pass condition.

## Teardown / reset

- Offline: nothing to clean up (the hunts only **read** `data/`). To restore a pristine snapshot after
  editing, run `python3 -I scripts/gen_intrusion_logs.py` (seed=216 reproduces the committed dataset).
- SIEM: `docker compose -f docker/docker-compose.yml down -v` stops the containers **and deletes the
  volume** (`esdata`), leaving no state. The image tags are pinned, so a later `up` is identical.
