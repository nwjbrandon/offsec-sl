# Lab: SIEM Part One — Build an ELK SIEM and detect the intrusion

Course: SOC-200, Module 15 · **Build-then-detect**, defensive, fully local and offline.

You stand up a **real ELK stack** on your own machine (pinned Elasticsearch + Kibana in Docker), ingest
**synthetic multi-source telemetry** we generate (Windows Sysmon, Linux `auth.log`, Zeek `conn`/`dns` —
the same kinds of logs from Modules 02–11), **normalise** it onto one schema, then write **search
queries** and **detection rules that fire on planted malicious activity**. Every exercise's success
condition is a **concrete query result or a rule that fires** — never an attack you launch.

> **Legal / safety scope.** Everything runs against the fabricated logs in `data/` (reproducible with
> `scripts/gen_logs.py`, seed=200) on a stack bound to **localhost on a machine you own**. All addresses
> are **RFC1918** / **RFC5737 TEST-NET** and resolve to nothing. The "malicious" events are **benign
> strings shaped like** the techniques (the encoded PowerShell decodes to `echo
> this-is-a-benign-lab-string`); **no malware, payload, or C2 is shipped**. The stack runs Elasticsearch
> with **security disabled** for ingest simplicity — safe only because it is local and unexposed. Never
> run that configuration on a networked host.

## Goal

Prove you can: **stand up** a pinned ELK stack and verify it; **ingest** multi-format logs into one
index with an explicit mapping; **normalise** three raw formats onto one ECS-style schema and explain
the mapping; **search** in KQL/Lucene/Query DSL; build a **threshold** rule and an **EQL correlation**
rule; **tune** a rule against its benign look-alike; and assemble the incident into a **timeline +
ATT&CK coverage matrix** tied to patient zero, `WKSTN-01`.

## Requirements

- **Docker + Docker Compose**, with **≥ 4 GB** RAM given to Docker (6 GB comfortable). On **Linux**,
  before starting: `sudo sysctl -w vm.max_map_count=262144`. Dataset is tiny (215 docs); RAM is the only
  real constraint. First Kibana boot takes ~60–90 s to go available.
- **Python 3.8+** (standard library only — the loader and detection runner need no packages).
- A terminal with `curl`, and a browser for Kibana (`http://localhost:5601`).

Provided files (this directory — **defensive only**):

```
lab/
  docker/
    docker-compose.yml              # PINNED Elasticsearch 8.15.3 + Kibana 8.15.3 (+ optional Logstash)
    logstash/pipeline/auth.conf     # OPTIONAL real grok pipeline for auth.log
  data/                             # SYNTHETIC raw telemetry, THREE native formats (seed=200 snapshot)
    auth.log                        #   Linux sshd syslog (text)        <- Modules 07/08
    sysmon.ndjson                   #   Windows Sysmon EID 1 (JSON)     <- Modules 02/06
    zeek_conn.log                   #   Zeek conn.log (TSV)             <- Modules 09/11
    zeek_dns.log                    #   Zeek dns.log (TSV)              <- Modules 09/11
  scripts/
    gen_logs.py                     # (re)generate the raw logs deterministically
    load_to_es.py                   # parse 3 formats -> normalise to ECS -> create mapping -> _bulk index
    run_detections.py               # fire every detections/*.json rule, report PASS/FAIL
  detections/                       # DETECTION AS CODE (Query DSL + EQL), one file per rule
    encoded_powershell.json
    ssh_bruteforce_threshold.json
    bruteforce_then_success.json
    winword_spawns_shell.json
    dns_tunnel.json
```

## Network / host diagram

```
  Your host (localhost only)
   ┌───────────────────────────────────────────────────────────────┐
   │  Docker: elasticsearch:9200  <─  kibana:5601                    │
   │            ▲  _bulk / _search / _eql                            │
   │  python3 load_to_es.py  (parse + normalise 4 raw logs)          │
   └───────────────────────────────────────────────────────────────┘
        ▲ reads (never modifies)
   data/ = synthetic sensor output describing ONE campaign:

   internal (RFC1918)                 "external" (RFC5737 TEST-NET)
   WKSTN-01  10.10.10.25  (patient zero: Sysmon + beacon + DNS tunnel)
       ├─ winword.exe → encoded powershell.exe        (T1059.001 / T1566)
       ├─ schtasks /create  "Updater"                 (T1053.005)
       ├─ zeek.conn  ──beacon──►  203.0.113.50:443     (T1071.001)
       └─ zeek.dns   ──tunnel──►  *.evil-tun.example   (T1071.004)
   SRV-APP01 10.10.10.8   ◄── SSH brute force ── 203.0.113.77  → success (T1110→T1078)
   WKSTN-02  10.10.10.30  (benign contrast: normal logons, NTP, CDN DNS, browsing)
```

Convention: **`WKSTN-01` / `203.0.113.77` are the campaign;** `WKSTN-02` / `10.10.10.30` produce the
benign look-alikes you must *not* alert on.

## Exercises

Ordered easy → hard; each gives a scenario and a measurable success condition. No solutions here (see
`../answers/`). Commands assume you are in the module's `lab/` directory.

### Exercise 1 — Stand up the stack and verify it

Scenario: no SIEM, no detection. Bring ELK up and confirm it is healthy.

1. `docker compose -f docker/docker-compose.yml up -d` (Linux: raise `vm.max_map_count` first).
2. Poll `curl -s http://localhost:9200/_cluster/health`; wait for Kibana at `http://localhost:5601`.

**Success:** cluster health reports `status: green` (or `yellow` on a single node), and Kibana loads in
the browser. State which container is the search engine and which is the UI, and what each port is.

### Exercise 2 — Ingest: generate, normalise, index

Scenario: get the telemetry into the SIEM as searchable documents.

1. `python3 -I scripts/gen_logs.py` then `python3 -I scripts/load_to_es.py`.
2. Confirm the document count, then in Kibana create a data view `soc-logs*` (time field `@timestamp`)
   and open **Discover** (widen the time picker to cover **2024-11-18**).

**Success:** the loader reports `index 'soc-logs' now holds 215 documents` with `errors=False`, and
Discover shows events once the time range is correct. State how many documents each `event.dataset`
holds (hint: a `terms` aggregation, or Discover's field breakdown).

### Exercise 3 — Parsing & normalisation: three formats, one schema

Scenario: the raw logs are in three formats; prove you understand how they became one schema.

1. Run `python3 -I scripts/load_to_es.py --dry-run | head`, and open the three raw formats in `data/`.
2. For one `auth.log` line, one `sysmon.ndjson` event and one `zeek_dns.log` row, write down the raw
   field → normalised ECS field mapping.
3. *(Optional)* bring up the Logstash pipeline (`docker compose -f docker/docker-compose.yml --profile
   logstash up -d logstash`) and compare `soc-logs-logstash` to the Python-normalised `auth.ssh` docs.

**Success:** a short table mapping, per source, at least the timestamp, host, and the field that carries
the key signal (command line / outcome+source IP / DNS query). State **one** field the loader *enriched*
(present in the normalised doc but not the raw log) and why a detector wants it.

### Exercise 4 — Search in Discover: find the encoded PowerShell (KQL)

Scenario: hunt the suspicious process interactively.

1. In Discover, search KQL: `process.name : "powershell.exe" and process.command_line : *EncodedCommand*`.
2. Contrast with a plain `process.name : "powershell.exe"` search.

**Success:** the encoded search returns **exactly one** event (parent `WINWORD.EXE`), while the plain
search also returns the benign `Get-ChildItem` PowerShell. State the two fields that distinguish them.

### Exercise 5 — Aggregate: brute force by failed-login threshold (Query DSL)

Scenario: find the brute-force source without scrolling thousands of lines.

1. Run a `size:0` Query DSL search: filter `event.dataset:auth.ssh` + `event.outcome:failure`, `terms`
   aggregation on `source.ip`.
2. Compare the attacker's bucket to the benign source's bucket.

**Success:** the top bucket is `203.0.113.77` with **16** failures; the benign `10.10.10.30` has **3**.
State the threshold you would set and why it flags one and not the other. (This is
`detections/ssh_bruteforce_threshold.json`.)

### Exercise 6 — Correlate with EQL: the brute force that *worked*, and the macro dropper

Scenario: two patterns no single event reveals.

1. Fire the EQL sequence `sequence by source.ip with maxspan=15m [ failures ] with runs=5 [ success ]`
   against `_eql/search` (see `detections/bruteforce_then_success.json`).
2. Fire the parent-child EQL (`process where parent=WINWORD.EXE and child in {powershell,cmd,wscript}`,
   `detections/winword_spawns_shell.json`).

**Success:** the first returns **one** sequence with `join_keys:["203.0.113.77"]`; the second returns the
**one** macro-spawned PowerShell. Explain, in one sentence each, why a SIEM (not a single log) is
required to see these — and note the EQL gotcha you hit with `maxspan` quoting if you wrote it by hand.

### Exercise 7 — DNS tunnel vs. CDN, and tune the false positive

Scenario: one DNS parent domain is a tunnel; another is just a chatty CDN with *more* queries.

1. Fire `detections/dns_tunnel.json` (`type=TXT` AND `top_label_length >= 20`).
2. Aggregate query counts and max label length per `dns.question.registered_domain` to compare
   `evil-tun.example` with `cdn-good.example`.

**Success:** the rule flags **55** tunnel queries on `evil-tun.example` and **does not** fire on
`cdn-good.example` (44 queries, label length 6, `A` records). State the two signals that separate them
and how you would re-tune the length threshold to stay ahead of a stealthier tunnel.

### Exercise 8 — Capstone: detection as code, timeline, and ATT&CK coverage

Scenario: produce the SOC deliverable.

1. `python3 -I scripts/run_detections.py` — confirm **5/5** fire.
2. Pivot on `host.name:"WKSTN-01"` and `source.ip:"203.0.113.77"` to build a **timeline** of the
   campaign, including the HTTPS **beacon** to `203.0.113.50:443` (aggregate `zeek.conn` flow count /
   `destination.bytes`) — the network channel that ties the endpoint evidence to one host.
3. Build a **Kibana dashboard**: count by `event.dataset`, top failing `source.ip`, bytes to the beacon
   destination.

**Success:** (a) a timeline showing phishing → encoded PS → persistence → beacon + DNS tunnel on
`WKSTN-01`, plus the brute-force→success on `SRV-APP01`, all in one campaign; and (b) a matrix with one
row per detection — **technique → MITRE ID → artefact → data source/field → detection logic (rule file)
→ mitigation**, each marked **[reproduced]** or **[Part Two]** (scheduled alerting; rigorous beacon
analytic). Map IDs to **T1566.001 / T1059.001 / T1053.005 / T1110 / T1078 / T1071.001 / T1071.004**.

## Teardown / reset

- Stop and wipe the stack: `docker compose -f docker/docker-compose.yml down -v` (removes containers and
  the Elasticsearch volume; images stay pinned in your cache). Add the Logstash profile flag if you
  started it.
- To reload from a clean index without tearing down: `python3 -I scripts/load_to_es.py` recreates the
  `soc-logs` index each run (it `DELETE`s then `PUT`s the mapping).
- To restore a pristine data snapshot after editing: `python3 -I scripts/gen_logs.py` (seed=200
  reproduces the committed `data/`).
