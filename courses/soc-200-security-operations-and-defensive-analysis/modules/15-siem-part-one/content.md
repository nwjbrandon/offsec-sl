# SIEM Part One — Building an ELK SIEM

Course: SOC-200, Module 15 · Level 200 (OSDA) · This is where the course changes gear. Modules 01–14
taught you to read telemetry **one source at a time**: Windows Sysmon (02, 06), Linux `auth.log` and
process/audit data (07, 08), Zeek network logs (09, 11), AV/EDR alerts (10), and Active Directory
events (12–14). You detected attacker actions by opening the right log and knowing the right field. That
does not scale: a real estate emits millions of events an hour across dozens of formats, and the
attacker's actions are *spread across several of them*. A **SIEM** (Security Information and Event
Management) is the system that pulls all of that telemetry into one searchable store, puts it on **one
schema**, and lets you query, correlate and alert across every source at once. This module builds one —
the **ELK stack** (Elasticsearch + Kibana, with Logstash optional) — ingests the kinds of telemetry you
already know, and turns your detection knowledge into **queries and rules that run against the whole
dataset**.

**This is a defensive, build-then-detect module.** You stand up a SIEM on **your own machine** with
pinned Docker images, ingest **small synthetic logs we generate** (no real data), and write searches and
**detection rules that fire on planted malicious activity**. Success is never "I opened a shell" — it is
**a query that returns the right documents** or **a rule that fires on the attack and not on the benign
look-alike**. SIEM Part Two (Module 16) operationalises this: live log collection at scale, dashboards,
scheduled alerting and tuning as an ongoing practice.

> **Scope and honesty.** Everything runs **locally and offline** against the fabricated telemetry in
> `lab/data/` (reproducible with `lab/scripts/gen_logs.py`, seed=200). All addresses are **RFC1918**
> (internal) and **RFC5737 TEST-NET** (`198.51.100.0/24`, `203.0.113.0/24`) "external" and resolve to
> nothing. The planted "malicious" events are **benign strings shaped like** the real techniques (e.g.
> the encoded PowerShell decodes to `echo this-is-a-benign-lab-string`); **no malware, payload or C2 is
> shipped**. The lab stack runs Elasticsearch with **security disabled** for ingest simplicity — fine on
> localhost you own, **never** on anything networked. Two things are **not** reproduced here and are
> deferred to Module 16, marked **[Part Two]** where they appear: (a) live, at-scale log *shipping*
> (Beats/Elastic Agent/Fleet); (b) the Kibana **Detection Engine** running rules on a schedule with the
> alerting framework. We stop at the fundamentals: ingest → normalise → search → correlate → one
> dashboard, with rules fired on demand via the API as the local stand-in for scheduled alerting.
> **Resource honesty:** Elasticsearch wants a 1 GB JVM heap and Kibana ~1 GB, so give Docker **≥ 4 GB**
> RAM (6 GB comfortable); the dataset itself is tiny (215 docs).

## Learning objectives

By the end of this module you should be able to:

1. Describe the SIEM pipeline end to end — **ingest → parse → normalise → store/index → search →
   correlate → alert/visualise** — and say which ELK component owns each stage.
2. Stand up a **local, pinned ELK stack** (Elasticsearch 8.15.3 + Kibana 8.15.3) in Docker, verify
   cluster health, and ingest multi-format logs into one index with an explicit field mapping.
3. Explain and perform **parsing and normalisation**: take three native formats (sshd syslog, Sysmon
   JSON, Zeek TSV) onto **one common schema** (an ECS-style `event.*`, `host.*`, `source.*`,
   `process.*`, `dns.*`) so a single query spans Windows, Linux and network telemetry.
4. Write **search queries** in the three languages a SIEM analyst uses — **KQL** and **Lucene** in
   Kibana Discover, and **Query DSL** over the API — and read the results (hits, aggregations).
5. Build **detection/correlation rules as code**, including a field/threshold rule (Query DSL
   aggregation) and a **sequence/correlation rule** (**EQL**), fire them against the data, and confirm
   each one matches the planted attack **and not** the benign contrast.
6. Build a minimal **dashboard**, and reason about **alert tuning / false positives**, **detection as
   code**, and **coverage mapping to MITRE ATT&CK** for the detections you wrote.

## Background

### What a SIEM is, and the pipeline it runs

A SIEM has one job: make **all** your security-relevant telemetry **queryable and correlatable in one
place, fast**. Everything else is detail. The pipeline is always the same shape, whatever the product:

```
  SOURCES              INGEST + PARSE        NORMALISE        STORE/INDEX       USE
  ───────              ──────────────        ─────────        ───────────       ───
  Sysmon (Win)   ─┐
  auth.log (Lin) ─┤   collect the raw     map every event   invert the text   search (KQL/DSL)
  Zeek conn/dns  ─┼─► bytes, split them ► onto ONE common  ► into an index  ► correlate (EQL)
  EDR / AD / FW  ─┘   into fields         schema (ECS)      for fast query    alert + dashboard
                        (Logstash /          (field          (Elasticsearch)   (Kibana / API)
                         Elastic Agent /      renaming,
                         our Python loader)    enrichment)
```

In **ELK**, the components map onto the stages:

- **Elasticsearch** — the distributed store and search engine. It keeps documents (JSON) in **indices**,
  builds an **inverted index** over their fields, and answers queries and aggregations in milliseconds.
  This is the heart of the SIEM.
- **Logstash** (and/or **Beats** / **Elastic Agent**) — ingest and parse: read raw logs, split them into
  fields (e.g. `grok` a syslog line), and ship normalised events to Elasticsearch. In Module 16 this
  becomes live, at-scale shipping; in this module we keep it small and show **both** a Logstash grok
  pipeline (optional) and a tiny Python loader.
- **Kibana** — the UI: **Discover** for ad-hoc search, **Lens/Dashboard** for visualisation, and the
  **Security** app for the Detection Engine **[Part Two]**.

### Why normalisation is the whole game

The reason you could detect in Modules 02–14 is that you knew *that source's* field names. Sysmon calls
the program `Image`; `auth.log` has no field names at all (it is free text); Zeek calls the client
`id.orig_h`. If you index them raw, a hunt for "everything user `jdoe` did" means three different
queries in three different field languages — and a *correlation* across sources is impossible.

**Normalisation** fixes this by mapping every source onto **one schema**. Elastic publishes the **Elastic
Common Schema (ECS)**: `@timestamp`, `event.category`/`event.action`/`event.outcome`, `host.name`,
`source.ip`/`destination.ip`, `user.name`, `process.name`/`process.command_line`/`process.parent.name`,
`dns.question.name`, and so on. Once every event is on ECS:

- one query — `user.name: "jdoe"` — spans Windows, Linux and network events;
- one correlation rule can say "SSH failures **then** a success **from the same** `source.ip`", because
  both events carry `source.ip`;
- a dashboard can break down "events by `event.dataset`" across the entire estate.

Normalisation is also where you **enrich**: add fields the raw log lacked but a detector wants. The lab
loader, for instance, computes `dns.question.top_label_length` (the length of a DNS label) and maps
client IP → `host.name`, so your DNS-tunnel rule and your cross-source correlation become trivial range
and term queries instead of scripts. **Good normalisation makes detections short, portable and boring —
which is exactly what you want.**

### Indexing, mappings, and why field *types* matter

Elasticsearch stores JSON **documents** in an **index** and answers queries using an **inverted index**
built per field. The **mapping** declares each field's **type**, and the type decides what queries are
even possible:

- `keyword` — exact-match string (`process.name: "powershell.exe"`, term aggregations, sorting).
- `text` — analysed/tokenised free text for full-text relevance search (`message`).
- `ip` — real IP type, so you can query by CIDR (`source.ip: 203.0.113.0/24`).
- `date` — `@timestamp`, enabling time-range filters and the time picker.
- `long` / numeric — for ranges and metric aggregations (`destination.bytes`, `top_label_length`).
- `wildcard` — a string type optimised for leading/trailing wildcard and substring matches, ideal for
  `process.command_line` where you search `*EncodedCommand*`.

If you let Elasticsearch **auto-map** everything, an IP lands as text and a CIDR query fails; a command
line becomes a tokenised `text` field and `*enc*` behaves oddly. So the lab loader **creates the index
with an explicit mapping first** (`load_to_es.py`, `MAPPING`), then bulk-indexes. Declaring your mapping
up front is a SIEM fundamental, not a nicety.

### The three query languages you will actually use

A Kibana/Elasticsearch analyst moves between three languages; know what each is for:

| Language | Where | Shape | Use it for |
|----------|-------|-------|------------|
| **KQL** (Kibana Query Language) | Kibana Discover search bar | `process.name:"powershell.exe" and process.command_line:*Encoded*` | fast interactive filtering/hunting |
| **Lucene** | Kibana (toggle) / `q=` | `process.name:powershell.exe AND process.command_line:*Encoded*` | regex, fielded free-text, quick edits |
| **Query DSL** (JSON) | the `_search` API, saved rules | `{"query":{"bool":{"filter":[...]}}}` | aggregations, precise `bool` logic, **detection as code** |
| **EQL** (Event Query Language) | `_eql/search`, Security rules | `sequence by source.ip [...] [...]` | **correlation / sequences** across events |

KQL is what you type while hunting. **Query DSL** is what you commit to a file as a rule because it is
explicit and supports aggregations. **EQL** is the one that makes a SIEM more than a log search: it
expresses **"event A then event B, related by a shared field, within a time window"** — the brute-force-
then-success pattern, the parent-child process pattern — which no single event reveals.

## Technique walkthroughs

Each stage below is something you perform in the lab. "Commands" are the real API/CLI calls; Kibana
equivalents are given where you would normally click.

### 1. Ingest: get the stack up and put documents in an index

**What / why.** Nothing is searchable until it is a document in an index. You start Elasticsearch and
Kibana (pinned), verify the cluster is healthy, then load data.

```bash
docker compose -f lab/docker/docker-compose.yml up -d
curl -s http://localhost:9200/_cluster/health | python3 -m json.tool   # expect "status":"green"
python3 -I lab/scripts/gen_logs.py          # (re)generate the synthetic raw logs
python3 -I lab/scripts/load_to_es.py        # parse + normalise + bulk-index -> index "soc-logs"
```

Expected tail of the loader:

```
normalised 215 events from 4 raw logs (3 formats)
bulk index -> HTTP 200, errors=False
index 'soc-logs' now holds 215 documents
```

Under the hood the loader uses the **`_bulk`** API: alternating action/metadata and document lines, one
HTTP round-trip for all 215 docs, with `?refresh=true` so they are immediately searchable. At real scale
you batch bulk requests of thousands of docs — but the mechanics are identical.

### 2. Parse and normalise: three formats → one schema

**What / why.** The four raw logs are in three formats on purpose:

| Raw file | Format | Earlier module | Parser in the loader |
|----------|--------|----------------|----------------------|
| `auth.log` | sshd **syslog text** (no fields) | 07/08 (Linux) | regex `AUTH_RE` |
| `sysmon.ndjson` | **JSON** (Event ID 1) | 02/06 (Windows) | `json.loads` + field pick |
| `zeek_conn.log`, `zeek_dns.log` | **Zeek TSV** | 09/11 (network) | TSV header split |

Each parser maps onto the same ECS-style document. For example, this raw syslog line:

```
Nov 18 09:11:35 SRV-APP01 sshd[2998]: Accepted password for svc_backup from 203.0.113.77 port 51202 ssh2
```

normalises to:

```json
{ "@timestamp": "2024-11-18T09:11:35.000Z",
  "event": { "module":"auth", "dataset":"auth.ssh", "category":"authentication",
             "action":"ssh_login", "outcome":"success" },
  "host": { "name":"SRV-APP01" }, "source": { "ip":"203.0.113.77", "port":51202 },
  "user": { "name":"svc_backup" } }
```

Confirm the normalisation without touching Elasticsearch:

```bash
python3 -I lab/scripts/load_to_es.py --dry-run | head
```

The **optional** Logstash pipeline (`lab/docker/logstash/pipeline/auth.conf`) does the same for
`auth.log` with a real **`grok`** filter and a **`mutate`** to ECS, indexing into `soc-logs-logstash`.
Run it with the `logstash` compose profile to see the production tool do what the Python does — the
*concept* (parse → rename to schema → output) is identical.

### 3. Search in Discover: KQL and Lucene

**What / why.** Most hunting is interactive. In Kibana → **Discover**, create a data view `soc-logs*`
with time field `@timestamp`, set the time picker to cover 2024-11-18, and type KQL in the search bar.

```
# find the suspicious PowerShell (KQL)
process.name : "powershell.exe" and process.command_line : *EncodedCommand*

# everything the attacker IP touched, across ALL sources (this is the payoff of normalisation)
source.ip : "203.0.113.77"

# DNS to one parent domain with an unusually long first label (KQL range)
event.dataset : "zeek.dns" and dns.question.top_label_length >= 20
```

The same over the API (Lucene via `q=`, URL-encoded):

```bash
curl -s 'http://localhost:9200/soc-logs/_search?q=process.command_line:*EncodedCommand*&size=1' \
  -H 'Content-Type: application/json' | python3 -m json.tool
```

**Success** is concrete: the encoded-PowerShell search returns **exactly the one** planted process; the
`source.ip:203.0.113.77` search returns the brute-force block **and** the successful login.

### 4. Query DSL and aggregations: count, don't scroll

**What / why.** You never find a brute force by scrolling; you **aggregate**. Query DSL with `size:0` and
a `terms` aggregation turns "who has the most failed logins?" into one call:

```bash
curl -s http://localhost:9200/soc-logs/_search -H 'Content-Type: application/json' -d '{
  "size": 0,
  "query": { "bool": { "filter": [
    { "term": { "event.dataset": "auth.ssh" } },
    { "term": { "event.outcome": "failure" } } ] } },
  "aggs": { "by_src": { "terms": { "field": "source.ip", "size": 10 } } } }'
```

Expected buckets: `203.0.113.77 → 16` (the attack) and `10.10.10.30 → 3` (benign fat-finger). The gap
**is** the detection logic: a threshold of ≥ 10 flags the attacker and ignores the benign source. This is
`lab/detections/ssh_bruteforce_threshold.json`.

### 5. Correlation with EQL: the pattern no single event shows

**What / why.** A SIEM earns its name on correlation. Two patterns here are invisible event-by-event:

*Brute force that **succeeded**.* Sixteen failures are noisy; one later success from the **same** IP is
the breach. EQL expresses it as a sequence keyed on `source.ip`:

```bash
curl -s http://localhost:9200/soc-logs/_eql/search -H 'Content-Type: application/json' -d '{
  "query": "sequence by source.ip with maxspan=15m
              [ any where event.dataset == \"auth.ssh\" and event.outcome == \"failure\" ] with runs=5
              [ any where event.dataset == \"auth.ssh\" and event.outcome == \"success\" ]" }'
```

This returns **one sequence**, `join_keys: ["203.0.113.77"]` — the breakthrough, not the noise.
(`maxspan` takes a bare timespan like `15m`, **not** a quoted string; `with runs=5` requires five
matches of the preceding item.)

*Office spawns a shell.* `WINWORD.EXE` launching `powershell.exe` is the macro-dropper shape. Because
normalisation kept `process.parent.name`, it is a one-line EQL:

```
process where event.action == "process-creation"
  and process.parent.name == "WINWORD.EXE"
  and process.name in ("powershell.exe", "cmd.exe", "wscript.exe")
```

These are `lab/detections/bruteforce_then_success.json` and `winword_spawns_shell.json`.

### 6. Dashboards: the at-a-glance view

**What / why.** A dashboard is saved aggregations. In Kibana → **Dashboard → Create**, add Lens panels:

- a **bar** of `count` split by `event.dataset` (your source coverage: `zeek.dns 104, zeek.conn 78,
  auth.ssh 26, sysmon.process_creation 7`);
- a **table** of top `source.ip` filtered to `event.outcome:"failure"` (brute force jumps out);
- a **metric** of total `destination.bytes` to `destination.ip:203.0.113.50` (the beacon channel).

Dashboards do not detect — they orient. The analyst still writes the rules; the dashboard tells them
where to look first. (Rich dashboarding and operational tuning are the heart of **[Part Two]**.)

### 7. Detection as code: fire every rule and check it

**What / why.** Commit each detection as a file, version it, and run them all with one command, so a
change to the data (or the rule) is instantly validated:

```bash
python3 -I lab/scripts/run_detections.py
```

```
RULE                                                  ATT&CK            RESULT
SSH brute force FOLLOWED BY a successful login (corr  T1110 -> T1078    [PASS] 1 sequence(s)
DNS tunnelling (long high-entropy labels + data-bear  T1071.004         [PASS] 55 hit(s)
Encoded PowerShell command line                       T1059.001         [PASS] 1 hit(s)
SSH brute force (failed-login threshold by source IP  T1110             [PASS] top bucket 16 (203.0.113.77)
Office application spawns a shell (macro execution)   T1566.001 -> T1059 [PASS] 1 hit(s)
5/5 detections fired on the planted activity
```

Each rule carries its own `success` criterion (minimum hits, minimum sequences, or minimum aggregation
bucket count) — the runner is the local stand-in for the scheduled **Detection Engine [Part Two]**.

## Tools reference

Defensive/analysis tooling only; all versions pinned in the lab.

| Tool | Role | One-line example |
|------|------|------------------|
| **Elasticsearch 8.15.3** (pinned Docker) | Store, index, search, aggregate; runs EQL | `curl localhost:9200/_cluster/health` |
| **Kibana 8.15.3** (pinned Docker) | Discover (KQL/Lucene), Lens/Dashboard, Dev Tools | open `http://localhost:5601` |
| **Logstash 8.15.3** (pinned, optional) | Real ingest pipeline: `input → grok filter → ES output` | `--profile logstash up -d logstash` |
| **`gen_logs.py`** (provided, stdlib) | Deterministically (re)generate the synthetic raw logs (seed=200) | `python3 -I gen_logs.py` |
| **`load_to_es.py`** (provided, stdlib) | Parse 3 formats, normalise to ECS, create mapping, `_bulk` index | `python3 -I load_to_es.py` |
| **`run_detections.py`** (provided, stdlib) | Fire every `detections/*.json` rule, report PASS/FAIL | `python3 -I run_detections.py` |
| **`_search` / `_eql/search` / `_bulk`** (ES APIs) | Query DSL, EQL correlation, bulk ingest | `curl -XPOST localhost:9200/soc-logs/_eql/search -d@rule.json` |
| **KQL / Lucene** | Interactive search in Discover | `source.ip:"203.0.113.77"` |

## Common pitfalls

- **Letting Elasticsearch auto-map fields.** An IP mapped as `text` kills CIDR queries; a command line as
  analysed `text` makes `*enc*` behave strangely. **Declare the mapping first** (as the loader does).
- **Searching before normalising.** If you index raw Sysmon/syslog/Zeek, "what did `jdoe` do" needs three
  different queries and cross-source correlation is impossible. Normalise to one schema, then query once.
- **Confusing the query languages.** KQL uses `and`/`:`; Lucene uses `AND`/`:` with regex; Query DSL is
  JSON; EQL is sequences. Pasting one into another's box fails silently or errors.
- **EQL timespan/quoting mistakes.** `with maxspan=15m` takes a **bare** timespan, not `"15m"`; the
  `where` category (`process where …`) must match your `event.category` field or the rule matches
  nothing.
- **Forgetting the time picker.** Kibana Discover defaults to "last 15 minutes"; the lab data is dated
  2024-11-18, so a correct query returns **zero** hits until you widen the range. This trips everyone.
- **Alerting on volume alone.** The benign CDN makes 44 DNS queries — *more* than some tunnels — but its
  labels are 6 chars long. Volume without the entropy/length and record-type signal is a false positive.
- **Treating a threshold as truth.** 16 failed logins is a *candidate*; the login that **succeeded**
  afterwards is the incident. Pair threshold rules with the correlation rule.
- **Running security-disabled ES on a network.** The lab disables auth for convenience on localhost.
  That configuration on anything reachable is an open database — never do it outside this lab.
- **Under-resourcing Docker.** With < 4 GB, Elasticsearch OOM-kills or Kibana never goes green, and you
  will blame your queries. Give Docker ≥ 4 GB and (on Linux) raise `vm.max_map_count`.

## Detection and mitigation

This is the module's core deliverable: the detections you built **as code**, how you keep them from
crying wolf, and how they map to ATT&CK. Everything here is reproduced against `lab/data/` unless marked
**[Part Two]** (operationalisation) or **[reasoned]** (stated but not run offline).

### Detection as code — the five rules you fire

Each lives in `lab/detections/`, is plain JSON (Query DSL or EQL), carries its own success criterion, and
is run by `run_detections.py`. Committing detections as files is the discipline that makes them
reviewable, diffable, testable against regenerated data, and portable to the Detection Engine.

| # | Rule file | Logic (the unavoidable artefact) | Data source / fields | Fires on | ATT&CK |
|---|-----------|----------------------------------|----------------------|----------|--------|
| 1 | `encoded_powershell.json` | `process.name=powershell.exe` AND command line matches `*EncodedCommand*`/`* -enc *` | Sysmon → `process.name`, `process.command_line` | the 1 planted encoded PS | **T1059.001** |
| 2 | `ssh_bruteforce_threshold.json` | `terms` agg on `source.ip` of auth **failures**; bucket ≥ 10 | auth.log → `source.ip`, `event.outcome` | `203.0.113.77` (16) | **T1110** |
| 3 | `bruteforce_then_success.json` | **EQL** `sequence by source.ip`: ≥5 failures **then** a success | auth.log → `source.ip`, `event.outcome` | the successful breach | **T1110 → T1078** |
| 4 | `winword_spawns_shell.json` | **EQL** `process where parent=WINWORD.EXE and child∈{powershell,cmd,wscript}` | Sysmon → `process.parent.name`, `process.name` | the macro dropper | **T1566.001 → T1059** |
| 5 | `dns_tunnel.json` | `event.dataset=zeek.dns` AND `dns.question.type=TXT` AND `top_label_length ≥ 20` | Zeek dns → `dns.question.*` | the 55 tunnel queries | **T1071.004** |

A sixth shape — the **HTTPS beacon** (`WKSTN-01 → 203.0.113.50:443`, 40 regular small-byte flows) — is
in the data (`zeek.conn`) and findable by aggregation (`destination.bytes`, flow count per
`destination.ip`). Its rigorous detector is **beacon-interval regularity**, which you built in Module 11;
here it is the capstone pivot that ties the network channel to the same host as the endpoint evidence.
Running a full interval/`cv` analytic inside the SIEM (a scripted or transform-based job) is **[Part
Two]**; in this module you surface the beacon by volume/flow-count and corroborate by host.

### Tuning false positives

A detection that fires on benign traffic gets muted, and a muted detection is no detection. The data
ships a **benign look-alike for every rule** precisely so you tune against it:

- **Brute force (rule 2).** The benign source `10.10.10.30` has **3** failed logins; the attacker has
  **16**. The threshold (≥ 10) is the tuning knob — too low and you page on every fat-fingered password,
  too high and a slow brute force slips under. Pair with rule 3 so the *success* is what escalates.
- **DNS tunnel (rule 5).** The CDN domain `cdn-good.example` makes **44** queries (more than many
  tunnels) but its labels are **6** chars and records are **A**. Filtering on `top_label_length ≥ 20`
  **and** `type=TXT` drops it. Tuning here means adjusting the length threshold and, better, requiring
  *multiple* unique long labels on one registered domain so a single odd hostname does not fire.
- **Encoded PowerShell (rule 1).** Benign admin PS (`Get-ChildItem`) has no encoded flag, so the rule is
  already clean; the real-world tuning is allow-listing known-good encoded automation by its parent or
  signer — otherwise legitimate tooling that uses `-enc` becomes noise.
- **Parent-child (rule 4).** Tight by construction (`WINWORD.EXE` has no business spawning a shell), so
  it is a high-fidelity rule with near-zero benign rate — the kind you alert on directly.

General levers: **raise/lower thresholds**, **add corroborating conditions** (combine a weak signal with
a second field), **allow-list** known-good by a stable attribute (parent process, signer, destination),
and **scope by time window**. Record *why* each threshold is where it is — that rationale is in each
rule's `rationale` field, and it is what a reviewer (and future-you) needs.

### Coverage mapping to MITRE ATT&CK

Mapping each rule to a technique turns a pile of detections into a **coverage picture** — what you can and
cannot see — which drives where to build next.

| Tactic | Technique | ID | Detected by | Status |
|--------|-----------|----|-------------|--------|
| Initial Access / Execution | Phishing: macro → spawned shell | T1566.001 / T1059 | rule 4 (EQL parent-child) | reproduced |
| Execution | PowerShell, encoded | T1059.001 | rule 1 (command-line wildcard) | reproduced |
| Persistence | Scheduled task (`schtasks /create`) | T1053.005 | query `process.name:schtasks.exe and command_line:*create*` | reproduced (exercise) |
| Credential Access | Brute force | T1110 | rules 2 + 3 | reproduced |
| Lateral Movement / Persistence | Valid accounts after guess | T1078 | rule 3 (sequence) | reproduced |
| Command and Control | Application-layer / web beacon | T1071.001 | `zeek.conn` aggregation; interval/`cv` | partial — rigorous beacon analytic **[Part Two]** |
| Command and Control / Exfil | DNS tunnelling | T1071.004 | rule 5 | reproduced |

The two honest gaps: a **scheduled, stateful alerting engine** and a **beacon-timing analytic running
inside the SIEM** are **[Part Two]**; here they are a fired-on-demand rule and a corroborating
aggregation. Naming the gaps *is* the coverage map's value.

### Durable mitigations (defender's controls behind the detections)

Detections catch what controls fail to prevent; a SOC needs both. The controls that blunt this campaign:
**macro/Office hardening** (block macros from the internet, ASR rules) and **PowerShell logging +
Constrained Language Mode** so execution is both harder and louder (rules 1, 4); **SSH hardening** —
keys-only auth, `fail2ban`/rate-limiting, no direct service-account logins — plus MFA, which breaks the
guess-then-login chain (rules 2, 3); **egress control and monitored internal resolvers** so DNS and web
C2 have nowhere to go and are logged where you can see them (rules 5, 6). And underpinning all of it:
**get the telemetry into the SIEM, normalised**, because a detection you never built, on a source you
never shipped, catches nothing.

## Key takeaways

- A SIEM's job is to make **all** telemetry **queryable and correlatable in one place**; the pipeline is
  always **ingest → parse → normalise → index → search → correlate → alert/visualise**.
- In ELK: **Elasticsearch** stores/searches, **Logstash/Beats** ingest and parse, **Kibana** searches and
  visualises. The lab pins all three.
- **Normalisation to one schema (ECS) is the whole game**: it turns three field languages into one, makes
  cross-source correlation possible, and keeps detections short. Enrich during normalisation.
- **Declare your index mapping**; field *types* (`keyword`, `ip`, `date`, `wildcard`) decide which
  queries are even possible.
- Know the four query languages: **KQL/Lucene** to hunt, **Query DSL** to commit rules and aggregate,
  **EQL** to express **sequences/correlation** — the thing a single event can't show.
- **Detection as code**: rules are files with their own success criteria, fired and checked repeatably;
  **tune every rule against a benign look-alike**, and **map each to ATT&CK** to see your coverage — and
  your gaps.

## Further reading

Public references only.

- Elastic docs: the Elasticsearch **mapping** and **query DSL** references, the **`_bulk`** and
  **`_eql/search`** APIs, **EQL syntax** (sequences, `maxspan`, `with runs`), and **KQL**.
- **Elastic Common Schema (ECS)** field reference — the `event.*`, `host.*`, `source.*`, `process.*` and
  `dns.*` field sets used here.
- Logstash **`grok`** and **`mutate`** filter documentation; Beats / Elastic Agent / Fleet overviews (for
  the live-shipping path in Module 16).
- **Sysmon** configuration and Event ID 1 (process creation) reference; sshd/`auth.log` logging; **Zeek**
  `conn`/`dns` log references (seen in Modules 02/06, 07/08, 09/11).
- MITRE ATT&CK: [T1059.001](https://attack.mitre.org/techniques/T1059/001/),
  [T1110](https://attack.mitre.org/techniques/T1110/),
  [T1078](https://attack.mitre.org/techniques/T1078/),
  [T1566.001](https://attack.mitre.org/techniques/T1566/001/),
  [T1053.005](https://attack.mitre.org/techniques/T1053/005/),
  [T1071.001](https://attack.mitre.org/techniques/T1071/001/) and
  [T1071.004](https://attack.mitre.org/techniques/T1071/004/).
- RFCs: [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) (syslog),
  [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) and
  [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (private / documentation address space).
- The **Sigma** project as a reference for vendor-neutral detection-as-code (concept parallel to the
  JSON rules here).
