# Answers: SIEM Part One — Build an ELK SIEM and detect the intrusion

Course: SOC-200, Module 15. Worked solutions for the build-then-detect lab. All data is the synthetic,
fabricated telemetry in `../lab/data/` (seed=200 snapshot from `../lab/scripts/gen_logs.py`). Exact
counts below are from the committed snapshot; the **shape** of each result is what matters, and it is
reproducible. Detection rule files are in `../lab/detections/`; scripts in `../lab/scripts/`. Commands
assume the stack from `../lab/docker/docker-compose.yml` is up and listening on `localhost:9200` /
`localhost:5601`.

---

## Exercise 1 — Stand up the stack and verify it

```bash
# Linux only, once per boot:
sudo sysctl -w vm.max_map_count=262144
docker compose -f docker/docker-compose.yml up -d
curl -s http://localhost:9200/_cluster/health | python3 -m json.tool
```

Expected health (single node): `"status" : "green"` (an empty single-node cluster is green; it can read
`yellow` once replicas are requested but unassignable — both are fine for the lab). Kibana is ready when
`http://localhost:5601` loads the UI (≈ 60–90 s after the container starts).

- **Search engine / store:** `elasticsearch` on **9200** — holds the documents, answers `_search` /
  `_eql`.
- **UI:** `kibana` on **5601** — Discover, Dashboard, Dev Tools; it talks to Elasticsearch over 9200.

Dead end worth knowing: if Kibana never leaves "Kibana server is not ready yet", it is almost always
Elasticsearch still starting (or OOM-killed with < 4 GB). Check `docker logs soc200-es`.

---

## Exercise 2 — Ingest: generate, normalise, index

```bash
python3 -I scripts/gen_logs.py
python3 -I scripts/load_to_es.py
```

Expected tail:

```
normalised 215 events from 4 raw logs (3 formats)
bulk index -> HTTP 200, errors=False
index 'soc-logs' now holds 215 documents
```

Documents per dataset (via a `terms` aggregation, or Discover's field breakdown):

```bash
curl -s 'http://localhost:9200/soc-logs/_search?filter_path=aggregations' -H 'Content-Type: application/json' -d '{
  "size":0, "aggs":{"ds":{"terms":{"field":"event.dataset","size":10}}} }'
```

| `event.dataset` | docs |
|-----------------|------|
| `zeek.dns` | 104 |
| `zeek.conn` | 78 |
| `auth.ssh` | 26 |
| `sysmon.process_creation` | 7 |
| **total** | **215** |

**Kibana gotcha (the #1 "no results" cause):** Discover defaults to *Last 15 minutes*. The data is dated
**2024-11-18**, so you must widen the time picker (e.g. *Nov 1 2024 → Dec 1 2024* or "last 5 years")
before anything appears. A correct query over the wrong time window returns zero hits.

---

## Exercise 3 — Parsing & normalisation: three formats, one schema

```bash
python3 -I scripts/load_to_es.py --dry-run | head
```

Per-source field mapping (raw → normalised ECS):

| Source (raw) | Raw field / token | Normalised ECS field |
|--------------|-------------------|----------------------|
| `auth.log` (`Accepted password for svc_backup from 203.0.113.77 port 51202`) | timestamp `Nov 18 09:11:35` | `@timestamp` (year 2024 injected) |
| | `Accepted`/`Failed` | `event.outcome` = `success`/`failure` |
| | `svc_backup` / `203.0.113.77` / `51202` | `user.name` / `source.ip` / `source.port` |
| `sysmon.ndjson` (EID 1) | `UtcTime` | `@timestamp` |
| | `Computer` / `User` | `host.name` / `user.name` |
| | `Image` (basename) / `CommandLine` | `process.name` / `process.command_line` |
| | `ParentImage` (basename) | `process.parent.name` |
| `zeek_dns.log` (TSV) | `ts` (epoch) | `@timestamp` |
| | `query` / `qtype_name` | `dns.question.name` / `dns.question.type` |
| | `id.orig_h` | `source.ip`, and `host.name` via the ip→host map |

**Enriched fields** (in the normalised doc, absent from the raw log):

- `dns.question.top_label_length` — the length of the left-most DNS label, computed in
  `norm_zeek_dns()`. This turns the DNS-tunnel detector into a one-line `range` query instead of a
  scripted entropy calculation.
- `host.name` on Zeek events — derived from `source.ip` via `IP2HOST`, so network events correlate with
  Sysmon events on the same box (the capstone depends on this).
- `dns.question.registered_domain` — the last two labels, so you can aggregate per parent domain.

Optional Logstash check: `docker compose -f docker/docker-compose.yml --profile logstash up -d logstash`
indexes `auth.log` into `soc-logs-logstash` via `grok`+`mutate`; the resulting `auth.ssh` docs carry the
same ECS fields — proof that "parsing" is tool-independent.

---

## Exercise 4 — Find the encoded PowerShell (KQL)

Discover (KQL):

```
process.name : "powershell.exe" and process.command_line : *EncodedCommand*
```

Returns **1** event: `powershell.exe -NoP -NonI -W Hidden -EncodedCommand SQBFAFgA…`, **parent
`WINWORD.EXE`**, host `WKSTN-01`, user `CORP\jdoe`. Decoding the base64 (UTF-16LE) yields a benign lab
string — but in a real case you would decode it exactly like this to recover the hidden script.

The plain `process.name : "powershell.exe"` search also returns the benign `powershell.exe Get-ChildItem
C:\Users\jdoe\Documents`. The two distinguishing fields: **`process.command_line`** (encoded flag present
vs. absent) and **`process.parent.name`** (`WINWORD.EXE` vs. `explorer.exe`).

API equivalent (Lucene): `curl 'http://localhost:9200/soc-logs/_search?q=process.command_line:*EncodedCommand*'`.

---

## Exercise 5 — Brute force by failed-login threshold (Query DSL)

```bash
curl -s 'http://localhost:9200/soc-logs/_search?filter_path=aggregations' -H 'Content-Type: application/json' -d '{
  "size":0,
  "query":{"bool":{"filter":[
    {"term":{"event.dataset":"auth.ssh"}},
    {"term":{"event.outcome":"failure"}} ]}},
  "aggs":{"by_src":{"terms":{"field":"source.ip","size":10}}} }'
```

Buckets:

```
203.0.113.77 -> 16      (the brute force)
10.10.10.30  ->  3      (benign fat-finger)
```

A threshold of **≥ 10 failures per source IP** flags `203.0.113.77` and leaves `10.10.10.30` alone. This
is exactly `../lab/detections/ssh_bruteforce_threshold.json` (its `success` criterion:
`agg_bucket_min_doc_count` ≥ 10). Rationale for the threshold: it sits comfortably above the benign rate
(3) and below the attack rate (16); in production you would also window it (per 5 min) so a slow brute
force spread over hours still trips it.

---

## Exercise 6 — Correlate with EQL

**Brute force that succeeded** (`../lab/detections/bruteforce_then_success.json`):

```bash
curl -s http://localhost:9200/soc-logs/_eql/search -H 'Content-Type: application/json' -d '{
  "query": "sequence by source.ip with maxspan=15m
              [ any where event.dataset == \"auth.ssh\" and event.outcome == \"failure\" ] with runs=5
              [ any where event.dataset == \"auth.ssh\" and event.outcome == \"success\" ]" }'
```

Returns **one** sequence, `join_keys: ["203.0.113.77"]` — the five-plus failures followed by the
`Accepted password for svc_backup`. *Why a SIEM is required:* no single auth event is alarming; the
**ordered relationship** between many failures and one success, keyed on the same `source.ip` within a
window, is only visible once all events are on one schema in one store.

**EQL gotcha:** `with maxspan=15m` takes a **bare timespan** — writing `maxspan="15m"` throws
`mismatched input '"15m"' expecting {INTEGER_VALUE, DECIMAL_VALUE}`. `with runs=5` requires five matches
of the preceding sequence item.

**Office spawns a shell** (`../lab/detections/winword_spawns_shell.json`):

```bash
curl -s http://localhost:9200/soc-logs/_eql/search -H 'Content-Type: application/json' -d '{
  "query": "process where event.action == \"process-creation\" and process.parent.name == \"WINWORD.EXE\"
             and process.name in (\"powershell.exe\", \"cmd.exe\", \"wscript.exe\")" }'
```

Returns the **one** macro-spawned `powershell.exe`. *Why a SIEM/correlation:* the signal is the
**parent-child relationship**, which only exists because normalisation preserved `process.parent.name`
next to `process.name`.

---

## Exercise 7 — DNS tunnel vs. CDN, and tune the false positive

Fire the rule (`../lab/detections/dns_tunnel.json`): `event.dataset=zeek.dns` AND `dns.question.type=TXT`
AND `dns.question.top_label_length >= 20`. It returns **55** hits, all on `evil-tun.example`.

Compare the two parents:

```bash
curl -s 'http://localhost:9200/soc-logs/_search?filter_path=aggregations' -H 'Content-Type: application/json' -d '{
  "size":0, "query":{"term":{"dns.question.registered_domain":"cdn-good.example"}},
  "aggs":{"maxlen":{"max":{"field":"dns.question.top_label_length"}},
          "cnt":{"value_count":{"field":"dns.question.name"}}} }'
```

| Parent domain | query count | max label length | record type | tunnel? |
|---------------|-------------|------------------|-------------|---------|
| `evil-tun.example` | 55 | 28–34 | `TXT` | **yes** |
| `cdn-good.example` | 44 | 6 | `A` | no |

The CDN has **more queries than many real tunnels**, so **volume alone is a false positive**. The two
signals that separate them: **label length/entropy** (long random labels vs. short `img000`) and
**record type** (`TXT` data-bearing vs. `A`). Re-tuning for a stealthier tunnel: lower the length
threshold cautiously and add "many *distinct* long labels on one registered domain" (a cardinality
condition) so a single long-but-legitimate hostname does not fire — the rigorous entropy/volume approach
is the Module 11 method.

---

## Exercise 8 — Capstone: detection as code, timeline, ATT&CK coverage

```bash
python3 -I scripts/run_detections.py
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

**Beacon pivot** (ties the network channel to patient zero):

```bash
curl -s http://localhost:9200/soc-logs/_count -H 'Content-Type: application/json' -d '{
  "query":{"bool":{"filter":[
    {"term":{"destination.ip":"203.0.113.50"}},
    {"term":{"event.dataset":"zeek.conn"}} ]}}}'      # -> {"count":40}
```

40 small, regular flows `WKSTN-01 → 203.0.113.50:443`. Rigorous beacon detection is the interval/`cv`
method from Module 11; here the flow-count + per-destination bytes aggregation surfaces it and, crucially,
confirms the **origin host is `WKSTN-01`** — the same host as the encoded-PS and DNS-tunnel events.

**Campaign timeline (all 2024-11-18, host/user resolved by normalisation):**

| ~Time | Host | Event | Source |
|-------|------|-------|--------|
| 09:11:35 | WKSTN-01 | `WINWORD.EXE` → encoded `powershell.exe` | Sysmon |
| 09:12:00 | WKSTN-01 | first HTTPS beacon to `203.0.113.50:443` (×40, ~60 s) | zeek.conn |
| 09:12:05 | WKSTN-01 | DNS tunnel queries to `*.t.evil-tun.example` (×55, TXT) | zeek.dns |
| 09:12:30 | WKSTN-01 | `schtasks /create "Updater"` persistence | Sysmon |
| 09:11:30→12:36 | SRV-APP01 | 16 SSH failures from `203.0.113.77`, then **Accepted** `svc_backup` | auth.log |

**ATT&CK coverage matrix** (deliverable):

| Technique | MITRE ID | Artefact | Data source / field | Detection logic (file) | Mitigation | Status |
|-----------|----------|----------|---------------------|------------------------|------------|--------|
| Phishing → spawned shell | T1566.001 / T1059 | Office spawns shell | Sysmon `process.parent.name`,`process.name` | EQL parent-child (`winword_spawns_shell.json`) | macro/ASR hardening | [reproduced] |
| PowerShell, encoded | T1059.001 | `-EncodedCommand` | Sysmon `process.command_line` | wildcard (`encoded_powershell.json`) | PS logging + CLM | [reproduced] |
| Scheduled task | T1053.005 | `schtasks /create` | Sysmon `process.command_line` | KQL `process.name:schtasks.exe and command_line:*create*` | restrict task creation | [reproduced] |
| Brute force | T1110 | many failures/one IP | auth `source.ip`,`event.outcome` | threshold agg (`ssh_bruteforce_threshold.json`) | keys-only, fail2ban | [reproduced] |
| Valid accounts | T1078 | success after failures | auth `source.ip`,`event.outcome` | EQL sequence (`bruteforce_then_success.json`) | MFA | [reproduced] |
| Web beacon C2 | T1071.001 | regular small flows | zeek.conn `destination.*` | flow-count agg; interval/`cv` | egress control | [reproduced] agg / [Part Two] cv |
| DNS tunnelling | T1071.004 | long labels + TXT | zeek.dns `dns.question.*` | range+term (`dns_tunnel.json`) | monitored resolvers | [reproduced] |

Honest gaps (**[Part Two]**): a scheduled alerting engine (Kibana Detection Engine) and a beacon-timing
analytic running inside the SIEM — here they are a fired-on-demand runner and a corroborating
aggregation.

---

## Self-check quiz

1. Name the four pipeline stages a SIEM runs and the ELK component that owns each.
2. Why does indexing raw logs (no normalisation) make cross-source correlation impossible? Give one
   concrete example from this lab.
3. You run a perfect KQL query in Discover and get zero hits on data you know is indexed. What is the
   most likely cause?
4. Which field *type* must `source.ip` have for `source.ip : 203.0.113.0/24` to work, and what breaks if
   it is auto-mapped as text?
5. When would you reach for **EQL** instead of **Query DSL**? Give the two correlation examples from the
   lab.
6. The CDN domain makes *more* DNS queries than the tunnel. Why is the tunnel the detection and the CDN
   not? Name the two distinguishing signals.
7. The brute-force threshold rule and the brute-force-then-success rule both key on `source.ip`. Why keep
   both rather than just the threshold?
8. What does "detection as code" buy you over clicking rules together in a UI? Name two concrete
   benefits.
9. Which part of this module is deliberately **not** reproduced offline, and where does it go?
10. Why is running Elasticsearch with security disabled acceptable in this lab but dangerous in general?

### Answer key

1. **Ingest/parse** (Logstash/Beats/Elastic Agent), **normalise** (the ingest pipeline), **store/index +
   search** (Elasticsearch), **search/visualise/alert** (Kibana).
2. Each source names the same thing differently (`Image` vs `id.orig_h` vs nothing). Without one schema,
   "what did `jdoe` do" needs three different queries and a sequence spanning Sysmon + auth can't be
   expressed. Example: the brute-force-then-success EQL needs both events to carry `source.ip`.
3. The **time picker** — Discover defaults to the last 15 minutes and the data is dated 2024-11-18;
   widen the range.
4. **`ip`**. As `text` it is tokenised, CIDR/range queries fail and you can only do substring/term
   matches on the string.
5. When the detection is a **sequence/relationship** across events: (a) ≥5 SSH failures **then** a
   success from the same IP; (b) `WINWORD.EXE` as **parent** of `powershell.exe`.
6. The tunnel has **long, high-entropy labels** (28–34 chars) and **TXT** (data-bearing) records; the CDN
   has **short** labels (`img000`, 6 chars) and **A** records. Volume alone is a false positive.
7. The threshold catches the *attempt* (noisy, mostly failed brute forces); the sequence catches the
   *breach* (the login that worked). You triage on the threshold but escalate on the success.
8. Any two of: version control / diff / review; repeatable testing against regenerated data; portability
   between environments and into the Detection Engine; a recorded rationale per rule.
9. Live at-scale log shipping (Beats/Agent/Fleet) and the **scheduled Detection Engine**; both are
   **SIEM Part Two (Module 16)**. The rigorous beacon-timing analytic is also Part Two.
10. It is bound to **localhost on a machine you own** and never exposed. On a networked host it is an
    unauthenticated, open database — anyone who can reach 9200 reads and writes everything.
