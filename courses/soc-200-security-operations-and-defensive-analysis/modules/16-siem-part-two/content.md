# SIEM Part Two — Operationalizing Detection (Capstone)

Course: SOC-200, Module 16 · Level 200 (OSDA) · **Final module.** Builds directly on **Module 15
(SIEM Part One)**, which stood up the ELK stack (Elasticsearch, Logstash/Beats, Kibana), ingested a
first source, and taught you to search an index — and on **the whole course**: the Module 01 attack
methodology, the Windows endpoint/Sysmon telemetry of Modules 02–06, the Linux telemetry of Modules
07–08, the network sensor and Zeek logs of Modules 09 and 11, the Active Directory tradecraft of
Modules 12–14. Module 15 taught you to *run* a SIEM; this module teaches you to *operate* one: to
pull many sources into one normalized picture, correlate across them, hunt proactively, triage at
scale, and reconstruct a multi-stage intrusion end to end.

**This is a defensive, capstone-leaning module.** There is no single new attack technique to learn —
you have already met every stage of the kill chain in earlier modules. The new skill is **synthesis**:
turning a pile of endpoint, network, AD and Linux logs into a defensible incident timeline, with a
detection firing at each stage and a runbook that says what to do next. The lab is a **synthetic,
multi-stage intrusion** you ingest and must reconstruct — initial access → execution → C2 →
persistence → credential access → discovery → lateral movement → AD attack → AD persistence → exfil —
drawn as logs from five sources, with the attacker's events buried in benign baseline noise.

> **Scope and honesty.** Everything runs against the **fabricated NDJSON dataset** in `lab/data/`
> (fully reproducible with `lab/scripts/gen_intrusion_logs.py`, seed=216) on a **local single-node ELK
> you own** (pinned `elasticsearch:8.15.3` + `kibana:8.15.3`), or entirely offline with the provided
> `hunt.py`. No event describes a real host, user or capture; all "external" IPs are RFC5737 TEST-NET
> and resolve to nothing. The stack is run with **security disabled on localhost** for teaching — that
> is a lab shortcut, called out again in `lab/README.md`, never a production pattern. ELK is
> RAM-hungry (budget ~4 GB free); where a point can only be shown against a live cluster or a real feed
> it is marked **[reasoned]**, and the offline `hunt.py` path reproduces every detection without Docker.

## Learning objectives

By the end of this module you should be able to:

1. **Normalize** heterogeneous logs (Sysmon, Windows Security, Zeek, Linux auth) into a common schema
   (ECS-style) so one query language and one set of field names spans every source, and explain why
   normalization is the precondition for correlation.
2. **Correlate across sources**: join endpoint, network and AD events by shared keys (host, user,
   source IP, time window) to turn isolated alerts into a single attack narrative.
3. Write **threat-hunting queries** (KQL/EQL-style and their offline `hunt.py` equivalents) that find
   adversary behaviour you have *no specific alert for*, using frequency, stacking, and
   outlier/aggregation techniques.
4. **Enrich** events with context and threat intelligence (asset/identity context, known-bad
   indicators, periodic-service allowlists) and explain why enrichment is what makes triage tractable.
5. **Triage at scale**: rank and dedupe alerts, separate signal from a noisy baseline, and apply a
   repeatable **investigation workflow / runbook** that drives each alert to a verdict.
6. Build an **end-to-end detection** for a multi-stage intrusion — a rule per kill-chain stage — and
   **reconstruct the full chain** into an incident timeline, mapping every stage to MITRE ATT&CK and
   performing a **coverage / gap analysis** of what your detections would and would not have caught.

## Background

### From "running a SIEM" to "operating a SOC"

Module 15 got data into Elasticsearch and let you search it. That is necessary and not sufficient. A
real SOC drowns in volume: a mid-size estate emits millions of events a day, almost all benign. The
analyst's problem is not *finding events* — it is **finding the few events that matter, in context,
fast enough to act**. Four capabilities turn a searchable log store into an operational SIEM:

```
   many raw sources ─► NORMALIZE ─► ENRICH ─► CORRELATE/DETECT ─► TRIAGE/RESPOND
   (Sysmon, Security,   (one schema:  (asset,    (join across        (rank, dedupe,
    Zeek, Linux, ...)     ECS)         identity,   sources; rules +     runbook, timeline,
                                       intel)      hunting)             escalate)
```

Each arrow is a section below. The through-line of the module — and of the lab — is that **no single
log tells the story**. The Office-spawns-PowerShell event on the endpoint, the regular HTTPS beacon on
the network sensor, the Kerberoast TGS request on the domain controller, and the SSH pivot on the Linux
box are four windows onto *one* intrusion. Correlation is the job.

### Normalization: one schema or no correlation

Each source names the same real-world thing differently. A username is `SubjectUserName` in a Windows
Security XML event, `User` in a Sysmon field, `user` in an SSH log line, and absent entirely from a
Zeek flow (which has only IPs). A source IP is `IpAddress`, `SourceIp`, `id.orig_h`, or the address in
a syslog message. If you leave them as-is you cannot ask "show me everything `jsmith` or `10.10.10.21`
did across all sources" — the single most important question in an investigation.

**Normalization** maps every source's fields onto a **common schema**. This course uses an
**ECS-style** schema (Elastic Common Schema: `host.name`, `user.name`, `source.ip`,
`destination.ip`, `event.dataset`, `event.code`, `process.command_line`, …). In Module 15 you did this
at ingest with Logstash/Beats processors; in this module's lab the dataset is **pre-normalized to ECS**
so you can focus on the analysis, and `lab/data/README.md` is its data dictionary. The lesson stands
either way: **you normalize once, at ingest, so that every downstream query, rule and dashboard speaks
one language.** Keep the raw original too (an ECS doc should carry both `event.code` *and* the source's
native fields) so you never lose fidelity.

### Enrichment: context is what makes an alert actionable

A bare event — "4624 logon, user jsmith, type 3, from 10.10.10.21 on FS01" — is not yet a decision.
Enrichment attaches the context that turns it into one:

- **Asset context**: what is `FS01`? A file server. Is `10.10.10.21` a workstation or a server? Does
  this user normally touch this host?
- **Identity context**: is `jsmith` a normal user or a privileged/service account? What are their
  normal hours, hosts, logon types?
- **Threat intelligence**: is a destination IP/domain/hash/JA3 on a known-bad list? Is it *newly seen*?
- **Behavioural baselines / allowlists**: is this periodic beacon actually NTP? Is this chatty DNS
  parent actually a CDN? (Both lessons carried over from Module 11.)

Enrichment can be done at ingest (add fields to the doc) or at query time (a lookup/join). Either way
it is what lets you **suppress the benign** and **prioritise the dangerous** — the core of triage.

### Correlation: joining across sources and time

Correlation is the act of linking events that share a key into one story. The keys that matter most:

- **`user.name`** — follow a principal across hosts (jsmith on WS01, then FS01, then the DC's 4769s).
- **`host.name` / `host.ip`** — everything that happened *on* a box.
- **`source.ip`** — the origin of lateral/remote actions (which host drove the NTLM logon on FS01?).
- **time window** — events within seconds/minutes of each other, in a plausible attack order.
- **shared artefact** — a rare JA3, a filename, a scheduled-task name, a service name recurring across
  sources.

A **correlation rule** fires when a *combination* of events occurs — e.g. "a process-create where a
Office app spawns PowerShell **AND** within 5 minutes a new outbound beacon from the same host." A
single event may be benign; the combination is not. You will build several of these in the lab.

### Detection engineering vs. threat hunting

Two complementary modes:

- **Detection** is *rules you wrote in advance*: a known-bad pattern (encoded PowerShell, 4769 with
  RC4, a DCSync replication access) that fires an alert automatically. Detections scale, but only catch
  what you anticipated.
- **Threat hunting** is *analyst-driven search for the unanticipated*: hypothesis-led queries over the
  data to find adversary behaviour you have **no rule for**. The workhorse hunting techniques are
  **frequency analysis** (what is rare?), **stacking/aggregation** (group by a field and look at the
  long tail — rare parent processes, rare JA3, rare service installs), and **outliers** (a value far
  from the baseline — an oversized ICMP, a 48 MB HTTPS "upload"). A good hunt that proves useful
  becomes a new detection. The lab exercises you in both.

## Technique walkthroughs

Each walkthrough is written for the **SIEM operator**: the concept, the query shape (as KQL/EQL-style
pseudo-queries and their `hunt.py` equivalent), and how you turn results into a verdict. In the lab,
every suspicious event originates with **`jsmith` on `WS01` (10.10.10.21)** and is buried in benign
baseline noise; the capstone ties all of it to that one principal and host.

### 1. Normalizing and verifying the pipeline

**What/why.** Before you trust a single query, confirm the data landed and parsed. In Kibana this is
Discover + the index's field list; the operational checks are: are all expected `event.dataset` values
present? Do timestamps parse (one `@timestamp`, UTC)? Are key fields typed correctly (`source.ip` as
`ip`, `destination.port` as number) so range and CIDR queries work?

**Query shape.**
```
# Kibana KQL (Discover): confirm every source arrived
event.dataset : *
# then aggregate (Lens / terms agg) on event.dataset to see counts per source
```
```
# offline equivalent
python3 -I lab/scripts/hunt.py --list          # the hunts, one per stage
```
**Verdict logic.** Five datasets, ~950 docs, timestamps on 2025-03-11. If a source is missing or a
field is a `string` where you need `ip`/`number`, fix the **mapping/ingest** (Module 15 skill) before
hunting — a bad mapping silently breaks range/CIDR/aggregation queries.

### 2. Multi-source correlation by principal and host

**What/why.** The fastest way into an intrusion is to pick the most interesting principal or host and
pull its **entire cross-source history** in time order. Here that is `jsmith` / `WS01`.

**Query shape.**
```
# KQL: everything one principal did, any source
user.name : "jsmith"
# KQL: everything that touched / came from the suspect host
host.name : "WS01" or source.ip : "10.10.10.21"
```
Sort by `@timestamp` ascending and read it as a story: Office→PowerShell, then a beacon on `zeek.conn`,
then a Run key, then LSASS access, then `net group "Domain Admins"`, then an NTLM logon on FS01 driven
*from* 10.10.10.21, then 4769/4662 on the DC, then account creation, then a 48 MB egress. **One
principal, one host, every source** — that single pivot is the backbone of the investigation.

### 3. Correlation rules: the combination, not the event

**What/why.** Individual events here are each *suspicious-ish*; the **combinations** are decisive. A
correlation rule encodes "A then B within T, same host/user."

**Query shape (pseudo-rule).**
```
RULE office_to_c2:
  A = sysmon event.code=1 AND process.parent.name in {WINWORD.EXE,EXCEL.EXE,OUTLOOK.EXE}
                          AND process.name="powershell.exe"
  B = zeek.conn to a NON-allowlisted external dst with low inter-arrival CV   # a new beacon
  FIRE when A.host == B.source.ip's host AND B within 10 min after A
```
In Elastic this is an **EQL sequence** (`sequence by host.name with maxspan=10m [process where …]
[network where …]`) or a correlation rule in the detection engine; offline it is the `office-spawn` +
`beacon` hunts read together. **Verdict:** the combination is not explainable by normal user behaviour
— escalate.

### 4. Threat-hunting: frequency, stacking, outliers

**What/why.** For stages you have *no* precise rule for, hunt. Three reusable moves:

- **Stack rare parent/child process pairs.** Group `windows.sysmon` code 1 by
  `process.parent.name → process.name`; the long tail (`WINWORD.EXE → powershell.exe`,
  `PSEXESVC.exe → cmd.exe`) is where evil hides.
- **Stack rare network fingerprints.** Group `zeek.conn` by `tls.client.ja3`; the rare JA3
  (`e7d705…`) that appears only on one destination is a non-browser TLS stack (the Module 11 lesson).
- **Outliers by aggregation.** Max `source.bytes` per external destination surfaces the 48 MB "upload";
  per-parent DNS label entropy surfaces the TXT exfil (Module 11's volume × entropy).

**Query shape.**
```
# KQL + Lens terms aggregation
event.dataset : "windows.sysmon" and event.code : "1"      # then stack process.parent.name
event.dataset : "zeek.conn"                                # then stack tls.client.ja3
```
```
python3 -I lab/scripts/hunt.py --only beacon
python3 -I lab/scripts/hunt.py --only exfil
```
**Verdict:** a hunt that reliably separates the malicious tail from the benign bulk is promoted to a
standing detection.

### 5. Enrichment and threat-intel in practice

**What/why.** Enrichment is what lets you *not* alert on the benign look-alikes. The lab's noise is
deliberately full of them: NTP (periodic but known), a CDN-like DNS parent (high volume, low entropy),
benign internal SSH to WEB01, routine 4624s. Each is defeated by context:

- **Periodic-service allowlist** (NTP `udp/123`) → the lowest-CV channel in the data is *not* an alert.
- **Record-type + entropy** → the chatty DNS parent is `A`-record, low-entropy → not exfil.
- **Identity/asset context** → `jsmith` performing **DCSync-style replication** reads is impossible for
  a normal user on a workstation; the same event from the real Azure AD Connect sync server would be
  expected (and allowlisted). Context flips the verdict.
- **Threat intel** → the C2 IP / fronting parent / rare JA3 are indicators you would match against a
  feed; *newly-seen* destinations get extra scrutiny.

**Query shape.** Enrich at ingest (add `labels.periodic=true`, `asset.role=sync-server`) or join at
query time against a lookup index. Then every rule carries an `AND NOT <allowlist>` clause.

### 6. Alert triage at scale and the investigation runbook

**What/why.** With rules and hunts firing, the final skill is **driving each alert to a verdict
quickly and repeatably.** Triage = rank (severity × asset value × confidence), dedupe (collapse the 28
LDAP 4662s into one "AD recon burst" alert), and follow a runbook. The runbook for *any* alert:

```
1. SCOPE    which host(s), user(s), time window? pull user.name + host.name + source.ip history.
2. CORROBORATE  is there a second source agreeing? (endpoint alert + network beacon + DC event)
3. ENRICH   asset role, identity normalcy, intel on any external indicator.
4. VERDICT  benign / suspicious / confirmed — with the evidence that decided it.
5. CONTAIN  (if confirmed) isolate host, disable account, block egress, preserve artefacts.
6. DOCUMENT timeline entry: timestamp, source, event, ATT&CK technique, action taken.
```
You will run this loop for every stage in the lab, and the accumulated step-6 entries **are** your
incident timeline.

## Tools reference

Defensive tooling only — everything **reads** telemetry or loads it into a SIEM *you own*; nothing
attacks. Versions pinned in the lab.

| Tool | Role | One-line example |
|------|------|------------------|
| **Elasticsearch 8.15.3** (pinned Docker) | Local store/search engine for the dataset | `curl localhost:9200/_cluster/health` |
| **Kibana 8.15.3** (pinned Docker) | Discover, Lens aggregations, KQL/EQL, detection rules | browse `http://localhost:5601` |
| **`load_elastic.py`** (provided, stdlib) | Bulk-load `events.ndjson` into the local index | `python3 -I load_elastic.py --recreate` |
| **`hunt.py`** (provided, stdlib) | Run every stage's detection offline over the NDJSON | `python3 -I hunt.py --only dcsync` |
| **`gen_intrusion_logs.py`** (provided) | Deterministically (re)generate the dataset | `python3 -I gen_intrusion_logs.py` |
| **KQL / EQL** (Kibana) | Filter (KQL) and sequence/correlate (EQL) over the index | `user.name:"jsmith" and event.code:"4769"` |
| **`jq`** *(optional)* | Field triage of the NDJSON without a SIEM | `jq 'select(.event.code=="7045")' events.ndjson` |
| **Sigma / detection-as-code** *(reference)* | Portable rule format that compiles to KQL/EQL/Splunk | see Further reading |

The lab ships the **synthetic dataset** (`lab/data/events.ndjson`) and the offline `hunt.py`, so every
exercise is doable with `python3` alone — ELK is the richer path, not a hard requirement.

## Common pitfalls

- **Hunting before you normalize.** If `source.ip` is a `string` not an `ip`, CIDR/range queries
  silently return nothing and you conclude "no activity." Verify the mapping first (Module 15 skill).
- **Alerting on single events.** Most stages here have a benign look-alike as a single event; the
  *combination* across sources is the signal. Write correlation/sequence rules, not lone-event rules.
- **Pivoting on only one key.** Following `host.name` alone misses the lateral move *to* FS01 driven
  *from* WS01; you need `source.ip` too. Follow the principal **and** the host **and** the origin IP.
- **Ignoring the baseline.** The dataset is ~95% benign on purpose. A detection that also fires on NTP,
  the CDN DNS parent, or routine 4624s is not deployable. Tune against the noise, not a clean sample.
- **Trusting event volume as severity.** The 28-event LDAP burst is one *logical* action; a single
  4728 "added to Domain Admins" is far more severe. Rank by impact, not count. Dedupe bursts.
- **Reading UTC as local.** Set Kibana's time range in UTC (the data is UTC); an off-by-timezone window
  hides the whole intrusion between 12:30–13:40.
- **Confusing a hunt with a detection.** A one-off analyst query is not a standing control. If a hunt
  works, *write it down as a rule* — otherwise it catches nothing next time.
- **Overtrusting the lab shortcuts.** Security is disabled and data is pre-normalized for teaching; live
  JA3 computation, a real intel feed, and secured auth are **[reasoned]**, not reproduced here.

## Detection and mitigation

This is the module's core deliverable and the lab's success condition: a **detection per kill-chain
stage**, the **source/field** carrying each artefact, the **correlation** that confirms it, the MITRE
mapping, a **coverage/gap analysis**, and the **runbook** response. Build at least one rule per stage
against `lab/data/` (in Kibana or via `hunt.py`).

### The kill chain and its detections (all originate: `jsmith` @ `WS01` 10.10.10.21)

| # | Stage | ATT&CK | Source · field (ECS) | Detection logic | `hunt.py` | Response |
|---|-------|--------|----------------------|-----------------|-----------|----------|
| 1 | Initial access (phishing doc) | T1566.001 | `zeek` http · `file.name`, `http.host` | doc download from off-estate host, then Office exec | `office-spawn` | block sender/domain; user awareness |
| 2 | Execution (macro→PowerShell) | T1059.001, T1204.002 | `sysmon` 1 · `process.parent.name`,`command_line` | Office app spawns `powershell.exe` w/ `-enc`/`hidden` | `office-spawn`,`encoded-ps` | kill proc; ASR "Office child process"; AMSI |
| 3 | C2 beacon | T1071.001, T1573 | `zeek.conn` · ts, bytes, `tls.client.ja3` | low inter-arrival CV, small symmetric, rare JA3, non-allowlisted dst | `beacon` | block dst; egress allow-list; proxy |
| 4 | Persistence | T1547.001, T1053.005 | `sysmon` 13/1 · `registry.path`, schtasks cmd; `4698` | Run-key write + scheduled-task create by a shell | `persistence` | remove key/task; baseline autoruns |
| 5 | Credential access (LSASS) | T1003.001 | `sysmon` 10 · `process.target.name`,`granted_access`,`call_trace` | non-system process opening `lsass.exe`, suspicious call trace | `lsass` | isolate; Credential Guard; rotate creds |
| 6 | Discovery / AD enum | T1087.002, T1069.002 | `sysmon` 1 cmds; `4662` burst on DC | `net group "Domain Admins"`/`nltest`; LDAP read burst from one principal | `ad-enum` | alert on recon tooling; honey objects |
| 7 | Lateral movement | T1021.002, T1570 | `security` `4624`(type 3, NTLM)+`7045`; `linux.auth` ssh/sudo | NTLM network logon + `PSEXESVC` install from WS01; SSH pivot + `cat /etc/shadow` | `lateral`,`linux-pivot` | isolate FS01/WEB01; SMB signing; tiering |
| 8 | AD attack (Kerberoast + DCSync) | T1558.003, T1003.006 | `security` `4769`(RC4 `0x17`); `4662` repl GUID/prop | TGS requests with RC4; replication `Get-Changes` by non-DC principal | `kerberoast`,`dcsync` | strong SPN passwords; restrict repl rights |
| 9 | AD persistence | T1136.002, T1098 | `security` `4720`+`4728` | new account then added to **Domain Admins** by a workstation user | `ad-persist` | disable account; alert on DA changes |
| 10 | Exfiltration | T1041, T1048 | `zeek.conn` `source.bytes`; `zeek.dns` TXT entropy | ~48 MB egress to C2; high-entropy TXT burst to one parent | `exfil` | block egress; DLP; monitored resolvers |

### Correlation that confirms the incident (not any single row)

- **Same principal/host across every source**: `jsmith` / `WS01` / `10.10.10.21` is the origin of the
  endpoint exec, the network beacon, the DC's 4769/4662, the lateral logon on FS01, and the exfil.
- **Shared rare JA3** `e7d705…` links the C2 beacon and the exfil flow — and appears on nothing benign.
- **Plausible time order** inside 12:30–13:40 UTC: exec → C2 → persistence → creds → recon → lateral →
  AD attack → AD persistence → exfil. The order *is* the evidence the stages are one campaign.

### MITRE ATT&CK coverage & gap analysis

Mapped tactics: Initial Access (T1566), Execution (T1059/T1204), Command-and-Control (T1071/T1573),
Persistence (T1547/T1053/T1098/T1136), Credential Access (T1003/T1558), Discovery (T1087/T1069),
Lateral Movement (T1021/T1570), Exfiltration (T1041/T1048).

**Honest gaps — what this telemetry would *not* catch:**

- **No command-line / PowerShell script-block logging** beyond process creation → an *in-memory*
  payload with no child process and no module load could evade the Stage-2 rule. Mitigation: enable
  Script Block Logging (4104) and AMSI; ingest them.
- **C2 payload is encrypted** → detection rests on metadata (CV, JA3, volume), not content; a
  long-sleep, low-jitter beacon could fall below the CV/volume thresholds. **[reasoned]** — tune
  windows, add long-baseline beacon analytics.
- **DCSync detection needs the DC's 4662 with replication-property auditing enabled** — if that SACL is
  off, the stage is invisible in logs. Mitigation: configure directory-service auditing; this is a
  coverage *prerequisite*, not a rule.
- **Live JA3 and a real intel feed** are **[reasoned]** in the lab (the JA3 is a fixed synthetic value;
  no feed is contacted). In production both come from the sensor and a TI platform.
- **Timestamp fidelity**: synthetic events are second-granular and perfectly ordered; real logs have
  clock skew and out-of-order arrival, so production correlation needs wider time windows.

### Runbooks (what to do when each class fires)

1. **Endpoint-execution alert (Stages 2,4,5):** scope the host/user, pull the full process tree and the
   host's cross-source history, isolate the endpoint from the network (keep it powered for forensics),
   disable the user, capture the persistence artefacts (Run key, task, `odsync.exe`).
2. **Network-C2/exfil alert (Stages 3,10):** block the destination at the egress, pull every internal
   host talking to it (stack by `source.ip`), quantify data moved (`source.bytes`), pivot to the
   endpoint that owns the channel.
3. **AD/identity alert (Stages 6,8,9):** treat as high severity by default — scope which principal, from
   which `source.ip`; for DCSync/DA-group changes, assume domain compromise, rotate `krbtgt` twice and
   privileged credentials, review all recent 4720/4728/4769, engage IR.
4. **Always:** write the timeline entry (timestamp · source · event · ATT&CK ID · action) as you go —
   those entries are the incident report you hand up.

### Cross-cutting controls

Three controls make this whole picture possible: **complete, normalized ingestion** (every source, one
schema — a stage with no telemetry is undetectable, full stop), **enrichment** (asset/identity/intel
context and periodic-service allowlists, so triage is tractable and false positives are suppressed),
and **detection-as-code with hunting** (version-controlled rules per ATT&CK technique, plus scheduled
hunts that become new rules). Add the perennial preventive controls each stage implies — egress
allow-listing, ASR/Credential Guard, SMB signing and tiering, strong SPN passwords, restricted
replication rights, DLP — and the detections above become defence-in-depth rather than a last line.

## Key takeaways

- Operating a SIEM is **normalize → enrich → correlate/detect → triage/respond**; a searchable log
  store is only the first step.
- **No single log tells the story.** The decisive skill is correlating endpoint + network + AD + Linux
  by **principal, host, source IP and time** into one narrative.
- **Normalization (ECS) is the precondition for correlation** — one schema so every query and rule
  speaks one language; verify your mappings before you trust a query.
- **Detections catch the anticipated; hunting catches the rest.** Stack rare pairs/fingerprints, find
  outliers, and promote a good hunt to a standing rule.
- **Enrichment and allowlists** are what keep triage tractable: NTP, CDNs and routine logons must *not*
  fire, or the real alerts drown.
- **Rank by impact, dedupe bursts**, and drive every alert through a **runbook** to a documented
  verdict; the verdict entries are your incident timeline.
- Be honest about **coverage gaps**: encrypted C2, in-memory execution, and un-audited DCSync are only
  as detectable as your telemetry and auditing allow.

## Further reading

Public references only.

- MITRE ATT&CK: [T1566](https://attack.mitre.org/techniques/T1566/),
  [T1059.001](https://attack.mitre.org/techniques/T1059/001/),
  [T1071.001](https://attack.mitre.org/techniques/T1071/001/),
  [T1547.001](https://attack.mitre.org/techniques/T1547/001/),
  [T1053.005](https://attack.mitre.org/techniques/T1053/005/),
  [T1003.001](https://attack.mitre.org/techniques/T1003/001/) /
  [T1003.006](https://attack.mitre.org/techniques/T1003/006/),
  [T1087.002](https://attack.mitre.org/techniques/T1087/002/),
  [T1021.002](https://attack.mitre.org/techniques/T1021/002/),
  [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/),
  [T1041](https://attack.mitre.org/techniques/T1041/), [T1048](https://attack.mitre.org/techniques/T1048/).
- Elastic: the [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html)
  field reference, [KQL](https://www.elastic.co/guide/en/kibana/current/kuery-query.html) and
  [EQL](https://www.elastic.co/guide/en/elasticsearch/reference/current/eql.html) syntax, and the
  detection-rules engine documentation.
- [Sigma](https://github.com/SigmaHQ/sigma) generic detection rule format and the public rule repo
  (study the method; the lab's rules are original).
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for building a coverage
  heat-map from your detection inventory.
- Windows event reference: logon types and events 4624/4662/4688/4698/4720/4728/4769/7045
  (Microsoft docs); Sysmon event IDs 1/10/13 (Sysinternals).
- Threat-hunting method references: frequency/stacking/least-frequency-of-occurrence analysis and the
  pyramid-of-pain view of indicators (public practitioner write-ups).
