# Threat Hunting with IoCs

Course: TH-200, Module 06 (final module / capstone)

> This is the last content module in TH-200. It brings together the concepts
> (01), actor landscape (02), reporting (03), network hunting (04) and endpoint
> hunting (05) into a single IoC-driven, cross-source hunt — and shows you when
> to stop chasing indicators and graduate to hunting the adversary's behaviour.

## Learning objectives

By the end of this module you will be able to:

1. Classify indicators of compromise (IoCs) by type and by position on the
   **Pyramid of Pain**, and explain why behaviour (TTPs) is more durable than
   atomic indicators.
2. Describe the **IoC lifecycle and decay**, and why "no hit" never means
   "not compromised".
3. Sweep a heterogeneous environment (endpoint **and** network telemetry) for a
   supplied IoC list, confirm true hits, and reject false positives through
   enrichment.
4. **Pivot** from a single confirmed IoC to the surrounding activity, and from
   atomic indicators up to the TTP level.
5. Read and write the three standard detection/sharing formats conceptually:
   **STIX/TAXII**, **Sigma**, and **YARA**.
6. Reconstruct a full intrusion as a kill chain, map it to **MITRE ATT&CK**, and
   produce a threat-hunt report that ties network and endpoint findings together.

## Background

### What an IoC is (and is not)

An **Indicator of Compromise** is an observable artefact that, if present,
suggests an intrusion: a file hash, an IP, a domain, a URL, a file path, a
registry key/value, a service or mutex name, a certificate fingerprint, a YARA
or Sigma rule match. IoCs are **forensic evidence of the past** — they tell you
what a *specific* tool or infrastructure looked like when someone last saw it.
They are the natural companion to the intelligence-driven and hypothesis-driven
hunts from Module 05, and they are cheap to share, match and automate.

They are also **brittle**. An IoC describes an artefact, not an intent, so an
adversary defeats most IoCs with trivial effort: recompile the implant (new
hash), rotate the VPS (new IP), register a new domain, rename the binary. This
brittleness is the whole reason the module exists.

### Types of indicator

| Type | Example (synthetic) | Where it shows up |
|------|---------------------|-------------------|
| File hash (MD5/SHA-1/SHA-256) | `0ff5ec11…` | EDR process/file events, AV |
| IP address | `192.0.2.77` | firewall, netflow, Zeek `conn`, EDR netconn |
| Domain | `telemetry.cdn-content.example` | DNS logs, TLS SNI, proxy |
| URL | `/pkg/update_check.exe` | proxy, web logs, command lines |
| File path / name | `C:\Users\Public\svchost32.exe` | EDR file/process events |
| Registry key/value | `…\Run\WindowsUpdateCheck` | EDR registry events |
| Mutex / named object | `Global\a7f3c2-wuc-lock` | EDR, memory, sandbox reports |
| TLS/JA3 fingerprint | `e7d705…` | Zeek `ssl`, NSM |
| Signature (YARA/Sigma) | rule match | file/memory scan, SIEM |

Note the last row: **YARA and Sigma are themselves a kind of indicator** — a
*content* or *behavioural* pattern rather than an atomic value. They sit higher
on the Pyramid of Pain because they survive a hash change or a rename.

### The Pyramid of Pain

David Bianco's **Pyramid of Pain** ranks indicator types by how much pain it
causes the adversary when you deny them. The higher you detect, the harder (and
costlier) it is for them to adapt.

```
                      ^  TTPs                 "tough!"   - behaviour; change = retrain
                     / \ Tools                           - toolkit; change = re-engineer
                    /   \ Network/Host Artifacts         - Run key, mutex, URI, named pipe
                   /     \ Domain Names                  - annoying; register a new one
                  /       \ IP Addresses                 - easy; rotate a VPS
                 /_________\ Hash Values      "trivial"  - recompile; one byte changes it
```

Hashes and IPs are *trivial* for an adversary to change and so **decay fastest**.
Domains cost a little money and effort. Host/network artifacts (a specific Run
key, a mutex, a pipe name, a URI scheme) start to bind to the *tooling*. **Tools**
and **TTPs** reflect how the actor *operates*; changing those forces them to
retool and retrain — which is why TTP-based detection is durable. IoC hunting
and TTP hunting are not rivals: **sweep for IoCs to get the lead fast, then
pivot up the pyramid to a detection that outlives the indicator.**

### IoC lifecycle and decay

An indicator has a life:

```
 observed -> extracted -> enriched -> shared (STIX/TAXII) -> deployed as detection
    |                                                             |
    +----------------------- decays over time --------------------+
                         (adversary rotates it; you retire it)
```

- A **fresh** hash of a live sample is gold for a few days.
- An **IP** may be good for weeks, then get reassigned to an innocent tenant —
  now it is a **false-positive generator**, not an indicator.
- Feeds carry **stale** indicators and **mislabelled** ones. Treat every feed
  entry as a *hypothesis* with a confidence and an age, not as ground truth.

Two honest consequences you must internalise:

1. **A hit is a lead, not a verdict.** You must enrich and corroborate before
   escalating (an IP can collide with a legitimate cloud service you use).
2. **No hit ≠ clean.** The absence of a known indicator may simply mean the
   adversary already rotated it. This is exactly why you pivot to TTPs.

### Standard formats (conceptual)

You rarely invent an IoC format; you consume and emit standard ones.

- **STIX / TAXII.** STIX (Structured Threat Information eXpression) is a JSON
  data model for threat intel — `indicator`, `malware`, `attack-pattern`,
  `relationship` objects, each with IDs, confidence and timestamps. TAXII is the
  HTTPS protocol for *pulling/pushing* STIX from a feed. Your SIEM or TIP ingests
  TAXII and turns STIX indicators into watchlists. In the lab we flatten STIX-ish
  fields into a simple CSV so you can sweep with nothing but the standard library.
- **Sigma.** A generic, vendor-neutral YAML signature for *log/EDR events*. Write
  the logic once (a `logsource` + `detection` block), then `sigma convert` it to
  Splunk SPL, Elastic DSL, CrowdStrike, etc. Sigma is how you express a
  **behavioural** detection portably — see `lab/rules/wulfpack_persistence.sigma.yml`.
- **YARA.** String/byte pattern matching for *files and memory*. YARA turns a
  known sample into a detection that survives a rename or hash change (it matches
  content, not the whole-file hash) — see `lab/rules/wulfpack_implant.yar`.

One line to keep straight: **Sigma matches events/logs; YARA matches
files/memory; STIX/TAXII ships the indicators between organisations.**

## Technique walkthroughs

The running example is the **WULFPACK** intrusion (synthetic). You are handed a
TLP:AMBER brief and an IoC list, and you hunt Example Corp's telemetry. The
victim environment reuses Module 04's addressing so the capstone is continuous:
`FIN-WS-07` = `10.10.20.52`, `FS-01` = `10.10.30.20`, `DC01` = `10.10.10.10`.

### 1. Sweep the environment for the IoC list

Sweeping means: for every indicator, search *every relevant data source* for
its value. The cardinal rule is to **match each indicator type against the right
field**: a hash against hash fields, an IP against address fields, a domain
against DNS queries *and* TLS SNI, a path/regkey/mutex as a substring of the
observed strings (because paths and command lines vary).

```
$ python3 -I ioc_sweep.py --iocs ../intel/iocs.csv --telemetry ../telemetry
Swept 16 IOC(s) across 219 telemetry records in 7 file(s).
== HITS ... ==
  [HIT] sha256 0ff5ec11…   2 record(s)  in edr_file.json,edr_process.json
  [HIT] ipv4   192.0.2.77  43 record(s) in edr_netconn,net_conn,net_dns,net_ssl
  ...
== NO HITS (IOC decay candidates / out-of-scope) ==
  [MISS] md5    0ff5ecabab…   older loader variant - attacker rotated it
  [MISS] sha256 0ff5ecdead…   UNRELATED stale indicator from an old campaign
```

The sweeper is a *hunting primitive*, not a product: it prints the source file
and matched field for every hit so you can reconstruct the finding by hand.

### 2. Confirm hits and enrich — reject the false positive

Every hit now needs a verdict. The decisive questions are: **which host, which
user, which process, and is the destination known-good?**

- `192.0.2.77`, `198.51.100.50`, `203.0.113.200`, the three `*.example` domains,
  the implant path, the Run value and the mutex all resolve to one coherent
  story on `FIN-WS-07`/`FS-01` → **true positives**.
- `203.0.113.15` hits **80 times across every workstation**, on a regular 600 s
  interval, with a **valid CA certificate** and the common managed-agent JA3.
  Enrichment shows it is the organisation's **EDR telemetry cloud** — a feed
  mislabelled it. **Reject it as a false positive** and feed that back to the
  intel source. This is the enrichment discipline from Module 03 in action.

Contrast that with the real C2 at `192.0.2.77`: a **single** host, a
**self-signed** certificate, a **rare** JA3 seen nowhere else, ~300 s beacon
with jitter. Same "periodic beacon" shape; opposite verdict. The difference is
*enrichment*, not the raw hit.

### 3. Pivot from a confirmed IoC to the TTPs

This is the heart of the module. An IoC gets you to *one* observation; pivoting
turns it into the *whole* intrusion — and into detections that outlive the IoC.

Pivot moves, each expanding the blast radius:

- **IP → process (endpoint pivot).** The C2 IP in `edr_netconn.json` names the
  **process** (`svchost32.exe`, pid) and the **host** behind the beacon. Network
  tells you *that* something beaconed; the endpoint tells you *what*.
- **Process → parent tree.** Walk `ppid` up: `svchost32.exe` ← `update_check.exe`
  ← `powershell.exe` ← `cmd.exe` ← `WINWORD.EXE` ← `OUTLOOK.EXE`. You have just
  reconstructed **initial access → execution → stager → implant** from one IP.
- **Process → siblings.** Everything else that implant spawned: `reg.exe`
  (persistence), `whoami`/`net`/`nltest` (discovery), the SMB/WinRM connections
  (lateral movement).
- **Atomic IoC → behavioural pattern (up the pyramid).** Stop asking "where else
  is hash `0ff5ec22…`?" (it will decay) and start asking "where else did a
  process in `C:\Users\Public` write an `HKCU\…\Run` value?" or "which other
  hosts show `WINWORD.EXE → cmd.exe → powershell -enc`?" Those questions survive
  the next recompile. That is the graduation from IoC to TTP.
- **Host → host (lateral pivot).** The new east-west SMB/WinRM pairs from
  `FIN-WS-07` lead you to `FS-01`, where `wsmprovhost.exe` spawns PowerShell,
  7-Zip archives the share, and 1.28 GB leaves to `198.51.100.50`, followed by
  `vssadmin delete shadows` and a ransom note — **collection, exfiltration,
  impact**.

### 4. Reconstruct the kill chain and map to ATT&CK

With the pivots done, lay the events on a timeline and map each to ATT&CK:

```
FIN-WS-07 (10.10.20.52, ecorp\jmorales)
  phishing .docm            Initial Access     T1566.001
  WINWORD -> cmd -> ps      Execution/User     T1204.002, T1059.001
  stager update_check.exe   Ingress Tool Xfer  T1105
  svchost32.exe (Public)    Masquerading       T1036.005
  HKCU Run + mutex          Persistence        T1547.001
  HTTPS beacon 192.0.2.77   C2 (web)           T1071.001
  DNS to sync.updates-cache C2 (DNS)           T1071.004
  whoami/net/nltest         Discovery          T1087.002, T1018
  SMB/WinRM -> FS-01, DC01  Lateral Movement   T1021.002, T1021.006
FS-01 (10.10.30.20)
  wsmprovhost -> powershell Remote exec        T1021.006
  7-Zip archive loot.7z     Collection         T1560.001
  1.28 GB -> 198.51.100.50  Exfiltration       T1041
  vssadmin delete shadows   Inhibit Recovery   T1490
  HOW_TO_DECRYPT.txt         Impact             T1486
```

### 5. Write it up

Finally, produce the hunt report (Module 03 structure): executive summary,
scope and data sources, the hypothesis/tasking, findings as a kill chain with
ATT&CK IDs, the **confirmed IoCs and the rejected false positive**, impact
assessment (data staged/exfiltrated, recovery inhibited), and recommendations —
including which detections to operationalise and which IoCs to retire.

## Tools reference

| Tool | Version (pin) | What it does here | One-line example |
|------|---------------|-------------------|------------------|
| `ioc_sweep.py` | stdlib, Python 3.11 | sweep IoC list across all telemetry | `python3 -I ioc_sweep.py --verbose` |
| `gen_telemetry.py` | stdlib, Python 3.11 | regenerate the synthetic dataset | `python3 -I gen_telemetry.py` |
| Sigma CLI | `sigma-cli==1.0.5` | lint/convert Sigma to SIEM queries | `sigma check wulfpack_persistence.sigma.yml` |
| YARA | `yara 4.5.x` | match file/memory content | `yara wulfpack_implant.yar ./sample` |
| (ref) Zeek | `6.0 LTS` | produces the `net_*` schema (Module 04) | — |
| (ref) Splunk / Falcon | n/a (concept) | where Sigma/searches run in production | — |

CrowdStrike Falcon and Splunk are the course's reference commercial tools; they
are licensed and not reproducible locally, so the lab uses small stdlib
primitives that teach the **same analytic motions** you would run as Falcon
event-search or Splunk SPL. See "Common pitfalls" for the honest mapping.

## Common pitfalls

- **Treating a hit as a verdict.** The `203.0.113.15` trap exists precisely to
  punish auto-escalation. Enrich first.
- **Matching an indicator against the wrong field.** An IP string can appear in
  a comment or a user-agent; a domain substring can match inside a longer,
  unrelated name. Match by *type* against the *right* field, and prefer exact
  matches for hashes/IPs.
- **Assuming "no hit" means clean.** It usually means the indicator decayed.
- **Stopping at the IoC.** The hash tells you one file on one host. If you never
  pivot, you miss the persistence, the lateral movement and the exfil.
- **Over-trusting JA3/TLS fingerprints.** TLS 1.3, GREASE and ECH weaken JA3;
  treat it as corroboration, not proof (same caveat as Module 04).
- **Shipping brittle detections.** A rule pinned to one hash/IP is fine as a
  tripwire but will not catch the next build — pair it with a TTP rule.

## Detection and mitigation

The deliverable of an IoC hunt is **operationalised, layered detection** — and
the judgement to know *which layer* each finding belongs in.

1. **Atomic IoC watchlists (tripwires).** Push the confirmed hashes, IPs and
   domains to the SIEM/EDR as blocklists/alerts. High precision, low durability.
   Tag each with an **expiry/review date** so decayed indicators are retired, not
   left to generate false positives. Share them back out as STIX over TAXII.
2. **Host/network artifact rules.** One rung up: alert on the *Run value name*,
   the *mutex*, the *implant path pattern*, the *stager URI*. These survive a
   hash change.
3. **Graduate to TTP-based detection.** The durable win. Examples drawn straight
   from this intrusion, expressed as Sigma so they port to Splunk/Falcon:
   - Office app spawning a shell interpreter (`WINWORD.EXE → cmd/powershell`).
   - `powershell -enc`/`-w hidden` downloading and executing a file.
   - A process in a **world-writable directory** writing an **autostart** key
     (`lab/rules/wulfpack_persistence.sigma.yml`).
   - A finance workstation initiating **SMB/WinRM to a server it never contacts**
     (behavioural east-west baseline, as in Module 04).
   - `vssadmin delete shadows` / bulk file rename (ransomware pre-encryption).
   **Know when to graduate:** if an indicator is cheap for the adversary to
   change (hash, IP) *and* you can describe the behaviour behind it, invest in
   the behavioural rule and demote the atomic one to a tripwire.
4. **Mitigations for what was abused.** Block macros from the internet; constrain
   PowerShell (Constrained Language Mode, script-block logging, AMSI); restrict
   write+execute in `C:\Users\Public`; tier admin accounts and segment so a
   finance workstation cannot reach the DC over SMB/WinRM; protect and monitor
   Volume Shadow Copies; egress-filter so a server cannot ship 1 GB to an unknown
   host.

Honest note on reproducibility: the beaconing, exfil-by-volume and east-west
behaviours are **analytics**, not signatures — a Suricata/YARA/Sigma rule can
only describe what it can *see*, so the rules shipped here are pinned to the
specific artefacts this hunt uncovered and will **not** generalise to the next
campaign. That limitation is the entire argument for TTP hunting.

## Key takeaways

- IoCs are fast, shareable and brittle; they are evidence of the past, decaying
  from the moment they are observed.
- The Pyramid of Pain tells you where you are fighting: hashes/IPs are trivial
  for the adversary to change, TTPs are not.
- Sweep across **all** sources, match each indicator type against the right
  field, and treat every hit as a **lead** requiring enrichment.
- The value of an IoC is the **pivot** it enables — from one artefact to the
  process, the parent tree, the lateral movement, and finally to a durable,
  behaviour-based detection.
- STIX/TAXII ship indicators; Sigma matches events; YARA matches files/memory.
- End every hunt with layered detection (tripwire + behaviour) and a report.

## Further reading

- MITRE ATT&CK: T1566, T1059.001, T1105, T1547.001, T1036.005, T1071.001,
  T1071.004, T1021.002/006, T1560.001, T1041, T1490, T1486 — <https://attack.mitre.org/>
- D. Bianco, "The Pyramid of Pain" — <http://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html>
- OASIS STIX 2.1 and TAXII 2.1 specifications — <https://oasis-open.github.io/cti-documentation/>
- SigmaHQ rule format and `sigma-cli` — <https://sigmahq.io/> and <https://github.com/SigmaHQ/sigma>
- YARA documentation — <https://yara.readthedocs.io/>
- MITRE ATT&CK Pyramid-of-Pain alignment / detection engineering — <https://attack.mitre.org/resources/>
- NIST SP 800-150, *Guide to Cyber Threat Information Sharing* — <https://doi.org/10.6028/NIST.SP.800-150>
