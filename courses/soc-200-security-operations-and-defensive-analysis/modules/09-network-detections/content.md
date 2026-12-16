# Network Detections

Course: SOC-200, Module 09 · Level 200 (OSDA) · Builds on Modules 02-08, where every technique left its
evidence on **one endpoint** (process trees, registry, auth logs, web-shell files). This module changes
the **vantage point**: instead of standing on the host, you stand on the **wire** and watch what crosses
it. The attacker you have been chasing host-by-host has to *move between* hosts and *talk to the outside*,
and those two facts — movement and communication — are exactly what network telemetry captures.

This is a **defensive (OSDA) module.** You do not scan networks, brute-force services, or set up C2. You
**generate small, benign, representative network telemetry** — synthetic Zeek-style logs and a tiny benign
PCAP you build locally — then do the network analyst's real job: **read `conn`/`dns`/`http`/`ssl` records,
make IDS signatures fire, and separate five attacker behaviours from ordinary traffic.** Every address is
a documentation range (RFC 1918 internal, RFC 5737 external) and every domain is `*.example`; nothing here
routes anywhere.

> Scope and honesty. The planted attacker activity in this module is *shaped* like the real thing but is
> entirely synthetic — hand-built log records and a benign PCAP, never a real capture. The behavioural
> detections (beaconing, exfil volume) are the point; where a plain IDS *signature* genuinely cannot see a
> behaviour (e.g. upload volume inside TLS), the text says so and routes you to the NSM log instead. The
> optional Docker path pins Zeek 6.0 LTS and Suricata 7.0 but only ever processes **benign** traffic — the
> attack shapes live in the synthetic logs because shipping attack captures is out of scope.

## Learning objectives

By the end of this module you should be able to:

1. Explain **Network Security Monitoring (NSM)** and the three data types a SOC works with — **full packet
   capture**, **flow/transaction logs** (Zeek `conn`/`dns`/`http`/`ssl`), and **alerts** (Suricata/IDS) —
   and state what each sees and what it misses, especially once traffic is TLS-encrypted.
2. Read Zeek logs fluently: the connection 4-tuple, Zeek **`conn_state`** values (`S0`, `REJ`, `RSTO`,
   `SF`, …), `orig_bytes`/`resp_bytes` direction, and how to pivot between `conn`, `dns`, `http` and `ssl`
   on the shared `uid`.
3. Distinguish **signature detection** (IDS content/flow rules, known indicators) from **anomaly/behavioural
   detection** (volume, timing, cardinality) and choose the right one per threat.
4. Detect the five canonical network behaviours from telemetry: **network/port scanning** (fan-out of
   mostly-unanswered connections), **service brute force** (connection flood to 22/3389/…), **C2 beaconing**
   (low-jitter periodic callbacks), **data exfiltration** (outbound byte volume), and **DNS tunneling**
   (long, high-entropy labels at high query volume) — and name the one field that proves each.
5. Write and fire **Suricata** rules (flow, `threshold`, `dns.query`, `tls.sni`) and matching Zeek/analytics
   logic, triage each hit to a verdict, and state its realistic false positives.
6. Map the module to **MITRE ATT&CK T1046** (Network Service Discovery), **T1071** (Application Layer
   Protocol, incl. .001 Web and .004 DNS), and **T1572** (Protocol Tunneling), and give the mitigations:
   egress control, NSM coverage, and DNS monitoring.

## Background

### From the host to the wire

Everything in Modules 02-08 was visible because you had an agent *on the box*: Sysmon, Security 4688, auth
logs, web-server logs. Network detection assumes the opposite — you may have **no endpoint telemetry at
all** (an unmanaged device, an IoT sensor, a printer), but you can still see every packet it sends. The
trade is stark and worth stating plainly:

```
   ENDPOINT view (Mod 02-08)              NETWORK view (this module)
   ───────────────────────────           ───────────────────────────
   sees: processes, files, registry      sees: who talked to whom, when,
         command lines, API calls               how much, over what protocol
   blind to: a device with no agent       blind to: payload inside TLS,
                                                    intent, local-only actions
   best for: WHAT ran on a host           best for: MOVEMENT + COMMUNICATION
```

The analyst's instinct for the rest of the course: **the host tells you *what*; the network tells you
*where it went and who it called*.** The strongest investigations fuse both (e.g. a Module 04 `WINWORD →
powershell` chain *plus* the beacon that PowerShell opened — this module's job is the second half).

### Network Security Monitoring and its three data types

NSM is the practice of collecting and analysing network traffic to find intrusions. A SOC consumes it in
three layers, cheapest-to-keep first:

| Data type | Example | Strength | Cost / limit |
|-----------|---------|----------|--------------|
| **Transaction / flow logs** | Zeek `conn.log`, `dns.log`, `http.log`, `ssl.log`; NetFlow | compact, searchable at scale, weeks of retention | summaries, not payload |
| **Alerts** | Suricata / Snort IDS events (`eve.json`) | immediate, analyst-readable, maps to known threats | only fires on what a rule describes |
| **Full packet capture (PCAP)** | `tcpdump`, Arkime | ground truth, replayable | huge; hours of retention at most |

**Zeek** (formerly Bro) is the backbone here: it watches traffic and writes one structured record per
*connection* and per *protocol transaction*, not per packet. **Suricata** is the IDS: it matches rules
against traffic and emits alerts. You will usually triage an **alert** (Suricata), then pivot into the
**logs** (Zeek) to build the story, and only drop to **PCAP** when you must see the bytes.

### Reading a Zeek connection record

Everything in `conn.log` hangs off a 4-tuple and a `uid`. The `uid` is the join key: the same connection's
DNS, HTTP and TLS appear in the other logs under the *same* `uid`.

| Field | Meaning | Why the analyst cares |
|-------|---------|------------------------|
| `id.orig_h` / `id.orig_p` | source (originator) IP / port | who started it |
| `id.resp_h` / `id.resp_p` | destination (responder) IP / port | what they contacted |
| `proto`, `service` | tcp/udp + app guess (`ssl`, `dns`, `ssh`, `http`) | protocol-aware pivot |
| `duration` | seconds the connection lived | beacons are short+regular; exfil is long |
| `orig_bytes` / `resp_bytes` | bytes **sent** / **received** by originator | direction is everything for exfil |
| `conn_state` | TCP state summary | the single best scan/brute-force signal |
| `uid` | unique connection id | **the join key across all Zeek logs** |

`conn_state` deserves memorising — it compresses the whole TCP story into a token:

```
 SF    normal establish + close (both sides talked)      → usually benign
 S0    SYN sent, NO reply                                → port closed/filtered OR scan
 REJ   connection refused (RST to the SYN)               → port closed; sweep hitting it
 RSTO  originator reset the connection                   → aborted / probe
 RSTR  responder reset                                   → service dropped it
 SH    originator SYN then FIN, no SYN-ACK               → stealthy probe
```

A host whose `conn.log` is *mostly* `SF` is a normal client. A host whose records are *mostly* `S0`/`REJ`
across many destinations is sweeping the network. That one observation is Detection D1.

### Signature vs. anomaly detection

Two philosophies run through all network detection, and knowing which to reach for is half the skill:

- **Signature / known-indicator detection.** "Alert when traffic *matches this description*" — a byte
  pattern, a JA3 hash, a known-bad domain, a specific flag combination. This is what a Suricata **content
  rule** does. Fast, precise, analyst-readable, and **blind to anything not yet written down**. Great for
  known malware families, exploit payloads, specific C2 SNIs.
- **Anomaly / behavioural detection.** "Alert when the *shape* of traffic is wrong" — too many
  destinations, too-regular timing, too many bytes outbound, label entropy too high. This catches
  **novel** activity but needs a baseline and tuning, and produces more false positives. Beaconing and
  exfil volume are behavioural by nature; a signature cannot describe "called home every 60 seconds."

Suricata does both (content rules **and** `threshold`/stateful rules); Zeek + a little analytics (this
module's `hunt.py`) is where pure behaviour lives. The five techniques below each lean one way or the other.

### The five behaviours and the field that betrays each

```
 1) SCAN        one src → MANY dsts/ports, mostly S0/REJ      field: conn_state + dst/port cardinality
 2) BRUTE FORCE one src → one service port, MANY fast conns   field: count to (src,dst,22) per minute
 3) C2 BEACON   one src → one external dst, PERIODIC          field: inter-arrival regularity (low jitter)
 4) EXFIL       one src → external dst, HUGE orig_bytes       field: orig_bytes (outbound direction!)
 5) DNS TUNNEL  one src → resolver, LONG high-entropy labels  field: query label length/entropy + volume
```

Hold these. The payload and the tool change; the *shape on the wire* does not.

## Technique walkthroughs

Each walkthrough names the **benign generator** (what `scripts/generate_logs.py` plants, harmlessly) and
the **telemetry to read**. The synthetic dataset puts one behaviour on one host so each maps cleanly:
`10.0.0.50` scans, `.55` brute-forces, `.60` beacons, `.65` exfils, `.70` tunnels DNS.

### 1. Network / port scanning (T1046)

**What a real one does.** Before attacking, an adversary maps the network: which hosts are up, which ports
are open. A sweep fires many SYNs across many addresses and ports; closed ports answer `REJ`/`RST`,
filtered ports stay silent (`S0`), open ports complete (`SF`). The tell is **fan-out with a high
no-answer ratio**.

**Telemetry (Zeek `conn.log`).** One `id.orig_h` with dozens of distinct `id.resp_h` and/or `id.resp_p`,
short `duration`, near-zero bytes, and `conn_state` overwhelmingly in `{S0, REJ, RSTO}`. In the sample
set, `10.0.0.50` touches 30 internal hosts across 7 ports with ~98% unanswered:

```jsonc
// conn.log — a scan probe (the shape, repeated hundreds of times)
{ "id.orig_h":"10.0.0.50","id.resp_h":"10.0.0.25","id.resp_p":3389,
  "proto":"tcp","service":"-","duration":0.0,"orig_bytes":0,"resp_bytes":0,
  "conn_state":"S0" }
```

**Detection.** Group `conn` by `id.orig_h`; count distinct `id.resp_h`, distinct `id.resp_p`, and the
failed-state ratio. A normal client talks to a handful of hosts and mostly succeeds (`SF`); a scanner
talks to many and mostly fails. Suricata expresses the same thing with a `flow:to_server; flags:S;
threshold:... count 30, seconds 60` rule (sid `9000001`).

### 2. Service brute force (T1110, seen on the wire)

**What a real one does.** Having found an open service (SSH, RDP, SMB, FTP, VNC), the attacker tries many
credentials. On the network you cannot read the passwords, but you see the **symptom**: a flurry of short
connections to one service port from one source in a short window, most ending without a successful
session.

**Telemetry.** Many `conn.log` rows with the same `(id.orig_h, id.resp_h, id.resp_p=22)`, short `duration`,
repeating within seconds. In the sample, `10.0.0.55` opens 28 SSH sessions to `10.0.0.10:22` at ~1.3s
spacing:

```jsonc
{ "id.orig_h":"10.0.0.55","id.resp_h":"10.0.0.10","id.resp_p":22,
  "service":"ssh","duration":0.4,"orig_bytes":1200,"resp_bytes":1400,
  "conn_state":"RSTO" }   // ×28, seconds apart
```

**Detection.** Count connections per `(src, dst, service-port)` per minute; alert over a threshold (12 in
the lab). Suricata: `alert tcp ... 22 ... threshold:type threshold, track by_src, count 12, seconds 60`
(sid `9000002`). The distinguishing feature from scanning: brute force is **one** destination/port with
**high volume**; scanning is **many** destinations with **low volume each**.

### 3. C2 beaconing (T1071 / T1071.001)

**What a real one does.** Implants "phone home" on a schedule to fetch tasking — every 30s, 60s, 5min —
often over HTTPS to blend in. The payload is encrypted and the domain may look benign, so the **content**
is invisible; what is *not* invisible is the **rhythm**: connections at a near-constant interval, each
carrying a small, similar amount of data.

**Telemetry.** Many `ssl.log`/`conn.log` rows for the same `(src, dst, 443)` at regular spacing, with
tightly clustered `orig_bytes`/`resp_bytes` and a repeating JA3 hash. In the sample, `10.0.0.60` calls
`203.0.113.45:443` 24 times at ~60s with trivial jitter:

```jsonc
// ssl.log — the same SNI + JA3 every ~60s
{ "id.orig_h":"10.0.0.60","id.resp_h":"203.0.113.45","id.resp_p":443,
  "server_name":"sync.cdn-telemetry.example","version":"TLSv12",
  "ja3":"51c64c77e60f3980eea90869b68c58a8","established":"T" }
```

**Detection (behavioural — not a plain signature).** For each `(src, dst, port)`, sort by time, compute
inter-arrival deltas, and flag a **low coefficient of variation** (std-dev ÷ mean of the deltas). The lab
rule fires at CV ≤ 0.15; the beacon scores ~0.03 (clockwork). A naïve Suricata content rule can only catch
a *known* indicator (the SNI, JA3) — sid `9000003` does exactly that and the rule comment admits it is a
stopgap; the durable detection is the timing analytic in Zeek/`hunt.py`. Consistent byte counts and a rare
JA3 corroborate.

### 4. Data exfiltration (T1041)

**What a real one does.** Stage, then ship the loot out — often over HTTPS/TLS to a cloud-storage-looking
host, or dribbled out to stay under alarms. The payload is encrypted, so you detect **volume and
direction**, not content: an internal host that normally *downloads* suddenly **uploads** hundreds of MB.

**Telemetry.** `conn.log` where `orig_bytes` (bytes the *originator sent*) is huge toward an **external**
responder. In the sample, `10.0.0.65` pushes 512 MB in one TLS session to `198.51.100.20:443`, plus a
96 MB follow-on (608 MB aggregate):

```jsonc
{ "id.orig_h":"10.0.0.65","id.resp_h":"198.51.100.20","id.resp_p":443,
  "service":"ssl","duration":842.0,"orig_bytes":512000000,"resp_bytes":180000,
  "conn_state":"SF" }
```

**Detection.** Alert on `orig_bytes` over a threshold to any external host, and also **aggregate** per
`(src, external-dst)` to catch slow drip. Direction matters: `orig_bytes ≫ resp_bytes` outbound is the
exfil shape; the reverse is a normal download. A signature cannot see upload volume inside TLS — this is a
NSM/flow detection by necessity (the Suricata rule `9000004` only catches a large *cleartext* HTTP POST).

### 5. DNS tunneling (T1071.004 / T1572)

**What a real one does.** DNS is almost always allowed out, so it makes a covert channel: data is encoded
into the **labels** of queries (`<base32-data>.tunnel.attacker.example`) and smuggled through the
resolver; answers (often `TXT`) carry data back. The tells are **abnormal query structure** (long, random
subdomains) and **abnormal volume** to one parent domain.

**Telemetry.** Many `dns.log` rows from one `id.orig_h` to one parent domain, with long high-entropy first
labels and often `qtype_name="TXT"`. In the sample, `10.0.0.70` sends 26 TXT queries to `*.exfil-c2.example`,
avg label 26 chars:

```jsonc
{ "id.orig_h":"10.0.0.70","query":"mfzxk3tdn5sgk3tpobyhgorpf5.00.t.exfil-c2.example",
  "qtype_name":"TXT","rcode_name":"NOERROR" }   // ×26, long random labels
```

**Detection.** Per `(src, parent-domain)`: count queries, average first-label length, average Shannon
**entropy**, and TXT ratio. Alert when label length/entropy and volume are high together — one long TXT
lookup is a benign SPF check; dozens of long random ones to a single domain are a tunnel. Suricata can key
on `dns.query; dsize:>80` with a `threshold` (sid `9000005`), or a known-bad parent domain (`9000006`).

## Tools reference

These are **reading / detection** tools — NSM tools, not attack tools.

| Tool | Role | Key flags / fields | One-line example |
|------|------|--------------------|------------------|
| **Zeek** 6.0 LTS | turns traffic into `conn`/`dns`/`http`/`ssl` logs | `-r <pcap>`, `-C`, `LogAscii::use_json=T` | `zeek -C -r cap.pcap LogAscii::use_json=T` |
| **Suricata** 7.0 | IDS alerts (`eve.json`) | `-r <pcap>`, `-S <rules>`, `-l <logdir>` | `suricata -r cap.pcap -S local.rules -l ./out` |
| **tcpdump** | capture / slice PCAP | `-r`, `-w`, `host`, `port`, BPF | `tcpdump -nr cap.pcap 'port 53'` |
| **jq** | query Zeek/EVE JSON | filters, `select()`, `group_by` | `jq -c 'select(.conn_state=="S0")' conn.log` |
| **zeek-cut** | columns from TSV logs | field names | `cat conn.log \| zeek-cut id.orig_h conn_state` |
| **ja3** | TLS client fingerprint | JA3/JA3S hash in `ssl.log` | pivot a beacon's JA3 across hosts |
| Course scripts | generate / detect | see `lab/` | `python3 -I scripts/hunt.py --logdir ../logs` |

## Common pitfalls

- **Reading byte direction backwards.** `orig_bytes` is what the *originator sent*. A big `resp_bytes` is a
  download (usually fine); a big `orig_bytes` outbound is exfil. Confusing the two inverts your verdict.
- **Trusting `service`/port for identity.** `service` is Zeek's guess; attackers tunnel HTTP over 443 or C2
  over 53. Confirm with the protocol log (`ssl.log`, `dns.log`), not the port number.
- **Calling every TXT query a tunnel.** SPF/DKIM/DMARC are legitimate long TXT records. The signal is
  *volume + entropy + one parent domain from one host*, not the record type alone.
- **Alerting on `-enc`-style indicators you can't see.** Inside TLS you have **no payload** — do not write a
  detection that needs cleartext you'll never get. Pick a field you actually have (bytes, timing, SNI/JA3).
- **One sample is not a beacon.** Beaconing is a property of a *series*. You need enough callbacks to
  measure interval regularity; two connections tell you nothing about rhythm.
- **Scanning vs. brute force confusion.** Both are "lots of connections." Scanning = many destinations, low
  volume each, mostly unanswered. Brute force = one destination/port, high volume. Count cardinality to tell
  them apart.
- **PCAP retention tunnel-vision.** Full packets roll over in hours. If you wait to investigate, the PCAP is
  gone but the Zeek log remains — triage from flow logs first, pull PCAP while it still exists.

## Detection and mitigation

### Signature vs. anomaly, mapped to the five behaviours

Choose the mechanism the behaviour actually exposes:

```
 Behaviour       Best mechanism            Why
 ──────────────  ────────────────────────  ─────────────────────────────────────────
 Scan (T1046)    threshold/stateful IDS     fan-out is countable; Suricata threshold
 Brute force     threshold IDS              connection count per service/minute
 C2 beacon       ANOMALY (timing analytic)  no payload in TLS; rhythm is the only tell
 Exfil           ANOMALY (volume/flow)      upload bytes in TLS invisible to signatures
 DNS tunnel      hybrid (sig dsize + anomaly)long-label signature + volume/entropy baseline
```

The Suricata rules in `lab/suricata/local.rules` (sids `9000001`-`9000006`) show the signature/threshold
half; `lab/scripts/hunt.py` shows the behavioural half. Real SOCs run both: IDS for the known and the
countable, Zeek+analytics (or an ML/UEBA layer) for the shapes a rule cannot name.

### Beacon detection, in practice

Collect all connections per `(src, dst, dst_port)`, order by time, and measure the **inter-arrival
distribution**. Low variance (coefficient of variation, or a tight histogram/FFT peak) = periodicity =
beacon candidate. Corroborate with: consistent small `orig_bytes` per callback, a long-lived series, a
**rare JA3** client fingerprint shared only by suspicious hosts, and a destination with no business
reason. Beware legitimate beacons — software update checks, NTP, telemetry — which is why you *baseline*
known-good periodic destinations and alert on the *new* ones. Jitter (randomised intervals) is the
attacker's counter; widen the CV threshold and lean harder on JA3 + destination reputation when you see it.

### DNS monitoring

DNS is both the most-abused and most-monitorable covert channel. Operationally:

- **Log all DNS** at the resolver (Zeek `dns.log`, or the resolver's own query log). An endpoint that
  queries a domain *never resolved by the enterprise before*, at high volume, is the tell.
- **Score queries** on label length, Shannon entropy, query rate per host per domain, NXDOMAIN ratio
  (DGA), and `TXT`/`NULL`/`CNAME` abuse. Alert when several score high together.
- **Force internal clients through the enterprise resolver** and block direct outbound 53/853/DoH to the
  internet; a host talking DNS to anything but your resolver is itself an alert.
- **Baseline** the handful of legitimate high-volume TXT users (mail auth, some CDNs) so they do not drown
  the signal.

### Mitigations (defence that also generates telemetry)

- **Egress filtering / default-deny outbound.** Most C2 and exfil assume the host can reach arbitrary
  internet hosts/ports. Allow only what the business needs; every denied egress attempt is high-value
  telemetry.
- **Segment and restrict east-west.** Internal scanning and brute force need broad reachability; network
  segmentation plus host firewalls shrink the blast radius and make a sweep stand out instantly.
- **TLS inspection where policy allows**, or lean on **JA3/JA3S + SNI + certificate** metadata where it does
  not — you can detect a great deal without decrypting.
- **Rate-limit and alert on auth services** (SSH/RDP/SMB) exposed internally; move them behind a bastion.
- **Ensure NSM coverage**: Zeek + Suricata at choke points (internet egress, inter-segment, DNS), with
  enough retention on flow logs even if PCAP is short.

### MITRE ATT&CK mapping

- **T1046 Network Service Discovery** — the scan (D1).
- **T1110 Brute Force** — the service brute force (D2), observed as a connection flood.
- **T1071 Application Layer Protocol** — C2 over a common protocol; **.001 Web Protocols** (D3 HTTPS
  beacon), **.004 DNS** (D5 DNS tunnel).
- **T1041 Exfiltration Over C2 Channel** — bulk outbound (D4).
- **T1572 Protocol Tunneling** — tunnelling a channel (DNS/other) to carry C2 or data (D5).

## Key takeaways

- The network view trades payload for reach: you lose *intent* but you see **every device's movement and
  communication**, including hosts with no endpoint agent. Fuse it with the host view from Modules 02-08.
- Learn Zeek's `conn_state` and byte-direction cold: `S0`/`REJ` fan-out = scan; one-port flood = brute
  force; big `orig_bytes` outbound = exfil. The 4-tuple + `uid` stitch every log together.
- **Signature** detection catches the known and the countable (scan/brute-force thresholds, bad SNI/domain);
  **anomaly** detection catches the shapes a rule can't name (beacon rhythm, exfil volume, label entropy).
  You need both.
- Inside TLS you have no payload — detect on **metadata**: bytes, timing, JA3, SNI, certificate.
- DNS is the covert channel to watch hardest: log it all, score label length/entropy/volume, and force
  clients through the enterprise resolver.

## Further reading

- MITRE ATT&CK: [T1046](https://attack.mitre.org/techniques/T1046/),
  [T1071](https://attack.mitre.org/techniques/T1071/),
  [T1071/004](https://attack.mitre.org/techniques/T1071/004/),
  [T1041](https://attack.mitre.org/techniques/T1041/),
  [T1572](https://attack.mitre.org/techniques/T1572/).
- Zeek documentation: *Logging Framework*, `conn.log` and `conn_state` reference, `dns`/`http`/`ssl` logs,
  JSON logging.
- Suricata documentation: *Rules* (flow, `threshold`, `detect` keywords, `dns.query`, `tls.sni`) and
  *EVE JSON output*.
- RFC 5737 (IPv4 documentation ranges), RFC 1918 (private ranges), RFC 6761 (special-use domain names).
- Salesforce **JA3/JA3S** TLS fingerprinting (public specification); community DNS-tunneling detection
  write-ups (label entropy / volume heuristics).
- Applied NSM literature: the Zeek & Suricata ecosystem documentation and the SANS reading room's network
  detection papers (public).
