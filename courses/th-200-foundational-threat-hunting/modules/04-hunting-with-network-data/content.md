# Hunting with Network Data

Course: TH-200, Module 04 · Level 200 (OSTH) · Builds on Module 01 (the hunt loop, hypothesis-driven
hunting), Module 02 (the ransomware/APT actor landscape and their TTPs), and Module 03 (consuming TLP-marked
intelligence and writing it up). Those modules gave you the *method* and the *intel*; this module gives you
the first large **data source** to hunt in — the network — and the analytic techniques that turn a
hypothesis into a finding on the wire.

This is a **defensive, threat-hunting module.** You do not scan, brute-force, or run C2. You **generate
small, benign, representative network telemetry** — synthetic Zeek-style `conn`/`dns`/`http`/`ssl`/`x509`
logs that contain one intrusion's footprint buried in a day of ordinary traffic — then do the hunter's
actual job: **form a hypothesis, choose the right analytic, test it against the data, reject the benign
look-alikes, and document the finding with evidence and an ATT&CK mapping.** Every address is a
documentation range (RFC 1918 internal, RFC 5737 external) and every domain is `*.example`; nothing routes
anywhere.

> Scope and honesty. The planted activity is *shaped* like the real thing but is entirely synthetic —
> hand-built log records and a tiny benign PCAP you generate, never a real capture. Three honest limits run
> through the whole module and are called out where they bite: (1) **payload inside TLS is invisible** — you
> hunt on metadata (bytes, timing, SNI, JA3, certificates), not content; (2) **you only see what your
> sensor sees** — a single egress tap misses east-west lateral movement, so sensor placement is itself a
> hunting prerequisite; (3) **JA3 and similar fingerprints are fragile** — TLS 1.3, GREASE, ECH and modern
> client randomisation weaken them, so they corroborate, they do not prove. The optional Docker path pins
> **Zeek 6.0 LTS** and **Suricata 7.0** but only ever processes the *benign* PCAP.

## Learning objectives

By the end of this module you should be able to:

1. State the three network data types a hunter works with — **full packet capture (PCAP)**, **flow /
   transaction logs** (Zeek `conn`/`dns`/`http`/`ssl`/`x509`, NetFlow), and **IDS alerts** (Suricata) — and
   what each sees, costs, and misses, especially after traffic is encrypted.
2. Turn a hunting **hypothesis** (intel-, awareness-, or expertise-driven) into a concrete, testable
   question against network telemetry, and run the hunt loop end to end: hypothesis → data → analytic →
   finding → new hypothesis / durable detection.
3. Apply the core network-hunting **analytics**: periodicity/jitter analysis for **beaconing**; label
   length, entropy, volume and NXDOMAIN rate for **DNS anomalies**; direction-aware volume for
   **exfiltration**; **long-tail / least-frequency** analysis for rare external destinations; baseline
   deviation for **lateral movement**; and **stack-counting** JA3 and certificate attributes for suspicious
   TLS.
4. Distinguish malicious activity from benign look-alikes that share its shape — a legitimate periodic agent
   beacon, an approved bulk backup, high-volume benign DNS — using corroboration across several weak signals
   rather than any single field.
5. Read Zeek logs fluently (the 4-tuple, `uid` as the join key, `conn_state`, `orig_bytes` direction,
   `ssl`→`x509` via `cert_chain_fuids`) and pivot between them to build an intrusion story.
6. Convert a hunt finding into **durable network detections** (Suricata signatures, Zeek/SIEM analytics)
   and controls (egress filtering, DNS monitoring, segmentation, NSM coverage), and map the whole campaign
   to MITRE ATT&CK (T1071/.001/.004, T1572, T1041, T1021, T1046).

## Background

### Where this module sits

Module 01 taught the **hunt loop** and that good hunting is *hypothesis-driven*, not alert-driven: you do
not wait for a tool to light up, you form a testable idea about how an adversary might be operating and go
looking. Module 02 catalogued the adversaries — ransomware affiliates and APTs — and their network habits:
HTTPS C2 that blends with CDNs, DNS as a covert channel, hands-on-keyboard lateral movement, staged bulk
exfiltration before encryption. Module 03 taught you to receive **TLP-marked** intelligence and write
findings up. This module is where those meet a real data source. A hunt here starts from a sentence like:

> *"Intel (TLP:AMBER) says an affiliate is beaconing over HTTPS to CDN-looking domains with self-signed
> certs and tunnelling data out over DNS. If they are in our environment, I expect to see a host making
> regular small callbacks to a rare external destination, and a host sending long, high-entropy DNS queries
> to a single parent domain."*

Everything after is turning that sentence into counts, intervals and entropies over Zeek logs.

### The hunt loop, applied to the wire

```
  ┌─────────────────────────────────────────────────────────────────┐
  │  1 HYPOTHESIS   "an implant is beaconing to a rare external host" │
  │       │          (intel-driven | awareness-driven | expertise)    │
  │       ▼                                                            │
  │  2 DATA         scope the sources: conn/ssl/dns/x509; time window; │
  │       │          sensor placement (egress? inter-VLAN? DNS?)       │
  │       ▼                                                            │
  │  3 ANALYTIC     the RIGHT technique for the shape:                 │
  │       │          beacon->periodicity  exfil->volume  rare->long-tail│
  │       ▼                                                            │
  │  4 FINDING      candidates + evidence; REJECT benign look-alikes   │
  │       │          by corroboration (rare dst + rare JA3 + bad cert) │
  │       ▼                                                            │
  │  5 OUTPUT       (a) report (TLP, Module 03)   (b) DURABLE detection│
  │                 (c) a NEW hypothesis to pivot into                 │
  └─────────────────────────────────────────────────────────────────┘
```

Two published frameworks name these same steps and are worth knowing: **TaHiTI** (Targeted Hunting
integrating Threat Intelligence — initiate / hunt / finalise) and **PEAK** (Prepare, Execute, Act with
Knowledge). Both insist on the step beginners skip: step 5(b), *feeding the finding back as a durable
detection* so the hunt does not have to be re-run by hand forever.

### Three network data types

A hunter consumes network telemetry in three layers, cheapest-to-retain first:

| Data type | Example | Strength | Cost / limit |
|-----------|---------|----------|--------------|
| **Flow / transaction logs** | Zeek `conn`/`dns`/`http`/`ssl`/`x509`; NetFlow/IPFIX | compact, searchable at scale, **weeks** of retention | summaries, not payload |
| **IDS alerts** | Suricata / Snort `eve.json` | immediate, maps to known indicators | only fires on what a rule already describes |
| **Full packet capture** | `tcpdump`, Arkime | ground truth, replayable bytes | huge; **hours** of retention at most |

**Zeek** is the hunter's backbone: it watches traffic and writes one structured record per *connection* and
per *protocol transaction*, not per packet. **NetFlow** is even lighter — 5-tuple + byte/packet counts, no
payload and *no SNI, no DNS query strings, no JA3* — so it is great for volume and long-tail analysis but
blind to the content-ish hunts. **Suricata** is the IDS: it matches rules and emits alerts. The hunter's
rhythm is the inverse of a SOC analyst's: a SOC usually starts from an **alert** and pivots into logs; a
hunter usually starts from a **hypothesis**, lives in the **flow logs**, and only drops to **PCAP** when the
bytes are the only thing that will settle a question (and only if retention still has them).

### Reading a Zeek record, and the join key

Everything in `conn.log` hangs off a 4-tuple and a `uid`. The `uid` is the join key: the same connection's
DNS, HTTP, TLS and certificate records appear in the other logs under the *same* `uid` (and `ssl.log` points
at `x509.log` through `cert_chain_fuids`).

| Field | Meaning | Why the hunter cares |
|-------|---------|----------------------|
| `id.orig_h` / `id.orig_p` | source (originator) IP / port | who started it |
| `id.resp_h` / `id.resp_p` | destination (responder) IP / port | what they contacted |
| `proto`, `service` | tcp/udp + app guess (`ssl`,`dns`,`ssh`,`smb`,`http`) | protocol-aware pivot |
| `duration` | seconds the connection lived | beacons are short+regular; exfil is long |
| `orig_bytes` / `resp_bytes` | bytes **sent** / **received** by the originator | **direction is everything** for exfil |
| `conn_state` | TCP state summary (`SF`,`S0`,`REJ`,`RSTO`…) | established vs. refused/scanned |
| `uid` | unique connection id | **the join key across all Zeek logs** |

`ssl.log` adds `server_name` (SNI), `version`, `ja3`/`ja3s`, `validation_status`, and `cert_chain_fuids`;
`x509.log` adds the certificate `subject`, `issuer`, `not_valid_before/after` and `san.dns`. Those are the
fields the encrypted-traffic hunts live on, because the payload itself is gone.

### Hypotheses, and the shape of the evidence

A hunting hypothesis comes from one of three places (Module 01): **intelligence** (a TLP report names a
TTP), **situational awareness** (you know your environment and something is off — a finance workstation
talking SMB to a domain controller), or **domain expertise** (you know how C2 behaves regardless of any
specific report). Whatever its source, a *good* hypothesis names the data and the measurement that would
confirm or refute it. The six network behaviours in this module each reduce to one shape and one
measurement:

```
  BEHAVIOUR            SHAPE ON THE WIRE                       MEASUREMENT (the tell)
  ───────────────────  ──────────────────────────────────────  ───────────────────────────────
  C2 beaconing         one src -> one ext dst, PERIODIC         inter-arrival regularity (low CV)
  DNS anomaly/tunnel   one src -> resolver, long/odd queries    label length + entropy + volume + NXDOMAIN
  Data exfiltration    one src -> ext dst, HUGE outbound        orig_bytes (direction!) to a RARE dst
  Rare destination     almost nobody talks to this host         least-frequency / long-tail count
  Lateral movement     NEW internal->internal pair on 445/3389  baseline deviation (east-west)
  Suspicious TLS       odd client or odd certificate            rare JA3 (stack) + self-signed/short cert
```

The single most important idea in the module: **the payload and the tool change; the shape on the wire does
not.** And its corollary, which separates a hunter from a signature: **no single shape is proof.** A
legitimate EDR agent beacons more regularly than most malware. A nightly backup uploads more than most
exfil. High-volume DNS is usually a chatty CDN client. You confirm by **corroboration** — several weak
signals pointing at the same host — not by one field crossing one threshold.

## Technique walkthroughs

Each walkthrough states the **hypothesis**, the **analytic**, the **telemetry** to read, and — crucially —
the **benign look-alike** you must reject. The lab's `scripts/hunt.py` implements each analytic so you can
check your hand-work; the point is that you can reconstruct every finding yourself from the raw logs.

### 1. C2 beaconing — periodicity and jitter (T1071.001)

**Hypothesis.** *An implant on an internal host is calling home on a schedule over HTTPS.* The payload is
encrypted, the domain may look like a CDN — so the content is invisible, but the **rhythm** is not.

**Analytic — inter-arrival regularity.** For each `(src, dst, dst_port)`, sort connections by time, compute
the deltas between consecutive callbacks, and measure how *regular* they are. The standard metric is the
**coefficient of variation** (CV = standard deviation ÷ mean of the deltas). Clockwork beacons score near
zero; human/organic traffic scores high. Attackers fight this with **jitter** (randomising the interval by
±X%), which raises the CV — so you widen the threshold and lean harder on corroboration.

**Telemetry (`conn.log` + `ssl.log`).** Many rows for one `(src, dst, 443)` at near-constant spacing, with
tightly clustered small `orig_bytes` and a repeating JA3:

```jsonc
// ssl.log — the same SNI + rare JA3 every ~300s (±10% jitter)
{ "id.orig_h":"10.10.20.52","id.resp_h":"192.0.2.77","id.resp_p":443,
  "server_name":"telemetry.cdn-content.example","version":"TLSv12",
  "ja3":"e7d705a3286e19ea42f587b344ee6865",
  "validation_status":"self-signed certificate" }
```

**The benign look-alike you MUST reject.** In the lab data, *every* workstation beacons to
`203.0.113.15:443` every 600 seconds with **CV = 0.000** — perfectly periodic, *more* regular than the
malicious beacon (CV ≈ 0.10). That is a legitimate EDR telemetry agent. Periodicity alone would flag it
first. You reject it because it fails corroboration: the destination is **common** (all seven hosts use it,
so it is not long-tail), the JA3 is a **common** managed-agent fingerprint, and the certificate is a
**valid public-CA** cert whose SAN matches the SNI. The malicious beacon to `192.0.2.77` is the only series
that is periodic **and** to a rare destination **and** on a rare JA3 **and** behind a self-signed cert.
*That* is the finding. (Honesty: a pure content signature is the wrong tool here — there is nothing to match
inside TLS. Timing + corroboration is the right one.)

### 2. DNS anomalies — entropy, volume, and NXDOMAIN (T1071.004 / T1572)

**Hypothesis.** *A host is using DNS as a covert channel (tunnelling data out, or a DGA finding its C2).*
DNS is almost always allowed egress, so it is the covert channel to watch hardest.

**Analytic — structure + volume + failure rate.** Three signals, strongest when they fire together:

- **Label length & entropy.** Tunnelled data is encoded into subdomain labels, making them *long* and
  *high-entropy* (random-looking). Compute the average length and the **Shannon entropy** of the first label
  per `(src, parent-domain)`. Human-meaningful hostnames are short and low-entropy; `mfzxk3tdn5sgk3tpobyhgorpf5a2`
  is neither.
- **Volume to one parent.** Dozens of queries from one host to one parent domain in a short window.
- **NXDOMAIN rate.** A burst of queries that *fail to resolve* from one host is the classic **DGA**
  footprint (the malware is cycling through generated domains until one is registered). Rate, not any single
  NXDOMAIN, is the tell.

**Telemetry (`dns.log`).**

```jsonc
{ "id.orig_h":"10.10.20.52","query":"mfzxk3tdn5sgk3tpobyhgorpf5a2.00.sync.updates-cache.example",
  "qtype_name":"TXT","rcode_name":"NOERROR" }   // ×28, long high-entropy labels, one parent
{ "id.orig_h":"10.10.20.52","query":"q7f3k9zx.example","qtype_name":"A","rcode_name":"NXDOMAIN" } // ×18 burst
```

**The benign look-alikes you MUST reject.** The same log contains (a) a chatty client resolving
`img00.cdn.vendor.example … img07...` **40 times** — *high volume* but *short, low-entropy* labels, `A`
records, so not a tunnel; and (b) legitimate `TXT` lookups for `corp.example` returning `v=spf1 …` — the
record *type* alone (`TXT`) is not the signal. The tunnel is volume **and** entropy **and** one parent from
one host, together.

### 3. Data exfiltration — direction and volume to a rare host (T1041)

**Hypothesis.** *A host that normally downloads has started uploading in bulk to the outside* — the
stage-and-ship before ransomware or the quiet drip of an APT.

**Analytic — direction-aware volume, then rarity.** `orig_bytes` is what the *originator sent*. A big
`resp_bytes` is a download (usually fine); a big **`orig_bytes` outbound** is an upload. Aggregate
`orig_bytes` per `(src, external-dst)` and rank. Then — the hunter's extra step over a naïve threshold —
**cross-check the destination against long-tail rarity and reputation.**

**Telemetry (`conn.log`).**

```jsonc
{ "id.orig_h":"10.10.30.20","id.resp_h":"198.51.100.50","id.resp_p":443,"service":"ssl",
  "duration":1480.0,"orig_bytes":1280000000,"resp_bytes":220000,"conn_state":"SF" }
```

**The benign look-alike you MUST reject.** The same file server also pushes **900 MB** nightly to
`203.0.113.60` (`backup.corp-approved.example`). By volume alone it looks worse than many real exfils. You
reject it because the destination is a **known, approved** backup target with a valid CA cert, while
`198.51.100.50` is a **rare, one-off** destination (one host, one day) reached with the same odd JA3 as the
stager. Direction finds the candidates; **rarity + reputation** picks the malicious one. (Honesty: upload
*volume inside TLS* is invisible to a content IDS — this is necessarily a flow/NetFlow detection.)

### 4. Rare external destinations — long-tail / least-frequency analysis (T1071 / T1041)

**Hypothesis.** *Attacker infrastructure is, by definition, something almost nobody in the org talks to.*
Rather than hunt a specific behaviour, hunt **rarity itself**.

**Analytic — least-frequency of occurrence (LFO), a.k.a. long-tail / stack-counting.** Count the distinct
internal sources (or total connections) per external destination and **sort ascending**. Business-as-usual
destinations sit at the head of the distribution (many sources, high counts). Attacker C2 and exfil sit in
the **long tail** — one or two hosts, often one connection. In the lab, the tail contains exactly the
campaign's external infrastructure: `192.0.2.77` (C2), `198.51.100.50` (exfil), `203.0.113.200` (the tool
stager). This single technique surfaces three of the findings at once, which is why "stack it and look at
the bottom" is a hunter's reflex. (The approved backup target also appears rare and is rejected by
reputation — rarity *raises* a destination for review; it does not convict it.)

### 5. Lateral movement over the wire — baseline deviation (T1021)

**Hypothesis.** *Having landed on one host, the adversary is moving to others* — and movement between
internal hosts is something endpoint-only tooling on an unmanaged box might miss but the network cannot.

**Analytic — new internal→internal pairs.** Learn the set of `(src, dst, port)` pairs that normally occur
east-west (SMB/445, RDP/3389, WinRM/5985) over a baseline window, then flag **pairs that appear for the
first time** afterwards — especially a *workstation* initiating admin protocols to *servers*. In the lab, a
finance workstation (`10.10.20.52`) that only ever touched the file-share baseline suddenly opens
`→10.10.10.10:445` (DC), `→10.10.30.20:5985` (WinRM remote exec) and `→10.10.30.20:3389` (RDP). Those three
new pairs are the pivot — and they chain to the exfil in technique 3, which originates from the very server
it pivoted to.

> **Sensor-placement honesty.** You can only see this if a sensor sits *between* the segments. A single
> Internet-egress tap — the most common deployment — sees the beacon and the exfil but is **blind to
> east-west**. Hunting lateral movement is therefore as much an engineering prerequisite (span ports /
> taps at inter-VLAN choke points, or host/flow logs) as an analytic. Say so in the report when your
> visibility is partial.

### 6. Suspicious TLS — JA3 stacking and certificate analysis (T1071)

**Hypothesis.** *The C2 client or its certificate is subtly unlike everything else*, even though the traffic
is encrypted.

**Analytic — stack-count JA3, and inspect the x509.** **JA3** hashes the TLS *client hello* into a
fingerprint of the client software. Stack-count the JA3 values across all `ssl.log` records: common browsers
and agents dominate; a fingerprint used by **one host for one destination** is the odd one out. Then join
`ssl.log → x509.log` on `cert_chain_fuids` and look for **self-signed** certs (issuer == subject),
**short validity** (a 30-day cert on "production" infrastructure), a **hostname CN** (`CN=WIN-7K3D9F2.localdomain`)
on an external IP, or an SNI that is not in the certificate's SAN. In the lab the implant's JA3
(`e7d705…`) is used only by `10.10.20.52` and sits behind a self-signed, 30-day cert whose CN is a Windows
machine name — three independent corroborating signals.

> **JA3 honesty.** JA3 was designed for TLS 1.2. Under TLS 1.3 with **GREASE** and especially **ECH**
> (Encrypted Client Hello), and with modern stacks that randomise extension order, JA3 is noisier and in
> some cases unavailable. Newer fingerprints (JA4/JA4+) improve on it, but the principle is the same and the
> caveat stands: **a fingerprint is corroboration, not proof.** Never convict on JA3 alone.

## Tools reference

These are **reading / hunting** tools, not attack tools.

| Tool | Role | Key flags / fields | One-line example |
|------|------|--------------------|------------------|
| **Zeek** 6.0 LTS | turns traffic into `conn`/`dns`/`http`/`ssl`/`x509` logs | `-r <pcap>`, `-C`, `LogAscii::use_json=T` | `zeek -C -r cap.pcap LogAscii::use_json=T` |
| **Suricata** 7.0 | IDS alerts (`eve.json`); load hunt rules | `-r <pcap>`, `-S <rules>`, `-l <dir>`, `-k none` | `suricata -k none -r cap.pcap -S hunt.rules -l out/` |
| **tcpdump** | capture / slice / confirm a PCAP | `-n`, `-r`, `-w`, BPF (`host`,`port`) | `tcpdump -nr cap.pcap 'port 53'` |
| **zeek-cut** | columns from TSV Zeek logs | field names | `cat conn.log \| zeek-cut id.orig_h id.resp_h conn_state` |
| **jq** | query Zeek/EVE JSON | `select()`, `group_by`, `-c` | `jq -c 'select(.rcode_name=="NXDOMAIN")' dns.log` |
| **RITA / Zeek analytics** | beacon & long-tail scoring over Zeek logs | beacon/DNS modules | the production form of this module's `hunt.py` |
| Course `hunt.py` | the six analytics, by hand | `--only beacon\|dns\|exfil\|rare\|eastwest\|ja3\|x509` | `python3 -I scripts/hunt.py --only rare` |

## Common pitfalls

- **Reading byte direction backwards.** `orig_bytes` is what the *originator sent*. Big `resp_bytes` =
  download (usually fine); big `orig_bytes` outbound = upload = exfil candidate. Confusing them inverts the
  verdict.
- **Convicting on one signal.** Periodicity, volume, a `TXT` record, a rare JA3 — each alone has a loud
  benign cause (EDR agent, backup, SPF, a minority browser). Require **corroboration**. The lab is built so
  that each single-signal hunt also returns a benign look-alike you must reject.
- **Treating NetFlow like Zeek.** NetFlow/IPFIX has **no** SNI, DNS strings, JA3 or payload. It is excellent
  for volume and long-tail, useless for the content-ish hunts. Know which data source your hypothesis needs
  before you start.
- **Forgetting sensor placement.** A finding you cannot make is not a clean environment — it may be a blind
  spot. A single egress tap cannot see lateral movement. State your visibility.
- **Trusting `service`/port for identity.** `service` is Zeek's guess; adversaries tunnel over 443/53.
  Confirm with the protocol log (`ssl`/`dns`), not the port number.
- **One sample is not a beacon.** Beaconing is a property of a *series*. Two connections tell you nothing
  about rhythm; you need enough callbacks to measure interval regularity.
- **Hunting for `-enc` payload you will never have.** Inside TLS there is no content. Build the hunt on a
  field you actually possess — bytes, timing, SNI, JA3, certificate — not on cleartext you will not get.
- **PCAP retention tunnel-vision.** Full packets roll over in hours; flow logs last weeks. Triage from flow
  logs first and pull PCAP *while it still exists*.

## Detection and mitigation

A hunt that ends in a one-off finding has done half its job. The other half (step 5(b) of the loop) is
turning the finding into **durable detection** so it fires automatically next time, and into **controls**
that shrink the attack surface. The honest tension to state up front: a hunt finds a **behaviour**, but a
*signature* can only describe what it can *see*. For the behavioural hunts, the durable detection is an
**analytic**, not a signature.

### From each hunt to a durable detection

| Hunt finding | Durable detection (mechanism) | Honest limit |
|--------------|-------------------------------|--------------|
| Beacon to `192.0.2.77` | **Analytic** (Zeek/RITA/SIEM): score `(src,dst,port)` interval CV nightly; alert on low-CV series to rare dsts. Plus a *pinned* Suricata rule on the rare JA3 and the C2 IP (sids 8100003/8100005). | The signature catches *this* implant only; the analytic generalises but needs a baseline + jitter tuning. |
| DNS tunnel to `*.updates-cache.example` | **Analytic**: per `(src,parent)` label-length/entropy/volume + per-src NXDOMAIN rate. Plus Suricata `dns.query; dsize:>60` + threshold (sid 8100002) and a pin on the parent (8100001). | Entropy is not expressible in a plain signature; `dsize` is a crude proxy. |
| Bulk exfil to `198.51.100.50` | **Flow analytic**: alert on `orig_bytes` to any external, non-allowlisted dst over a threshold; aggregate for slow drip. | TLS upload volume is invisible to a content IDS — must be flow/NetFlow (sid 8100006 only catches cleartext POST). |
| Rare destination | **Scheduled long-tail report**: new external dsts with ≤N sources, enriched with reputation; review queue, not an auto-alert. | High-volume signal; needs enrichment/allowlisting to be workable. |
| Lateral movement | **Analytic**: alert on new workstation→server pairs on 445/3389/5985 vs. a learned east-west baseline. | Requires inter-segment sensor coverage. |
| Suspicious TLS cert | **Signature-ish**: Suricata on self-signed/short-validity to external (sid 8100004); Zeek `x509` validation-status analytic. | Self-signed is common on appliances/dev — allowlist, do not block blind. |

The teaching rules live in `lab/suricata/hunt.rules` (sids `8100001`–`8100006`); each carries a comment
stating whether it is a durable generalisation or a one-campaign pin.

### Controls that also generate telemetry

- **Egress filtering / default-deny outbound.** Most C2 and exfil assume a host can reach arbitrary Internet
  hosts/ports. Allow only what the business needs; every *denied* egress attempt is high-value hunt
  telemetry.
- **Force DNS through the enterprise resolver**; log all queries (Zeek `dns.log`); block direct outbound
  53/853/DoH. A host doing DNS to anything but your resolver is itself a lead. Score label length, entropy,
  query rate and NXDOMAIN ratio continuously.
- **Segment and monitor east-west.** Lateral movement needs broad reachability; segmentation plus
  inter-VLAN NSM shrinks the blast radius and makes a pivot stand out.
- **TLS metadata where you cannot decrypt.** Lean on SNI + JA3/JA4 + certificate attributes; alert on
  self-signed/short-lived certs and SNI/SAN mismatch to external hosts.
- **Ensure NSM coverage and retention.** Zeek + Suricata at egress *and* inter-segment and DNS choke points,
  with weeks of flow-log retention even if PCAP is only hours. You cannot hunt data you never recorded.

### MITRE ATT&CK mapping (the lab campaign)

- **T1071 Application Layer Protocol** — C2 over common protocols; **.001 Web Protocols** (HTTPS beacon),
  **.004 DNS** (DNS tunnel).
- **T1572 Protocol Tunneling** — DNS used to carry a covert channel.
- **T1041 Exfiltration Over C2 Channel** — bulk outbound to the rare external host.
- **T1021 Remote Services** — lateral movement over SMB (.002), RDP (.001), WinRM/WMI.
- **T1046 Network Service Discovery** — the reconnaissance precursor (treated in depth in SOC-style scan
  hunting; here it is context for the lateral movement).

## Key takeaways

- Hunting is **hypothesis-first**: start from intel (Module 03), awareness, or expertise; name the data and
  the measurement that would confirm it; then run the loop to a finding *and* a durable detection.
- The payload and the tool change; the **shape on the wire** does not. Learn the six shapes and the one
  measurement each — CV for beacons, length+entropy+NXDOMAIN for DNS, `orig_bytes` direction for exfil,
  least-frequency for rare dsts, baseline deviation for lateral movement, stack-count + cert attrs for TLS.
- **No single signal convicts.** The lab deliberately plants a benign look-alike for every hunt — a
  perfectly periodic EDR beacon, an approved bulk backup, high-volume benign DNS. You separate them by
  **corroboration**, not by one threshold.
- Inside TLS you have no content; hunt on **metadata** (bytes, timing, SNI, JA3, x509). Be honest about the
  three limits: encrypted payload, sensor placement, and JA3 fragility.
- Close the loop: convert findings into Suricata signatures *and* Zeek/SIEM analytics, and into controls
  (egress, DNS monitoring, segmentation, NSM coverage) — then write it up with the right TLP marking.

## Further reading

- MITRE ATT&CK: [T1071](https://attack.mitre.org/techniques/T1071/),
  [T1071/001](https://attack.mitre.org/techniques/T1071/001/),
  [T1071/004](https://attack.mitre.org/techniques/T1071/004/),
  [T1572](https://attack.mitre.org/techniques/T1572/),
  [T1041](https://attack.mitre.org/techniques/T1041/),
  [T1021](https://attack.mitre.org/techniques/T1021/),
  [T1046](https://attack.mitre.org/techniques/T1046/).
- Zeek documentation: *Logging Framework*; `conn.log`/`conn_state`, `dns`, `http`, `ssl` and `x509` log
  references; JSON logging.
- Suricata documentation: *Rules* (`dns.query`, `tls.*`, `ja3`, `threshold`), *EVE JSON output*, and the
  JA3 fingerprinting options.
- Hunting frameworks (public): **PEAK** (Prepare, Execute, Act with Knowledge) and **TaHiTI** (Targeted
  Hunting integrating Threat Intelligence) methodology papers.
- Public write-ups on **beacon analysis** (interval/jitter and the RITA approach), **DNS-tunnel detection**
  (label entropy/volume), and **long-tail / least-frequency-of-occurrence** network analysis.
- TLS fingerprinting: the **JA3/JA3S** specification and the **JA4+** successor suite (public).
- RFC 1918 (private IPv4 ranges), RFC 5737 (IPv4 documentation ranges), RFC 6761 (special-use domain names).
