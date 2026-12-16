# Network Evasion and Tunneling — Detection

Course: SOC-200, Module 11 · Level 200 (OSDA) · Builds on Module 01 (where command-and-control and
lateral movement sit in the attacker methodology — *after* a foothold, *alongside* escalation and
persistence), and especially **Module 09 (Network Detections)**, which gave you the network sensor's
view: NSM/IDS placement, flow records, Zeek protocol logs (`conn.log`, `dns.log`, `ssl.log`,
`http.log`), signatures vs. anomaly detection, and the idea that a well-placed sensor sees *metadata*
even when payloads are encrypted. Module 10 (AV evasion) was about hiding on the **endpoint**; this
module is its network twin: hiding the **channel**. Keep Module 09's log schema in mind — every
detection here is a query over those same logs.

**This is a defensive module.** SOC-200 trains you to *detect*, not to build C2. Evasion and tunneling
are how an adversary keeps a channel open through a firewall and an IDS: they wrap attacker traffic in a
protocol the perimeter already allows (DNS, HTTPS, ICMP), or make it look like ordinary user activity.
The good news for a defender is the same as in Module 05: the evasion succeeds *using the network
working as designed*, which means the channel still produces flow records, DNS queries and TLS
handshakes — it just tries to blend in. Your job is to know the **statistical and structural tells**
that blending cannot fully erase. So this module is **build-then-detect**: on **a private lab network
you own** (or against the **synthetic Zeek-style logs** shipped in `lab/logs/`) you generate *benign*
traffic with the **same shape** as a covert channel, then write and fire detections against it.

> **Scope and honesty.** Everything here runs against the **synthetic Zeek-style logs** in `lab/logs/`
> (fabricated, fully reproducible with `lab/scripts/gen_zeek_logs.py`) or an **offline Docker lab on an
> RFC1918 private network you own**. All "external" addresses are **RFC5737 TEST-NET** ranges
> (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and resolve to nothing. **We do not ship a
> working C2, tunnel client, or domain-fronting tool.** The lab's generator emits only *representative,
> benign* traffic — a fixed-interval HTTPS poll, high-entropy DNS labels carrying a base64 string that
> says "this is benign", oversized ICMP echoes — shaped so your detectors fire. The evasion *techniques*
> are described **conceptually**: enough to know the artefact each one cannot hide, which is all a
> detector needs. Some real-world nuances (live Zeek JA3 computation, TLS inspection of a real front)
> cannot be reproduced offline; those rows are marked **[reasoned from samples]**.

## Learning objectives

By the end of this module you should be able to:

1. Explain, at the level a detector needs, how each covert-channel family works — **DNS tunneling**,
   **ICMP tunneling**, **HTTP(S) C2 over allowed ports**, **protocol mismatch (protocol-on-wrong-port)**,
   **domain fronting**, and **beaconing with jitter** — and name the one network artefact each one
   cannot avoid.
2. Read the Zeek logs that carry those artefacts (`conn.log`, `dns.log`, `ssl.log`, `http.log`) and map
   each family to the specific fields that give it away.
3. Compute and interpret the two workhorse statistics of this module: **beacon-interval regularity**
   (inter-arrival jitter, measured as coefficient of variation) and **DNS label entropy + query
   volume** — and state why neither works alone.
4. Separate a covert channel from the benign traffic it imitates using **context**: destination and
   service reputation, data volume and symmetry, record type, SNI/JA3/User-Agent, and known-periodic
   services (NTP, update checks).
5. Build and fire at least one detection per family (a `beacon_analyzer.py` / `dns_entropy.py` run, or a
   pseudo-SIEM rule) against the lab logs, and assemble a **technique → artefact → data source →
   detection → mitigation** matrix, marking which rows you **reproduced** and which are **[reasoned]**.
6. Map every technique to MITRE ATT&CK — **T1071** (application-layer protocol: DNS/web),
   **T1572** (protocol tunneling), **T1048** (exfiltration over alternative protocol), **T1095**
   (non-application-layer protocol / ICMP), **T1090.004** (domain fronting), **T1573** (encrypted
   channel) — and state the egress/monitoring control that would expose or block it.

## Background

### Where this sits, and why blending still leaves a trace

In the Module 01 methodology, once an attacker has code running they need a **command-and-control
channel** to keep driving the host, and later a path to **move laterally** and **exfiltrate**. A naive
reverse shell to a random high port and a raw IP dies at the first egress firewall. So mature tradecraft
does two things: it **rides an allowed protocol** (almost every network lets DNS, HTTP and HTTPS out),
and it **looks like a machine, not a conversation** — small, regular, automated. Both choices are
visible to a network sensor.

The perimeter firewall and the signature IDS from Module 09 are necessary but not sufficient here: a
firewall that allows `tcp/443` outbound cannot tell C2-over-443 from a web page, and a signature cannot
match an encrypted or randomized payload. What *does* survive is **metadata and statistics** — who
talked to whom, how often, how regularly, how much, with what SNI and what JA3, using which protocol on
which port. Covert channels are built to defeat content inspection; they are far worse at defeating
*behavioural* inspection. That asymmetry is the whole module.

### The sensor's-eye view (recap of Module 09's logs)

A single Zeek-style sensor at the egress gives you four logs you will query over and over:

```
   internal host ──flow──► egress ──► "external" (RFC5737 in the lab)
        │                    │
        │   conn.log  : one row per connection — who/when/proto/service/bytes/duration/state
        │   dns.log   : one row per DNS query  — query name, qtype, rcode, answers
        │   ssl.log   : one row per TLS handshake — SNI (server_name), JA3, JA3S, version
        │   http.log  : one row per HTTP request — method, Host, URI, User-Agent, status
        ▼
   These are metadata. They exist even when the payload is encrypted.
```

Two fields deserve a special note because attackers rely on defenders ignoring them:

- **`conn.log` `service`** is Zeek's *detected* application protocol, derived from the bytes on the
  wire — **not** the port number. When `service=http` appears on `id.resp_p=443`, that is a
  **protocol/port mismatch**: HTTP is being spoken where TLS is expected. This single field catches a
  whole class of evasion.
- **`ssl.log` `ja3`/`ja3s`** are hashes of the TLS Client/Server *Hello* parameters (cipher list,
  extensions, curves). Because a given client library produces a stable JA3, a **rare JA3** among a sea
  of common browser JA3s marks a non-browser client — malware using a bespoke TLS stack — even though
  the traffic is fully encrypted.

### Two statistics do most of the work

Almost every detection in this module reduces to one of two measurements over the logs above.

**1. Beacon-interval regularity (jitter).** An automated implant "checks in" on a timer. Even with
*jitter* — the implant randomizing each sleep by ±N% to look less robotic — the inter-arrival times
cluster far more tightly than a human's. Measure the gaps between successive connections on a channel
`(src → dst:port)` and compute the **coefficient of variation** `cv = stdev / mean`. A human browsing is
bursty and idle by turns (`cv` well above 1); a 60-second beacon with 10% jitter has `cv ≈ 0.05`. Low
`cv` over many connections is the beacon tell. The catch: **some benign traffic is also periodic** —
NTP, SSO token refresh, software-update polls — so periodicity is a *candidate*, not a verdict.

**2. DNS label entropy + query volume.** DNS tunneling smuggles data in the *names* being queried: each
query carries a chunk of encoded payload as a sub-domain label (`<base32-chunk>.tunnel.example`), and
the answer (often a `TXT` or `NULL` record) carries the reply. This forces two anomalies at once: a
**high query volume** to one parent domain, and **high-entropy, near-unique labels** (random-looking
base32/hex, long). Shannon entropy over the left-most label separates `a7f3k9x2…` (≈4+ bits/char) from
`www` or `mail`. The catch again: **volume alone flags CDNs** (which also mint many sub-domains), and
**entropy alone flags one odd hostname** — so you require *both*, plus the data-bearing record type.

Hold these two measurements in mind; the rest of the module is where each family leaves them.

## Technique walkthroughs

Each walkthrough is written for the **detector**: the "how it works" is conceptual, and the weight is on
**what it looks like in the Zeek logs** and **how you triage it**. In the lab, every suspicious shape is
produced *benignly* by `gen_zeek_logs.py`, almost all of it from one host, `10.10.10.25`, so the
capstone is a correlation exercise. Benign contrast traffic comes from `10.10.10.30`.

### 1. Beaconing with jitter (T1071 / T1573)

**What it abuses (conceptually).** An implant maintains C2 by polling the server on a sleep timer,
pulling tasking and pushing results. To evade "exactly every 60s" signatures it adds **jitter**
(randomize each sleep by ±N%) and sometimes rides HTTPS so the payload is encrypted. What it cannot hide
is that a *program on a timer* produces far more regular inter-arrival times, and far more symmetric,
small transfers, than a person.

**The artefact it cannot avoid.** In `conn.log`, a channel `(src → dst:port)` with:
- **many** connections and **low inter-arrival `cv`** (regular, even with jitter);
- **small, symmetric** `orig_bytes`/`resp_bytes` (a poll + a short reply), unlike a web page's large
  asymmetric download;
- often a **long aggregate lifetime** (the channel persists for hours/days) made of many short
  connections, or alternatively one **long-lived** connection (also a tell).

**How you triage it.** Run `beacon_analyzer.py` to rank channels by `cv`. For each low-`cv` candidate
ask: *is the destination a known, legitimately-periodic service* (NTP on `udp/123`, an update endpoint)?
*Is the byte volume tiny and symmetric?* *Does the matching `ssl.log`/`http.log` row show an anomalous
SNI, a rare JA3, or a weird User-Agent?* A benign periodic service (NTP) has a known destination and
`service`; a beacon points at an unremarkable-looking host with an odd TLS fingerprint.

### 2. DNS tunneling (T1071.004 / T1048.003)

**What it abuses (conceptually).** DNS is almost universally allowed outbound, and internal hosts query
a resolver that recursively reaches the attacker's authoritative name server for a domain they own. The
attacker encodes outbound data into **sub-domain labels** of queries and encodes replies into
**answer records** (`TXT`, `NULL`, `CNAME`, even chained `A` records). The result is a bidirectional
channel that never opens a TCP socket to the attacker at all — the resolver does it for you.

**The artefact it cannot avoid.** In `dns.log`, concentrated on one parent domain:
- **high query volume** to a single registered domain in a short window;
- **high-entropy, long, near-unique left-most labels** (encoded chunks) — a new sub-domain nearly every
  query;
- a skew toward **data-bearing record types** (`TXT`/`NULL`/`CNAME`) and often large `TXT` answers;
- frequently queries that bypass the host's normal resolver pattern or resolve to nothing useful.

**How you triage it.** Run `dns_entropy.py`; it aggregates per parent domain and flags *high volume AND
high entropy*. Distinguish the two benign look-alikes: a **CDN** has high volume but **low entropy**
(`img001`, `img002`, short, structured) and `A` records; a single **DGA-ish oddball** has high entropy
but low volume. A tunnel has **both**, plus `TXT`/`NULL`. The decisive combination is *volume × entropy ×
record type* on one parent domain.

### 3. ICMP tunneling (T1095 / T1572)

**What it abuses (conceptually).** ICMP echo-request/echo-reply packets carry an arbitrary **data
payload**, and many networks permit ping outbound and do not inspect it. A tunnel stuffs encoded data
into that payload, using echo-requests outbound and echo-replies inbound. It is slow and clumsy, which
is exactly why it is used only where nothing else is allowed.

**The artefact it cannot avoid.** In `conn.log` (ICMP rows, `proto=icmp`):
- **oversized ICMP payloads** — a normal `ping` carries ~32–56 bytes; a tunnel carries hundreds to
  ~1400 bytes (`orig_bytes`/`resp_bytes` far above the ping baseline);
- **high volume / sustained** ICMP to a single external host (a steady stream, not a diagnostic burst);
- **symmetry** of request/reply sizes consistent with a data channel.

**How you triage it.** ICMP tunneling is the one family `beacon_analyzer.py` does **not** catch well on
interval alone (the packets are bursty, so `cv` is moderate). Detect it on **payload size and volume**:
filter `conn.log` for `proto=icmp` and alert on `orig_bytes` above a small baseline (e.g. > 100) or on a
high count to one destination. A legitimate monitoring ping is tiny and low-volume.

### 4. HTTP(S) C2 over allowed ports & protocol mismatch (T1071.001 / T1572)

**What it abuses (conceptually).** The simplest evasion is to send C2 over the port the perimeter already
trusts — `tcp/80` or `tcp/443` — so the firewall waves it through. Two sub-shapes matter to a detector:
- **HTTP(S) C2**: the traffic really is HTTP(S), but the *behaviour* is C2 — beacon-like timing, tiny
  symmetric transfers, an automated/odd **User-Agent**, repetitive URIs.
- **Protocol mismatch (protocol-on-wrong-port)**: the traffic is **not** the protocol the port implies —
  e.g. a custom or plaintext-HTTP channel on `tcp/443` where TLS is expected, or raw SSH/other protocols
  tunnelled over `443`. Zeek's `service` field (detected from bytes, not port) exposes the lie.

**The artefact it cannot avoid.**
- `conn.log` **`service` ≠ what the port implies**: `service=http` on `id.resp_p=443`, or `service` empty
  where a known protocol is expected — the protocol/port mismatch.
- `http.log` tells for HTTP C2: an **anomalous or outdated User-Agent** (e.g. a bare `Mozilla/4.0
  (compatible; MSIE 6.0)` from a modern host), **repetitive method/URI** (`POST /api/v1/updates` every N
  seconds), small response bodies, and beacon timing when joined to `conn.log`.
- Correlate with the beacon statistic: HTTP C2 is usually *also* a beacon, so it shows up in both
  `beacon_analyzer.py` and the `http.log` User-Agent/URI review.

**How you triage it.** First trust `service` over port: any `service`/port mismatch is worth a look.
Then review the `http.log` User-Agent against the host's normal browser UA, and the URI pattern for
machine-like repetition. A real browser session has varied URIs, a current UA, and large, asymmetric
downloads.

### 5. Domain fronting (T1090.004)

**What it abuses (conceptually).** On shared CDN/cloud infrastructure, the **TLS SNI** (the hostname in
the ClientHello, visible on the wire) can name an *allowed* front domain (`cdn.good-cloud.example`),
while the **inner HTTP `Host` header** (inside the encrypted request, chosen after the TLS session is
up) names the *real* attacker endpoint hosted on the same CDN. A perimeter that allow-lists destinations
by SNI sees only the benign front and lets it through; the CDN routes the decrypted request to the
attacker's backend by the `Host` header. (Major CDNs have curtailed this, but the *shape* remains a
classic evasion to recognise.)

**The artefact it cannot avoid.**
- Where a **TLS-inspecting proxy** is present (so the inner request is visible), the decisive tell is a
  **mismatch between `ssl.log` `server_name` (SNI) and `http.log` `host`** on the *same* connection
  `uid` — the front vs. the real target. This is the lab's detectable form.
- Without TLS inspection, you fall back to **indirect** tells: an SNI to a reputable CDN whose resolved
  IP/ASN does not match that CDN's published ranges; a **rare JA3** to a CDN that normally sees browser
  JA3s; and the usual beacon timing. These are weaker and are marked **[reasoned]** in the lab.

**How you triage it.** If you have inner visibility, join `ssl.log` and `http.log` on `uid` and alert on
`server_name ≠ host`. Otherwise treat a CDN destination with a **non-browser JA3** and **beacon timing**
as suspicious and pivot to endpoint/DNS evidence. A benign CDN connection has matching SNI/Host (or no
inner visibility) and a common browser JA3.

### 6. TLS/JA3 anomalies as a cross-cutting tell (T1573)

**What it abuses (conceptually).** Encrypting the channel (TLS) defeats payload inspection — that is the
*point* for the attacker, and it is why so much C2 rides HTTPS. But the **handshake** is not encrypted,
and the client's TLS stack leaves a fingerprint (**JA3**) in its ClientHello: the ordered list of
ciphers, extensions and curves it offers. Malware and offensive frameworks often use a TLS library whose
JA3 differs from the browsers on your network.

**The artefact it cannot avoid.** In `ssl.log`: a **JA3 that is rare** relative to your baseline,
especially when it recurs to a single destination with beacon timing, an unusual **TLS version** for
your estate, or a **self-signed / mismatched certificate** (where cert fields are logged). JA3 is a
*prioritisation* signal, not a verdict — a rare JA3 to a beacon destination is a strong lead; a rare JA3
to a one-off site is noise.

**How you triage it.** Baseline JA3 frequency across `ssl.log`; the top few hashes are your browsers.
Investigate rare JA3s that **coincide** with another tell (beacon timing, odd SNI, protocol mismatch).
In the lab, one JA3 (`e7d705…`) appears only on the victim's beacon and domain-fronting channels, never
on the benign browsing — that coincidence is the point.

## Tools reference

Defensive tooling only — everything **reads** telemetry or **computes statistics over logs**; nothing
builds a channel. Versions are pinned in the lab.

| Tool | Role | One-line example |
|------|------|------------------|
| **Zeek 6.0.3** (via pinned Docker, optional) | Turn a benign PCAP *you captured on your own lab net* into `conn/dns/ssl/http.log` | `zeek -r benign.pcap` |
| **`beacon_analyzer.py`** (provided, Python 3 stdlib) | Rank `conn.log` channels by inter-arrival `cv` to surface beacons | `python3 -I beacon_analyzer.py ../logs/conn.log` |
| **`dns_entropy.py`** (provided, Python 3 stdlib) | Aggregate `dns.log` by parent domain; flag high volume × high entropy | `python3 -I dns_entropy.py ../logs/dns.log` |
| **`gen_zeek_logs.py`** (provided) | Deterministically (re)generate the benign synthetic logs | `python3 -I gen_zeek_logs.py` |
| **`grep` / `awk` / `Select-String`** | Field triage of the TSV logs (ICMP size, SNI/Host join, UA review) | `awk -F'\t' '$7=="icmp"' conn.log` |
| **`docker compose`** | Optional offline lab box (pinned Python/Zeek) on an RFC1918 private net | `docker compose -f docker/docker-compose.yml run --rm analyst` |
| **JA3 / RITA / Zeek intel** *(reference)* | Production equivalents of the lab scripts (JA3 fingerprinting, beacon analytics) | see Further reading |

The lab also ships **synthetic Zeek-style logs** (`lab/logs/`) so every exercise is doable with a text
editor and `python3` alone — no captures, no network, no external infrastructure.

## Common pitfalls

- **Alerting on periodicity alone.** NTP, SSO refresh and update polls are *more* regular than many
  beacons. Low `cv` is a candidate; the verdict needs destination/service/volume context. Whitelist
  known-periodic services first.
- **Alerting on DNS volume alone.** CDNs, telemetry and anti-virus cloud lookups generate huge query
  counts with many sub-domains. Volume **without** high entropy and data-bearing record types is usually
  benign — require the combination.
- **Trusting the port.** `443` does not mean TLS and `53` does not mean benign DNS. Read Zeek's
  **`service`** field (detected protocol) and treat any service/port mismatch as a lead.
- **Treating a rare JA3 as proof.** JA3 is a prioritisation signal. A rare JA3 matters when it
  *coincides* with another tell; on its own it is often just an uncommon-but-legitimate client.
- **Expecting to read encrypted payloads.** Without TLS inspection you will not see C2 content, and that
  is fine — detect on metadata (timing, volume, SNI, JA3, DNS). Domain fronting's inner `Host` is only
  visible where a TLS-inspecting proxy exists; say so honestly.
- **Ignoring ICMP because it "isn't a real protocol for data".** Oversized, high-volume ICMP to one host
  is a tunnel until proven otherwise; the beacon-interval test will *not* catch it — use payload size.
- **Baselining on too short a window.** Beacon and tunnel signals are statistical; a five-minute sample
  can hide a slow beacon (one check-in an hour) or exaggerate a benign burst. Know your window.

## Detection and mitigation

This is the module's core deliverable: for each family, the data source, the field(s) carrying the
unavoidable artefact, the triage logic, and the egress/monitoring control that exposes or blocks it.
Build at least one of these against `lab/logs/` in the lab.

### Field quick-reference (Zeek logs)

| Log | Field(s) | Why it matters here |
|-----|----------|---------------------|
| `conn.log` | `ts`, `id.orig_h`, `id.resp_h`, `id.resp_p` | Build the per-channel timeline for **beacon-interval** analysis |
| `conn.log` | `service` vs `id.resp_p` | **Protocol/port mismatch** (e.g. `service=http` on `443`) |
| `conn.log` | `orig_bytes`, `resp_bytes`, `duration` | Beacon **volume/symmetry**; **oversized ICMP** payloads; long-lived channels |
| `conn.log` | `proto=icmp` | **ICMP tunneling** candidate set |
| `dns.log` | `query`, `qtype_name`, `answers` | **Entropy/volume/record-type** of DNS tunneling |
| `ssl.log` | `server_name` (SNI), `ja3`, `ja3s`, `version` | **JA3 anomaly**, TLS version oddities, the SNI half of **domain fronting** |
| `http.log` | `host`, `user_agent`, `method`, `uri` | HTTP **C2 tells**; the inner-`Host` half of **domain fronting** (with TLS inspection) |

### Family-by-family detection and mitigation

1. **Beaconing with jitter (T1071 / T1573).**
   *Detect:* `beacon_analyzer.py` — low inter-arrival `cv` over many small, symmetric connections on one
   channel; corroborate with an anomalous JA3/UA/SNI. *Mitigate:* egress **allow-listing** of
   destinations and ports; forward proxy with logging; beacon analytics in the SIEM; investigate
   long-lived or metronomic channels.

2. **DNS tunneling (T1071.004 / T1048.003).**
   *Detect:* `dns_entropy.py` — high **volume × entropy** on one parent domain with `TXT`/`NULL`/`CNAME`
   skew and near-unique labels. *Mitigate:* force all DNS through **monitored internal resolvers** (block
   direct outbound `53`/DoH); rate-limit and length-limit queries; threat-intel on newly-seen domains;
   alert on per-domain query-rate spikes.

3. **ICMP tunneling (T1095 / T1572).**
   *Detect:* `conn.log` `proto=icmp` with **oversized payloads** (`orig_bytes` above the ping baseline)
   and/or sustained high volume to one host. *Mitigate:* restrict or rate-limit outbound ICMP at the
   egress; alert on ICMP payload size; most networks need only diagnostic ping, not bulk ICMP.

4. **HTTP(S) C2 / protocol mismatch (T1071.001 / T1572).**
   *Detect:* Zeek **`service` ≠ port** (protocol-on-wrong-port); `http.log` anomalous/outdated
   User-Agent and repetitive `method`+`uri`; beacon timing joined from `conn.log`. *Mitigate:* egress
   **TLS/HTTP inspection** where policy allows; proxy that enforces real protocol-to-port; UA and
   destination reputation; block direct-to-IP HTTPS.

5. **Domain fronting (T1090.004).**
   *Detect:* with TLS inspection, **`ssl.log` SNI ≠ `http.log` Host** on the same `uid`; without it, a
   CDN SNI whose resolved IP/ASN is off, plus rare JA3 and beacon timing **[reasoned]**. *Mitigate:*
   CDN/provider controls that enforce SNI=Host; egress proxy with TLS inspection; destination reputation;
   many CDNs now block fronting outright.

6. **TLS/JA3 anomalies (T1573, cross-cutting).**
   *Detect:* baseline JA3 frequency in `ssl.log`; investigate **rare JA3s that coincide** with a beacon
   destination, odd SNI, or protocol mismatch; flag unusual TLS versions and self-signed/mismatched
   certs. *Mitigate:* JA3 allow/deny intel; proxy inspection; alert on non-browser TLS stacks egressing.

### MITRE ATT&CK mapping

| Family | ATT&CK technique |
|--------|------------------|
| Application-layer C2 (web / DNS) | **T1071** (.001 web, .004 DNS) |
| Encrypted channel (TLS C2, JA3) | **T1573** |
| Protocol tunneling | **T1572** |
| Non-application-layer protocol (ICMP) | **T1095** |
| Exfiltration over alternative protocol (incl. DNS) | **T1048** (.003 unencrypted/obfuscated) |
| Proxy: domain fronting | **T1090.004** |

### Cross-cutting controls

Three controls blunt this whole stage: **egress control** (default-deny outbound; only approved
destinations/ports; force DNS and web through monitored resolvers/proxies, which removes most direct
tunnels), **network telemetry hygiene** (a sensor producing `conn/dns/ssl/http` logs *to the SIEM*, with
beacon and DNS-entropy analytics running — detections you never built catch nothing), and **baselining**
(you know your estate's normal JA3s, periodic services, DNS parents and User-Agents, so the anomalous
one stands out). Content inspection and signatures from Module 09 remain useful, but against evasion the
**behavioural/statistical** layer is what holds.

## Key takeaways

- Evasion rides **allowed protocols** (DNS, HTTP(S), ICMP) and tries to **look automated-but-normal**;
  both choices survive as metadata even when the payload is encrypted.
- Two statistics do most of the work: **beacon-interval regularity** (low `cv`, even with jitter) and
  **DNS label entropy × query volume** — and **neither works alone** (periodicity ≈ NTP; volume ≈ CDN).
- Trust Zeek's **`service`** field over the port: a protocol/port mismatch is a free, high-value lead.
- **JA3** turns encrypted traffic into a fingerprint; a **rare JA3 that coincides** with another tell is
  a strong C2 lead.
- **Domain fronting** is an SNI-vs-inner-`Host` mismatch — detectable directly only with TLS inspection,
  otherwise reasoned from IP/ASN + JA3 + timing.
- **ICMP tunneling** is caught by **payload size/volume**, not by interval analysis.
- The durable defences are **egress control**, **telemetry/analytics that actually run**, and
  **baselining**.

## Further reading

Public references only.

- MITRE ATT&CK: [T1071](https://attack.mitre.org/techniques/T1071/) and
  [T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/),
  [T1572](https://attack.mitre.org/techniques/T1572/),
  [T1095](https://attack.mitre.org/techniques/T1095/),
  [T1048](https://attack.mitre.org/techniques/T1048/),
  [T1090.004 Domain Fronting](https://attack.mitre.org/techniques/T1090/004/),
  [T1573](https://attack.mitre.org/techniques/T1573/).
- RFCs: [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) (DNS),
  [RFC 792](https://www.rfc-editor.org/rfc/rfc792) (ICMP),
  [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (TEST-NET documentation ranges),
  [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) (private address space).
- Zeek documentation: the `conn`, `dns`, `ssl` and `http` log references, and the `ja3` package.
- JA3/JA3S TLS fingerprinting (original public write-up) as a *concept* reference, and JARM as its
  server-side successor.
- Open-source beacon analytics as reference baselines for the lab scripts (e.g. RITA's beacon scoring and
  DNS-tunnel heuristics) — study the method; the lab scripts are original and stdlib-only.
- Vendor/practitioner guidance on DNS monitoring, egress filtering, and the status of domain fronting on
  major CDNs.
