# Bypassing Network Filters

Course: PEN-300, Module 08 · Level 300 · Builds on the earlier evasion modules (05/06 antivirus,
07 application whitelisting) and assumes you are comfortable with TCP/IP, HTTP, DNS and TLS at a
working level. Where the AV/AppLocker modules were about getting code to *run* on an endpoint, this
module is about getting that code's traffic to *leave* the network — past firewalls, egress proxies
and inspection — and, as always in this track, it is taught **so a defender can see it happen.**

A hardened enterprise rarely lets a workstation talk to the internet however it likes. Outbound
connections are shaped by a stack of controls: a perimeter firewall that permits only a few ports, a
web proxy that every browser must use and that enforces a category/allowlist policy, an internal DNS
resolver that is the only thing allowed to make port-53 queries outbound, and increasingly some form
of TLS inspection. "Bypassing network filters" is the craft of moving command-and-control (C2) and
exfiltration traffic through the *gaps* this stack leaves — almost always by riding a protocol the
policy already permits. The four classic gaps, and the spine of this module, are: **egress over an
allowed port**, **abusing the sanctioned web proxy**, **DNS as a covert channel**, and **HTTPS C2
plus domain fronting** that hides the real destination inside TLS.

Every one of those gaps is also a **detection opportunity**, and that is the deliverable here. The
lab is a completely self-contained model of the egress stack built from a handful of **local Docker
containers on a private, internet-isolated network** — a `client` (the compromised internal host), a
`proxy`/firewall chokepoint (Squid), a DNS `resolver` (CoreDNS), and an `attacker` container standing
in for external C2 infrastructure. You will send *benign* traffic through it, watch what traverses or
is blocked, and then build the **detections**: proxy-log analytics, a DNS query-volume/entropy
anomaly, and the JA3/TLS-inspection concept. Nothing here touches a real external system, a public
IP, or any third-party service.

> **Scope and ethics.** Everything runs on one machine you own, on a Docker network created with
> `internal: true` (no route to the internet). The "attacker" is a container you control. All test
> traffic is benign (a fixed `HELLO-LAB` string, a request for `/task`). Success is always *a
> detection firing or traffic being correctly blocked* — never reaching a real network.

## Learning objectives

By the end of this module you should be able to:

1. Describe the enterprise **egress control stack** — perimeter firewall, forward web proxy, internal
   DNS resolver, TLS inspection — and explain what each layer can and cannot see about outbound C2.
2. Explain, at the protocol level, the four filter-bypass families — **egress over allowed ports**,
   **proxy-aware C2** (incl. the `CONNECT` tunnel), **DNS tunnelling**, and **HTTPS C2 / domain
   fronting** — and for each, name the artefact it must leave in a log or on the wire.
3. Stand up a self-contained Docker model of the egress stack and empirically show which traffic the
   firewall segmentation and the Squid allowlist **block** versus **pass**.
4. Build working **detections** against that benign traffic: a Squid access-log analytic (unsanctioned
   hosts, `CONNECT` tunnels, Host/SNI mismatch), a DNS **query-volume and label-entropy** anomaly for
   tunnelling, and a **JA3** client-fingerprint computed from a TLS ClientHello.
5. Map each technique to **MITRE ATT&CK** (T1071 Application Layer Protocol, T1572 Protocol
   Tunnelling, T1090 Proxy incl. .004 Domain Fronting, T1048 Exfiltration Over Alternative Protocol)
   and write it up as artefact → data source → rule → false positives.
6. State honestly which parts of real-world filter bypass this local lab reproduces and which it only
   models (true TLS MITM/SSL-bump, real CDN domain fronting, carrier-grade DNS infrastructure).

## Background

### The egress control stack

Picture the path a packet from a workstation takes to reach the internet in a mature network. It is
not one filter; it is a pipeline, and each stage has a different *view* of the traffic.

```
   INTERNAL (corp)                CHOKEPOINTS                      EXTERNAL (internet)
  ┌───────────────┐        ┌───────────────────────────┐        ┌───────────────────┐
  │  workstation  │        │  forward web PROXY (:3128)  │        │                    │
  │   (client)    │─http/s▶│   - allow/deny by host      │─http/s▶│  legitimate sites  │
  │               │        │   - logs every request      │        │                    │
  │  browser must │        │   - CONNECT tunnels for TLS │        │  ...and the        │
  │  use proxy    │        └───────────────────────────┘        │  ATTACKER's C2     │
  │               │        ┌───────────────────────────┐        │  server            │
  │  DNS only to  │──:53──▶│  internal DNS RESOLVER      │──:53──▶│  attacker's        │
  │  the resolver │        │   - recursive, logs queries │        │  authoritative NS  │
  └───────────────┘        └───────────────────────────┘        └───────────────────┘
        ▲                   ┌───────────────────────────┐
        └── direct outbound │  perimeter FIREWALL         │  default-deny: only :53 (via resolver),
            is DENIED  ─────│  (segmentation / ACLs)      │  :80/:443 (via proxy) leave the network
                            └───────────────────────────┘
```

Three properties make this stack bypassable, and each is also where you detect the bypass:

- **The firewall filters by port/host, not intent.** If port 443 is open outbound (it always is), any
  protocol that fits inside a TCP/443 flow — real HTTPS, a tunnel, something that merely *looks* like
  TLS — leaves the building. The firewall sees a 5-tuple, not a C2 channel.
- **The proxy sees application-layer detail but is a single, logged chokepoint.** It knows the
  requested host, method and `CONNECT` target of *plaintext* HTTP and the **SNI/CONNECT host** of
  HTTPS — but not the encrypted body, and not the inner `Host` header of a TLS request unless it
  performs SSL inspection. Every request is in its access log: that log is the richest egress
  telemetry you have.
- **DNS is almost always allowed to leave**, because name resolution has to work. The internal
  resolver is permitted to make outbound port-53 queries to the world. That single sanctioned channel
  is exactly what DNS tunnelling abuses — and what a query-volume anomaly detects.

### Egress over allowed ports (the baseline)

The crudest and most common bypass: do not invent a covert channel, just use a port the firewall
already permits. A default-deny firewall that still allows outbound 80/443 (and 53) gives an attacker
three lanes. C2 frameworks default to 443 for exactly this reason. The naive mistake defenders make
is treating "it's on 443" as "it's HTTPS to a website" — it may be raw TCP, a non-TLS protocol wearing
port 443, or a tunnel. The detection is *protocol/port agreement*: does what's on 443 actually
negotiate TLS and behave like web traffic, and is the destination sanctioned?

In the lab the firewall is modelled by **network segmentation**: the `client` and `attacker`
containers share no Docker network, so the client *cannot* reach the attacker directly at L3 — there
is genuinely no route. The only bridges are the `proxy` (for 80/443) and the `resolver` (for 53).
This reproduces default-deny egress far more honestly than a single flat bridge would, and it lets you
*prove* that a direct `client → attacker:443` attempt fails while the sanctioned paths succeed.

### Proxy-aware traffic and the CONNECT tunnel

When direct outbound is blocked but a web proxy is mandatory, malware becomes **proxy-aware**: it
reads the system proxy settings (WPAD/PAC, `HTTP(S)_PROXY`, WinINET/WinHTTP) and routes C2 through the
sanctioned proxy, inheriting the user's authentication if needed. The proxy will happily forward it —
*if the destination passes policy.*

For HTTPS, the mechanism is the HTTP **`CONNECT`** method. The client asks the proxy: `CONNECT
host:443` — "open a raw TCP tunnel to this host and get out of the way." The proxy, if `host` is
allowed, blind-relays bytes both directions; the TLS handshake and everything after is opaque to it.
This is the key fact for both attack and defence:

```
   client ──HTTP──▶ proxy :  CONNECT c2.evil.lab:443 HTTP/1.1      proxy decides on HOST only
   proxy  ──TCP───▶ c2.evil.lab:443                                then relays opaque bytes
          ◀══════════ TLS handshake + encrypted C2 ══════════▶     proxy sees NONE of this
```

So a proxy's power over HTTPS reduces to one question: *is the CONNECT host on the allowlist?* An
attacker's answer is to make the host *be* something allowlisted — which is domain fronting (below).
The defender's answer is: the `CONNECT` line itself is logged (host, port, bytes, duration, client),
and that log feeds beaconing and allowlist-violation analytics even without decrypting a thing.

### DNS as a covert channel (tunnelling)

DNS is the attacker's favourite filter bypass because it is the one protocol virtually guaranteed to
reach the internet, through a resolver the organisation operates and trusts. The trick: encode data
*into the names being looked up.* The recursive resolver, doing its job, forwards any query for
`*.t.evil.lab` to whatever host is authoritative for `evil.lab` — the attacker's name server. No
direct connection from the client to the attacker is needed; the resolver is the unwitting relay.

```
   exfil "HELLO-LAB"  ─encode▶  48454c4c4f2d4c4142.t.evil.lab          (data in the subdomain labels)
   client ─query A/TXT▶ resolver ─recursion▶ attacker authoritative NS for evil.lab
                                             │ decodes the labels  ──▶ "HELLO-LAB"
   download/commands  ◀─TXT/CNAME answer──────┘                        (data in the response records)
```

- **Upstream (exfil):** chunks of data are hex/base32-encoded into the leftmost labels of a query for
  the attacker's zone. Each query carries a few dozen bytes (a label is ≤63 chars, a full name ≤253).
- **Downstream (commands):** the authoritative server answers with `TXT`, `CNAME` or `A` records whose
  contents are the payload.
- **Record types** matter: `TXT` carries the most per answer; `NULL`/`A`/`AAAA` are used by tools that
  avoid `TXT` to look less odd. Over `DoH`/`DoT` the whole thing also hides from a plaintext resolver.

The cost is throughput and *noise*: tunnelling generates a flood of unique, long, high-entropy
subdomains for one zone — nothing like the handful of cache-friendly lookups normal browsing produces.
That statistical signature is the detection, and the lab builds it.

### HTTPS C2 and domain fronting

Modern C2 rides HTTPS because it blends in and the proxy cannot read the body. The traffic is real TLS
to a real-looking endpoint, with C2 messages in the request/response bodies, often paced with jitter
and shaped like a legitimate app's API (a "malleable" profile). What the network sees is: a `CONNECT`
to some host, then encrypted bytes. Detection pivots to **metadata** — beaconing cadence, byte ratios,
JA3/JA3S fingerprints, certificate and SNI oddities — because content is off the table without
inspection.

**Domain fronting** attacks the one thing the proxy *can* still read: the host it decides on. The
technique exploits a split between the name used to *route* the connection and the name used to
*select the application* at the far end:

```
   What the PROXY / SNI sees (the "front") :  allowed-cdn.lab        ← on the allowlist, looks benign
   What the SERVER acts on (the "real" host):  c2.evil.lab           ← hidden in the encrypted HTTP Host
```

Classically this abused large CDNs: many sites shared one front-end, so you connected (and set SNI)
to an allowlisted domain hosted on the CDN, then put the *real* attacker domain in the inner HTTP
`Host` header, which only the shared front-end read after TLS termination. The proxy/firewall, judging
by SNI/CONNECT host, saw only the allowlisted front. Major CDNs have since largely killed classic
fronting, and newer variants (domainless fronting, SNI manipulation, ECH abuse) have taken its place —
but the *principle* is what you must understand and detect: **the routing name and the application
name disagree, and only one of them is visible to a filter that doesn't inspect TLS.**

In the lab you reproduce the *detectable* form over plaintext HTTP through Squid — a request routed to
an allowlisted host but carrying a different inner `Host` header — so the mismatch appears in the proxy
log and your analytic flags it. The HTTPS/SNI form (where the inner `Host` is encrypted) is explained
and tied to why **TLS inspection or JA3** is required to catch it; that part is modelled, not fully
MITM'd, and the content is honest about the line between the two.

### JA3 and TLS inspection

When you cannot read the body, you can still fingerprint *how* the client speaks TLS. **JA3** hashes a
set of fields from the TLS **ClientHello** — version, the ordered cipher-suite list, the extensions
list, and the supported groups/elliptic-curve formats — into an MD5. Because a given TLS library/tool
(a browser, `curl`, a specific C2 stack) produces a characteristic ordering, its JA3 is a stable
fingerprint of the *client software*, independent of destination or certificate. **JA3S** does the
same for the server's ServerHello. Blue teams keep allowlists/denylists of JA3s: a workstation whose
"browser" traffic carries a JA3 matching a known C2 toolkit, or a JA3 that no real browser produces, is
a strong signal even under full encryption.

**TLS inspection** (SSL-bump / MITM) goes further: the proxy terminates TLS, becomes a
man-in-the-middle with an internal CA the endpoints trust, reads the plaintext (including the inner
`Host`, which kills domain fronting), re-encrypts and forwards. It is powerful and invasive — it
breaks certificate pinning, raises privacy/legal issues, and is itself something attackers probe for.
This lab does **not** perform SSL-bump (that requires distributing a CA and is out of scope for a quick
Docker model); instead you compute a JA3 from a captured ClientHello to internalise the fingerprinting
concept, and the content explains where real inspection would slot in.

## Technique walkthroughs

Each entry states **what** the technique is, **why** it beats a particular filter, the **artefact** it
must leave, and the **detection** you build from it. The lab exercises build the detections against
benign traffic; there is no weaponised C2 here.

### 1. Egress over an allowed port

**What.** Route C2/exfil over a port the firewall permits outbound (443, 80, 53), rather than opening
a bespoke channel. Often this is plain "reach my server on 443."

**Why it beats the filter.** A port/host firewall cannot tell a C2 flow on 443 from an HTTPS web
session on 443; both are permitted TCP/443.

**Artefact.** A flow to a destination that is not a sanctioned proxy/resolver, or a "443" flow that
never completes a TLS handshake (protocol ≠ port). In the lab, the attempt to reach `attacker:443`
directly simply has **no route** (segmentation) — the honest model of default-deny.

**Detection.** Firewall/flow logs: outbound 443/80 that bypasses the proxy at all is suspect in a
proxy-mandatory network; outbound 53 from anything other than the resolver is suspect. Port/protocol
validation (is 443 actually TLS?) catches tunnels wearing a web port.

### 2. Proxy-aware C2 and the CONNECT tunnel

**What.** Malware uses the sanctioned proxy (reading WPAD/PAC/env/WinHTTP settings) and, for HTTPS,
asks it to `CONNECT host:443`, tunnelling C2 inside.

**Why it beats the filter.** It satisfies the "must use the proxy" rule and, because the body is
encrypted, the proxy enforces policy on the *host* only.

**Artefact.** A `CONNECT` log line to a host that is unusual for that client, with beacon-like timing
and byte ratios. Repeated, evenly spaced small requests to one host = beaconing.

**Detection.** Parse the Squid access log (`lab/scripts/analyze-proxy-log.py`): flag `CONNECT` to
non-allowlisted hosts, rare destinations, and regular-interval access patterns. Even fully encrypted
C2 leaves a per-request metadata trail here.

### 3. DNS tunnelling

**What.** Encode exfil into subdomain labels of an attacker-controlled zone and commands into the
answer records; the internal resolver recursively forwards the queries to the attacker's authoritative
NS.

**Why it beats the filter.** Outbound DNS via the resolver is sanctioned; the firewall never sees a
client→attacker connection, only the resolver doing its normal job.

**Artefact.** A spike in the *rate* of unique, long, high-entropy subdomains all under one zone, an
unusual record-type mix (lots of `TXT`/`NULL`), and query names that carry no human-readable meaning.

**Detection.** The DNS log analytic (`lab/scripts/analyze-dns-log.py`) computes per-zone query volume,
unique-label counts and average label **entropy**, and flags zones that look like a channel rather than
a cache-friendly browsing pattern. This is the module's headline DNS detection.

### 4. HTTPS C2

**What.** C2 over genuine TLS to a web-looking endpoint, messages in the bodies, paced with jitter and
shaped like a real API.

**Why it beats the filter.** The proxy can read neither the body nor (without inspection) the inner
`Host`; it blends with ordinary HTTPS.

**Artefact.** Metadata only: beacon cadence/jitter, request/response size ratios, a **JA3** that
matches a C2 toolkit or no real browser, odd/self-signed certs, SNI that doesn't match the resolved
destination.

**Detection.** Beaconing analytics on the proxy `CONNECT` log (interval regularity), and JA3
fingerprinting (`lab/scripts/ja3_from_clienthello.py`) compared against a browser baseline/known-bad
list. Full body visibility needs TLS inspection (modelled, not performed).

### 5. Domain fronting

**What.** Make the *routing* name (SNI/CONNECT host, or plaintext request-target) an allowlisted
domain while the *application-selecting* name (inner HTTP `Host`) is the real attacker host.

**Why it beats the filter.** A filter judging by the visible routing name sees only the allowlisted
front; the real host is hidden (encrypted, in the HTTPS case).

**Artefact.** For the *plaintext* case the mismatch is in the log (request routed to host A, `Host:`
header says B). For the *HTTPS* case the mismatch is invisible without inspection — which is the whole
point, and the argument for JA3/TLS inspection.

**Detection.** `analyze-proxy-log.py` flags request-target/`Host`-header disagreement (reproducible
here). For the encrypted variant: SNI vs. decrypted-`Host` mismatch under TLS inspection, JA3, and
threat-intel on known fronting infrastructure (explained, not MITM'd in this lab).

## Tools reference

All free/open-source; everything runs locally in Docker or as a small script on the host. Pin images
by **digest** for true reproducibility (`docker images --digests`); the tags below move over time.

| Tool | Version (pinned) | Purpose | One-line example |
|------|------------------|---------|------------------|
| Docker Engine + Compose v2 | 24.x+ / `docker compose` | Build the isolated egress model | `docker compose up -d` |
| Squid | `ubuntu/squid:6.6-24.04_edge` | Forward proxy: allowlist ACL + access log (the egress chokepoint) | mounts `configs/squid.conf` |
| CoreDNS | `coredns/coredns:1.11.3` | Recursive resolver; forwards the attacker zone; logs every query | mounts `configs/Corefile` |
| Python (attacker/client) | `python:3.12-slim-bookworm` | C2/DNS-tunnel endpoint and benign traffic generator (stdlib only) | `python /opt/attacker/run.py` |
| `analyze-proxy-log.py` | provided | Detection: unsanctioned hosts, `CONNECT`, Host/target mismatch, beaconing | `python3 scripts/analyze-proxy-log.py access.log` |
| `analyze-dns-log.py` | provided | Detection: per-zone query volume + unique-label count + label entropy | `python3 scripts/analyze-dns-log.py dns.log` |
| `ja3_from_clienthello.py` | provided | Detection concept: compute JA3 string+MD5 from a TLS ClientHello | `python3 scripts/ja3_from_clienthello.py hello.bin` |
| `gen-lab-cert.sh` | provided (host `openssl`) | Make a self-signed cert for the lab TLS listener (fake `c2.evil.lab`) | `./scripts/gen-lab-cert.sh` |
| `openssl s_client` | host/system | Drive a TLS handshake through the proxy to capture a ClientHello | `openssl s_client -proxy ... -connect ...` |
| `tcpdump` (optional) | host/system | Capture a real ClientHello on the Docker bridge for JA3 | `tcpdump -i <br> -w hello.pcap port 8443` |

## Common pitfalls

- **Treating "port 443" as "HTTPS to a website."** The firewall's permit on 443 is a lane for anything
  TCP. Validate that 443 traffic actually negotiates TLS and lands on a sanctioned destination; don't
  infer safety from the port number.
- **Thinking the proxy "sees HTTPS."** For a `CONNECT` tunnel the proxy sees the host and byte counts,
  not the content, and not the inner `Host` unless it SSL-bumps. Build detections from the metadata it
  *does* log; don't assume content visibility you don't have.
- **Alerting on DNS volume with no baseline.** Busy hosts and CDNs make lots of DNS. The signal is
  *unique high-entropy subdomains concentrated in one zone*, not raw query count. Tune against a normal
  capture or you will drown in false positives (CDNs, telemetry, antivirus lookups).
- **Forgetting the resolver is the pivot.** In tunnelling, the client never talks to the attacker; the
  *resolver's* outbound queries are the channel. Monitor at the resolver, and watch for endpoints that
  bypass it to do their own port-53 lookups.
- **Confusing JA3 with identity.** JA3 fingerprints the *client software's* TLS stack, not a person or
  a destination. It is a strong corroborator (a browser-shaped flow with a non-browser JA3), not proof;
  shared libraries collide and tools can randomise (JA3 "grease"/fingerprint evasion exists).
- **Assuming classic CDN domain fronting still works.** Major CDNs disabled it; modern variants differ.
  Teach and detect the *principle* (routing name ≠ application name), not a specific 2017 recipe.
- **Flat Docker network == no firewall.** If every container is on one bridge, "egress filtering" isn't
  enforced and your results are meaningless. Use the two `internal: true` networks so the client truly
  cannot reach the attacker except through the proxy/resolver.
- **Letting the lab touch the internet.** The networks must be `internal: true`. If a container can
  resolve or reach a public name, the isolation is broken — re-check with the setup verification step.

## Key takeaways

- Enterprise egress is a **stack** (firewall → proxy → resolver → maybe TLS inspection), and each layer
  sees the traffic differently. Bypass works by riding a protocol an upper layer already permits; every
  such ride leaves an artefact at *some* layer.
- **Allowed ports (443/80/53) are the default bypass.** Port/host firewalls can't read intent — detect
  by protocol/port agreement and by whether flows honour the sanctioned proxy/resolver.
- The **proxy access log is the richest egress telemetry you have**, even for fully encrypted C2: host,
  method, `CONNECT` target, bytes and timing feed allowlist-violation and beaconing detections.
- **DNS tunnelling** abuses the one channel that must work; its tell is statistical — unique, long,
  high-entropy subdomains concentrated in a single zone. Monitor at the resolver.
- **HTTPS C2 and domain fronting** push detection to metadata: beacon cadence, byte ratios, **JA3/JA3S**
  fingerprints, and SNI/`Host` mismatch — the last of which needs **TLS inspection** to see when it is
  encrypted.
- Report in terms of **artefact → data source → rule → false positives**, and point defenders at the
  durable layers (proxy logging + allowlisting, resolver monitoring, TLS inspection/JA3) rather than at
  a port rule alone.

## Further reading

Public references only.

- MITRE ATT&CK: **T1071** Application Layer Protocol (incl. .001 Web Protocols, .004 DNS), **T1572**
  Protocol Tunnelling, **T1090** Proxy (incl. **.004 Domain Fronting**), **T1048** Exfiltration Over
  Alternative Protocol, **T1568** Dynamic Resolution. https://attack.mitre.org/
- IETF RFC 1035 *Domain Names — Implementation and Specification* (DNS wire format, label limits):
  https://www.rfc-editor.org/rfc/rfc1035
- IETF RFC 9110 *HTTP Semantics* (incl. the `CONNECT` method) and RFC 8446 *TLS 1.3*:
  https://www.rfc-editor.org/rfc/rfc9110 and https://www.rfc-editor.org/rfc/rfc8446
- Squid documentation — access log format and ACLs:
  https://wiki.squid-cache.org/Features/LogFormat and http://www.squid-cache.org/Doc/config/acl/
- CoreDNS manual — `forward`, `log` and zone plugins: https://coredns.io/manual/toc/
- Salesforce Engineering, *TLS Fingerprinting with JA3 and JA3S* (original method):
  https://github.com/salesforce/ja3 and the follow-on JA3/JA4 work:
  https://github.com/FoxIO-LLC/ja4
- Fifield et al., *Blocking-resistant communication through domain fronting* (PoPETs 2015) — the
  canonical domain-fronting paper: https://www.petsymposium.org/2015/papers/03_Fifield.pdf
- Palo Alto Unit 42 and SANS reading-room material on DNS tunnelling detection (query-volume/entropy
  heuristics); the public `iodine`/`dnscat2` project READMEs for how tunnels are built (concept only).

## Detection and mitigation

This is the heart of the module. For each technique: the artefact, the data source, a SIEM-ready rule
in plain language, and the hardening that raises its cost. Every row is derived from the mechanisms
above and is exercised against benign traffic in the lab, so you have seen it fire before you write it
into a report.

### Detections, by artefact

| Technique | Artefact to detect | Data source | Rule (plain language) | Known false positives |
|-----------|--------------------|-------------|-----------------------|-----------------------|
| Egress over allowed port | Outbound 443/80 not via the proxy; outbound 53 not from the resolver; "443" with no TLS handshake | Firewall/flow logs; NSM (Zeek) | Alert on any permitted-port egress that bypasses the sanctioned proxy/resolver; alert on port/protocol mismatch on 443 | Misconfigured apps with hard-coded proxies; health-check probes |
| Proxy-aware C2 / CONNECT | `CONNECT` to non-allowlisted or rare host; evenly spaced small requests (beaconing) | **Squid access log** (`analyze-proxy-log.py`) | Alert on `CONNECT`/GET to a host outside the allowlist; alert when inter-request intervals to one host are near-constant over N requests | CRL/OCSP, software update, telemetry endpoints (baseline) |
| DNS tunnelling | Many unique, long, high-entropy subdomains under one zone; `TXT`/`NULL`-heavy mix | **CoreDNS query log** (`analyze-dns-log.py`) | Alert when a single zone exceeds a volume threshold of unique labels with mean label entropy above a bound | CDNs, AV/telemetry lookups, randomised-subdomain services (baseline per zone) |
| HTTPS C2 | Beacon cadence/jitter; byte ratios; C2-matching or non-browser **JA3**; cert/SNI oddities | Proxy log + JA3 (`ja3_from_clienthello.py`); NSM | Alert on regular-interval `CONNECT` beacons; alert on JA3 on a known-bad list or JA3 inconsistent with the claimed browser | Legit apps with fixed polling (Slack, update agents); shared-library JA3 collisions |
| Domain fronting | Routing host (request-target/SNI) ≠ application host (inner `Host`) | Proxy log (plaintext, reproducible); TLS inspection (encrypted) | Alert when request-target host ≠ `Host` header; under TLS inspection alert when SNI ≠ decrypted `Host` | Legit CDN/virtual-host setups; some API gateways (baseline the known-good pairs) |

### The durable controls (hardening), roughly by how much bypass they survive

- **Default-deny egress with explicit allowlisting.** The firewall should permit outbound only to
  sanctioned destinations, and only *through* the proxy (80/443) and the internal resolver (53). No
  direct outbound 443 from workstations; no direct outbound 53 from anything but the resolver. This is
  the single highest-value control and is what the lab's network segmentation models.
- **Mandatory, logged, allowlisting web proxy.** Force all HTTP(S) through the proxy, enforce a
  host/category allowlist, and **retain and analyse the access log**. The log drives allowlist-violation
  and beaconing detections even for encrypted C2, because the per-request metadata (host, `CONNECT`
  target, bytes, timing) is always recorded.
- **Resolver monitoring and DNS controls.** Make the internal resolver the only path to port 53, log
  all queries, and run the volume/entropy analytic continuously. Consider DNS allow/deny lists, RPZ,
  and rate limiting; watch for endpoints trying DoH/DoT to bypass the resolver, and block
  known-public-DoH where policy allows.
- **TLS inspection where feasible, JA3/JA4 everywhere.** SSL-bump at the proxy restores body/`Host`
  visibility and kills domain fronting and most HTTPS C2 content hiding — at real privacy, pinning and
  operational cost. Where full inspection isn't possible, JA3/JA3S (and the newer JA4) fingerprinting
  catches C2 client stacks and non-browser TLS under encryption.
- **Network security monitoring (Zeek/Suricata).** Protocol-aware sensors validate that 443 is really
  TLS, extract SNI/JA3/certs, and surface tunnelling and beaconing independent of the proxy — the
  corroborating layer when a single chokepoint is bypassed or blinded.

### MITRE ATT&CK mapping

- **T1071 Application Layer Protocol** — C2 over web protocols (.001) and DNS (.004): detect via proxy
  log + resolver log analytics above.
- **T1572 Protocol Tunnelling** — DNS tunnelling and CONNECT-tunnelled C2: the entropy/volume and
  `CONNECT`-anomaly rules.
- **T1090 Proxy** (incl. **.004 Domain Fronting**) — proxy-aware C2 and routing/application-name
  mismatch: allowlist-violation and Host/SNI-mismatch rules.
- **T1048 Exfiltration Over Alternative Protocol** and **T1568 Dynamic Resolution** — the exfil and
  attacker-infrastructure side of the DNS channel.

### Honest limits of the lab

- **No real TLS MITM.** The lab does not run SSL-bump (that needs a distributed internal CA), so the
  *encrypted* domain-fronting mismatch and HTTPS body inspection are explained and modelled, not
  performed. You reproduce the *plaintext* mismatch (visible in the log) and compute JA3 from a captured
  ClientHello to internalise the fingerprinting concept.
- **No real CDN / internet.** Domain fronting is modelled with a local allowlisted "front" host; it
  does not exercise a real shared-front CDN (which major providers have largely disabled anyway). The
  principle transfers; the specific 2017-era CDN recipe does not and is not taught as current.
- **Scale and realism.** Real resolver infrastructure, carrier DNS, and production proxy volumes dwarf
  this model. Thresholds you tune here illustrate the *method*; real deployments require baselining
  against production traffic.
- **Everything is benign and contained.** The attacker container is yours, the networks are
  `internal: true`, and all test traffic is a fixed, meaningless string. The deliverable is a detection,
  never a working exfiltration channel to a real network.
