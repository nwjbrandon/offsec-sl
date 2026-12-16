# Lab: Hunting with Network Data

Course: TH-200, Module 04 · Builds on Module 01 (the hunt loop), Module 02 (actor TTPs) and Module 03
(TLP-marked intel and reporting). This is a **hands-on hunt**: you are handed a day of a network's
telemetry and a scrap of intelligence, and you must find an intrusion that nobody has alerted on yet.

This lab is **build-then-hunt and defensive.** You generate small, **benign, representative** network
telemetry — synthetic Zeek-style `conn`/`dns`/`http`/`ssl`/`x509` logs that contain one intrusion's
footprint buried in a day of ordinary traffic — then do the hunter's job: **form a hypothesis, pick the
right analytic, test it, reject the benign look-alikes, and document the finding with evidence and ATT&CK.**
Nothing here is a real capture or a real attack.

> Legal/ethical scope. Everything runs locally on a box you own. All addresses are documentation ranges —
> internal **10.10.0.0/16** (RFC 1918), external **192.0.2.0/24 / 198.51.100.0/24 / 203.0.113.0/24**
> (RFC 5737) — and all domains are `*.example` (RFC 6761). They route nowhere. The synthetic logs are
> hand-built records; the optional Docker path only ever processes a **benign** PCAP. No step scans,
> brute-forces, tunnels, or contacts any third-party system.

## The intel you start with (TLP:AMBER, from Module 03)

> *A ransomware affiliate we track establishes HTTPS C2 to CDN-looking domains using **self-signed
> certificates** and a distinctive TLS client, tunnels data out over **DNS TXT/CNAME** to a single parent
> domain, moves laterally over **SMB/RDP/WinRM**, and stages bulk data to a **cloud-storage-looking**
> endpoint before deployment. Hunt your network telemetry for these behaviours.*

Your job is to convert that paragraph into measurements over the logs, confirm or refute each behaviour, and
report which host(s) are involved — while **not** escalating the benign traffic that looks similar.

## Two ways to run this lab

- **Path A — synthetic logs (no VM/Docker, fully reproducible).** Everything can be done with **Python 3.8+**
  (any OS) against the logs in `logs/`, plus `jq`/`zeek-cut` if you like. **Start here — this is the core.**
- **Path B — pinned NSM pipeline (optional).** Run **Zeek 6.0 LTS** and **Suricata 7.0** (pinned in
  `docker-compose.yml`) over a tiny **benign** PCAP you generate, to practise the real tooling end to end
  and confirm versions. The planted attack shapes stay in `logs/` (see the honesty note).

### Requirements

- **Path A:** Python 3.8+ standard library only. ~10 min. No admin, no network. (`jq` optional.)
- **Path B:** Docker + Docker Compose. Pulls `zeek/zeek:6.0` and `jasonish/suricata:7.0` (~1 GB).

> Honest reproducibility note. Distributing attack-shaped PCAPs is out of scope, so Path B's PCAP is
> **benign only** — it exercises the Zeek/Suricata pipeline and proves your versions work, but it will not
> make the attack hunts fire. The attack behaviours live in the synthetic `logs/`, where you run the hunts
> (Path A). This is a deliberate, stated limitation. Likewise, the **encrypted payloads** in this scenario
> are never shown (you hunt on metadata), and a single sensor would not see east-west movement — the logs
> assume inter-segment visibility, which the lab calls out.

### Provided files (this directory)

```
lab/
  README.md                  (this file)
  docker-compose.yml         Path B: pinned Zeek 6.0 + Suricata 7.0 over a benign PCAP
  logs/                      synthetic Zeek-style JSON logs (generated for this course)
    conn.log                 connection records: baseline + campaign
    dns.log                  DNS incl. tunnel queries, DGA NXDOMAIN burst, benign SPF/CDN
    http.log                 benign cleartext HTTP
    ssl.log                  TLS incl. the beacon series, the benign EDR beacon, exfil
    x509.log                 certificates, joined from ssl.log via cert_chain_fuids
  suricata/
    hunt.rules               teaching detections turned from the hunt (sids 8100001-8100006)
  scripts/
    gen_telemetry.py         regenerates logs/ deterministically (byte-for-byte)
    gen_benign_pcap.py       writes a tiny BENIGN pcap for Path B (stdlib, no deps)
    hunt.py                  READ-ONLY hunting analytics (beacon/dns/exfil/rare/eastwest/ja3/x509)
```

Run all scripts with `python3 -I` (isolated mode). To rebuild the data from scratch:
`python3 -I scripts/gen_telemetry.py`.

## Environment diagram

```
  ENTERPRISE (internal, RFC 1918)                         EXTERNAL (RFC 5737)
  ┌────────────────────────────────────────┐             ┌──────────────────────────────┐
  │  core   10.10.10.0/24                   │             │ 203.0.113.x  common SaaS/CDN  │  (head of
  │    .5  resolver (DNS)   .10 DC          │   benign    │ 198.51.100.30 vendor CDN      │   long tail)
  │    .50 admin jump host  ───RDP──►       │  browsing   │ 203.0.113.15 EDR telemetry    │   periodic BENIGN
  │  wks    10.10.20.0/24                   │  ◄──HTTPS──►│ 203.0.113.60 approved backup  │   big upload BENIGN
  │    .40 .45 .48 .52* .55 .58 .60         │             ├──────────────────────────────┤
  │  srv    10.10.30.0/24                   │             │ 192.0.2.77   C2 beacon        │  (long tail:
  │    .20 FS-01 (file server)              │   CAMPAIGN  │ 198.51.100.50 bulk exfil      │   the intrusion
  └───────────────┬────────────────────────┘             │ 203.0.113.200 tool stager     │   infrastructure)
                  │                                       └──────────────────────────────┘
   * 10.10.20.52 (FIN-WS-07) = patient zero:
       beacon ─► 192.0.2.77:443 (~300s, self-signed, rare JA3)
       dns-tun ─► 10.10.10.5 ─► *.sync.updates-cache.example (+ NXDOMAIN burst)
       lateral ─► 10.10.10.10:445, 10.10.30.20:5985/3389   (NEW east-west pairs)
   FS-01 10.10.30.20 (pivoted) ─► exfil ─► 198.51.100.50:443 (~1.8 GB)

           all logs ─► hunt.py (beacon|dns|exfil|rare|eastwest|ja3|x509)
```

## Setup

**Path A (synthetic):** nothing to install. The logs are already in `logs/`. (Optional:
`python3 -I scripts/gen_telemetry.py` to regenerate them byte-for-byte.)

**Path B (Docker):**
1. `mkdir -p pcap out-zeek out-suricata`
2. `python3 -I scripts/gen_benign_pcap.py pcap/benign.pcap`
3. `docker compose run --rm zeek` → produces `out-zeek/*.log` (JSON). Confirm the version with
   `docker compose run --rm zeek zeek --version` (expect 6.0.x).
4. `docker compose run --rm suricata` → loads `suricata/hunt.rules` and writes `out-suricata/eve.json`
   (no alerts over the benign pcap — expected). Confirm with
   `docker compose run --rm suricata suricata --build-info | head`.
5. You now have a working NSM pipeline. Because the PCAP is benign, do the hunts against `logs/` (Path A);
   use Path B to understand how those logs are *produced* and to confirm your rules load.

## Exercises

Each exercise gives a scenario and a measurable success condition. **No solutions here — see `answers/`.**
For every finding, record the exact log, fields, and values you matched on, plus the benign traffic you
*ruled out* — that written justification is the hunt deliverable (Module 03).

### Exercise 1 — Orient and scope the hunt (Path A)

**Scenario.** You have the TLP:AMBER paragraph above and a day of Zeek logs. Before hunting, scope.

**Tasks.** List the five logs and, in one line each, what question each answers. From the intel paragraph,
write **four testable hypotheses** (beacon, DNS tunnel, lateral movement, exfil), each naming (a) the log(s)
you will read and (b) the one measurement that would confirm it. Count the records per log so you know the
haystack size.

**Success.** Four one-sentence hypotheses, each with a named data source and measurement, and a record count
per log. (No finding yet — this is the hunt plan.)

### Exercise 2 — Long-tail first: rank external destinations (Path A)

**Scenario.** The fastest way into an unknown intrusion is often to hunt *rarity* before any specific
behaviour.

**Tasks.** Using only `conn.log`, count the distinct internal sources per **external** destination and sort
ascending (least-frequency / long-tail). List the destinations in the tail (≤1 source). For each, note the
SNI from `ssl.log`. State which tail entries you will carry forward as suspicious and which you can explain.

**Success.** You produce the sorted long-tail, identify `192.0.2.77`, `198.51.100.50` and `203.0.113.200`
as the campaign's external infrastructure, and correctly set aside the common destinations. Cross-check with
`python3 -I scripts/hunt.py --only rare`.

### Exercise 3 — Beaconing: measure the rhythm, then reject the decoy (Path A)

**Scenario.** The intel says HTTPS beaconing. Two of your hosts callback very regularly.

**Tasks.** For each `(src, dst, 443)` with many connections, sort by `ts`, compute inter-arrival deltas, and
report the mean interval and **coefficient of variation** (std-dev ÷ mean). You will find the **benign EDR
beacon** to `203.0.113.15` is *perfectly* periodic (CV ≈ 0) — more regular than the real C2. Explain, using
`ssl.log`/`x509.log`, why you escalate `10.10.20.52 → 192.0.2.77` but **not** the EDR beacon.

**Success.** You report both periodic series with their CVs, correctly pick `192.0.2.77` as C2, and justify
rejecting `203.0.113.15` by corroboration (common destination + common JA3 + valid CA cert vs. rare dst +
rare JA3 + self-signed cert). Cross-check with `hunt.py --only beacon`.

### Exercise 4 — DNS: separate a tunnel from benign volume (Path A)

**Scenario.** DNS is allowed out, and the intel says it is abused.

**Tasks.** In `dns.log`, find the `(src, parent-domain)` that looks like a tunnel: report query count,
average first-label length, a rough **entropy** judgement, and the record types. Separately, compute the
**NXDOMAIN rate** per source. Then find the two benign look-alikes — the high-**volume** `img*.cdn.vendor.example`
lookups and the `TXT` SPF lookups — and explain why neither alerts.

**Success.** You identify `10.10.20.52 → *.sync.updates-cache.example` (long, high-entropy labels,
TXT/CNAME) **and** its NXDOMAIN burst, and you explicitly exclude the high-volume-but-low-entropy CDN
lookups and the SPF TXT. Cross-check with `hunt.py --only dns`.

### Exercise 5 — Exfiltration: direction, then reputation (Path A)

**Scenario.** A server is uploading in bulk. So is the nightly backup.

**Tasks.** In `conn.log`, aggregate `orig_bytes` per `(src, external-dst)` and rank. You will find **two**
large uploads from `10.10.30.20`. Using direction (`orig_bytes` vs `resp_bytes`), the destination's
**rarity** (Exercise 2) and its SNI/cert, decide which is exfil and which is the approved backup. State why
a content IDS cannot see either transfer's volume.

**Success.** You identify `10.10.30.20 → 198.51.100.50` (~1.8 GB) as exfil and correctly set aside
`10.10.30.20 → 203.0.113.60` (approved backup, ~900 MB), with a one-line justification of byte direction and
TLS-blindness. Cross-check with `hunt.py --only exfil`.

### Exercise 6 — Lateral movement: new east-west pairs (Path A)

**Scenario.** If the intrusion spread, the network saw internal hosts talking in ways they do not normally.

**Tasks.** From `conn.log`, build the baseline of internal→internal `(src, dst, port)` pairs on 445/3389/5985
from the earlier part of the day, then flag the **new** pairs that appear later. Identify the pivot host and
every server it reached, and tie the result to the exfil source in Exercise 5. Then state the **sensor-
placement** assumption that made this hunt possible.

**Success.** You name `10.10.20.52` initiating `→10.10.10.10:445`, `→10.10.30.20:5985` and `→10.10.30.20:3389`
as new pairs, connect the pivot to the file server that later exfiltrated, and note that a single egress tap
would have been blind to this. Cross-check with `hunt.py --only eastwest`.

### Exercise 7 — Suspicious TLS: JA3 stack + certificate (Path A; Path B to confirm rules load)

**Scenario.** Corroborate the C2 purely from TLS metadata.

**Tasks.** Stack-count the `ja3` values in `ssl.log` and find the rare one. Join `ssl.log → x509.log` on
`cert_chain_fuids` for the beacon destination and report the certificate `subject`, `issuer`, validity
window and whether it is self-signed. Then read `suricata/hunt.rules`: pick one finding, and state whether
its durable detection is a **signature** or an **analytic**, and why. (Path B: `docker compose run --rm
suricata` to confirm the rules load cleanly over the benign pcap — they will not fire, which is correct.)

**Success.** You identify JA3 `e7d705…` as used by one host for one destination, the self-signed 30-day
`CN=WIN-…` cert behind `192.0.2.77`, and give a correct signature-vs-analytic judgement for your chosen
finding. Cross-check with `hunt.py --only ja3` and `--only x509`.

### Exercise 8 (capstone) — The hunt report (Path A)

**Scenario.** Write the single deliverable a threat hunter produces: a findings report.

**Tasks.** Produce: (1) a **narrative** that reconstructs the intrusion end to end — foothold on
`10.10.20.52`, C2, DNS tunnel, lateral movement to `10.10.30.20`, exfil — in time order, each step tied to
the exact log/fields that prove it; (2) a behaviour → host → evidence-field → MITRE technique table for all
findings; (3) an explicit **ruled-out** list (EDR beacon, approved backup, high-volume CDN DNS, SPF TXT)
with the corroboration that cleared each; (4) at least **three durable detections** (name signature vs.
analytic) and **three controls** mapped to the behaviour each defeats; (5) an appropriate **TLP marking**
for the report (Module 03) and a one-line statement of your **visibility gaps** (encrypted payload, sensor
placement). 

**Success.** The report reconstructs the full campaign in order, accounts for **every** planted behaviour
and **every** benign look-alike, maps each finding to MITRE and to a durable detection + control, carries a
defensible TLP marking, and states its own blind spots — no false positive escalated, no true positive
missed.

## Teardown / reset

- Path A: read-only; nothing to undo. To rebuild the data: `python3 -I scripts/gen_telemetry.py`.
- Path B: `docker compose down` and delete `out-zeek/`, `out-suricata/`, `pcap/`. Remove the images with
  `docker rmi zeek/zeek:6.0 jasonish/suricata:7.0` to reclaim disk. The `logs/`, `suricata/` and `scripts/`
  files are reusable — leave them.
