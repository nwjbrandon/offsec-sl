# Lab: Network Detections

Course: SOC-200, Module 09 · Builds on Modules 02-08 (host-side detection). Those modules stood on the
endpoint; here you stand on the **wire** and detect the two things an attacker cannot avoid doing on a
network — **moving between hosts** and **communicating with the outside**.

This lab is **build-then-detect and defensive.** You generate small, **benign, representative** network
telemetry — synthetic Zeek-style `conn`/`dns`/`http`/`ssl` logs, and (optionally) a tiny benign PCAP — then
do the network analyst's job: **read the logs, fire IDS rules, and separate five attacker behaviours from
ordinary traffic.** Nothing here is a real capture or a real attack.

> Legal/ethical scope. Everything runs locally on a box you own. All addresses are documentation ranges —
> internal **10.0.0.0/24** (RFC 1918), external **203.0.113.0/24 / 198.51.100.0/24 / 192.0.2.0/24**
> (RFC 5737) — and all domains are `*.example` (RFC 6761 / reserved). They route nowhere. The synthetic
> logs are hand-built records; the optional Docker path only ever processes a **benign** PCAP. No step
> scans, brute-forces, or contacts any third-party system.

## Two ways to run this lab

- **Path A — synthetic logs (no VM/Docker, fully reproducible).** Everything can be done with **Python 3.8+**
  (any OS) against the logs in `logs/`. Start here. This is the core of the lab.
- **Path B — Docker NSM pipeline (optional, richer).** Run **Zeek 6.0 LTS** and **Suricata 7.0** (pinned in
  `docker-compose.yml`) over a tiny **benign** PCAP you generate, to practise the real tooling end-to-end
  and confirm versions. The planted attack shapes stay in `logs/` (see the honesty note).

### Requirements

- **Path A:** Python 3.8+ standard library only. ~5 min. No admin, no network.
- **Path B:** Docker + Docker Compose. Pulls `zeek/zeek:6.0` and `jasonish/suricata:7.0`. ~1 GB images.

> Honest reproducibility note. Distributing attack-shaped PCAPs is out of scope, so Path B's PCAP is
> **benign only** — it exercises the Zeek/Suricata pipeline and proves your versions work, but it will not
> make the attack detections fire. The attack behaviours live in the synthetic `logs/`, which is where you
> run the detections (Path A). This is a deliberate, stated limitation, not a gap.

### Provided files (this directory)

```
lab/
  README.md                         (this file)
  docker-compose.yml                Path B: pinned Zeek 6.0 + Suricata 7.0 over a benign PCAP
  logs/                             synthetic Zeek-style JSON logs (generated for this course)
    conn.log                        289 connection records: baseline + 5 planted behaviours
    dns.log                         49 DNS records incl. the tunneling queries + benign TXT
    http.log                        5 benign HTTP transactions
    ssl.log                         45 TLS records incl. the beacon series
  suricata/
    local.rules                     teaching IDS signatures (sids 9000001-9000006)
    eve.sample.json                 synthetic Suricata alerts for the 5 behaviours (Path A triage)
  scripts/
    generate_logs.py                regenerates logs/ + eve.sample.json deterministically
    gen_benign_pcap.py              writes a tiny BENIGN pcap for Path B (stdlib, no deps)
    hunt.py                         READ-ONLY detections D1-D5 over the Zeek logs
```

Run all scripts with `python3 -I` (isolated mode). To rebuild the data from scratch:
`python3 -I scripts/generate_logs.py`.

## Environment diagram

```
  ┌──────────── synthetic NSM data (Path A, no VM) ────────────┐
  │  10.0.0.50  ── scan ──►       10.0.0.11-.40 (many ports)    │   T1046
  │  10.0.0.55  ── brute ─►       10.0.0.10:22                  │   T1110
  │  10.0.0.60  ── beacon ─►      203.0.113.45:443  (~60s)      │   T1071.001
  │  10.0.0.65  ── exfil ─►       198.51.100.20:443 (608 MB up) │   T1041
  │  10.0.0.70  ── dns-tun ►      10.0.0.10 → *.exfil-c2.example│   T1071.004/T1572
  │        +  benign browsing baseline from all five hosts      │
  └───────────────────────────┬────────────────────────────────┘
                               ▼
         conn.log / dns.log / http.log / ssl.log  +  suricata/eve.sample.json
                               ▼
     hunt.py (D1-D5)   and   suricata/local.rules (sids 9000001-9000006)
                               ▲
  ┌──── Path B (optional) ─────┘
  │  benign.pcap ─► [ zeek/zeek:6.0 ] ─► out-zeek/*.log ─► hunt.py
  │             └─► [ jasonish/suricata:7.0 -S local.rules ] ─► out-suricata/eve.json
  └────────────────────────────────────────────────────────────┘
```

## Setup

**Path A (synthetic):** nothing to install. The logs are already in `logs/`. (Optional:
`python3 -I scripts/generate_logs.py` to regenerate them byte-for-byte.)

**Path B (Docker):**
1. `mkdir -p pcap out-zeek out-suricata`
2. `python3 -I scripts/gen_benign_pcap.py pcap/benign.pcap`
3. `docker compose run --rm zeek` → produces `out-zeek/*.log` (JSON). Confirm with
   `docker compose run --rm zeek zeek --version` (expect 6.0.x).
4. `docker compose run --rm suricata` → produces `out-suricata/eve.json`. Confirm the version with
   `docker compose run --rm suricata suricata --build-info | head`.
5. You now have a working NSM pipeline. Because the PCAP is benign, do the detection exercises against
   `logs/` (Path A); use Path B to understand how those logs are *produced*.

## Exercises

Each exercise gives a scenario and a measurable success condition. **No solutions here — see `answers/`.**
For every finding, record the exact log, fields, and values you matched on — that written justification
*is* the analyst deliverable, as in the earlier modules.

### Exercise 1 — Orient: triage the Suricata alerts, then open the logs (Path A)

**Scenario.** A shift starts with five IDS alerts in `suricata/eve.sample.json` and a day of Zeek logs.

**Tasks.** Read `eve.sample.json`. For each alert record the `signature`, `src_ip`, `dest_ip`/`dest_port`,
and `severity`. Then, for **one** alert of your choice, pivot into the matching Zeek log and find the
records behind it. State which Zeek log (`conn`/`dns`/`ssl`) you used and why.

**Success.** A five-row table (signature → src → dst:port → severity), plus, for your chosen alert, the
specific Zeek records that corroborate it and the field that ties alert to log.

### Exercise 2 — Scanning: fan-out and the no-answer ratio (Path A)

**Scenario.** One internal host appears to be mapping the network.

**Tasks.** Using only `logs/conn.log`, find the source with abnormal **fan-out**. Report its distinct
destination count, distinct destination-port count, total connections, and the fraction of connections in
a failed `conn_state` (`S0`/`REJ`/`RSTO`). Then explain, in one sentence, why a busy benign workstation
that also touches many hosts does **not** match.

**Success.** You name `10.0.0.50` (not by running the tool blindly — show your grouping), give the four
numbers, and state the failed-state ratio that separates it from a normal client. Cross-check with
`scripts/hunt.py --only scan`.

### Exercise 3 — Scan vs. brute force: same symptom, different shape (Path A)

**Scenario.** Another host also makes "lots of connections," but it is a different behaviour.

**Tasks.** Find the brute-force source in `conn.log`. Report the `(src, dst, port)`, the attempt count,
the service, and the typical `duration`/`conn_state`. Then write the **two-part rule** that distinguishes
brute force from scanning (cardinality of destinations vs. volume to one port).

**Success.** You identify `10.0.0.55 → 10.0.0.10:22`, give the count and service, and articulate the
cardinality-vs-volume distinction clearly enough that it would not misfire on the Exercise 2 scanner.

### Exercise 4 — Beaconing: measure the rhythm (Path A)

**Scenario.** An endpoint may be calling home over HTTPS. The payload is encrypted — you cannot read it.

**Tasks.** For the suspected beacon, pull every connection for its `(src, dst, 443)` from `conn.log`/`ssl.log`,
sort by `ts`, and compute the inter-arrival deltas. Report the mean interval and the **coefficient of
variation** (std-dev ÷ mean). Note the `server_name` and `ja3`, and the `orig_bytes` spread. Explain why a
plain content signature is the *wrong* tool here and timing is the *right* one.

**Success.** You show ~24 callbacks for `10.0.0.60 → 203.0.113.45:443`, a mean interval near 60s, a CV well
under 0.15, near-constant `orig_bytes`, and a one-line justification for choosing the behavioural detection.
Cross-check with `hunt.py --only beacon`.

### Exercise 5 — Exfiltration: direction and volume (Path A)

**Scenario.** A host that normally downloads has started uploading.

**Tasks.** In `conn.log`, find the external destination receiving an abnormal amount of **originator** bytes.
Report the `(src, dst)`, the single largest `orig_bytes`, and the aggregate `orig_bytes` for that pair.
Explain why `orig_bytes` (not `resp_bytes`) is the exfil field, and why a signature-based IDS cannot see
this when the transfer is inside TLS.

**Success.** You identify `10.0.0.65 → 198.51.100.20`, give the 512 MB single transfer and the ~608 MB
aggregate, and correctly explain byte direction and the TLS-blindness of signatures.

### Exercise 6 — DNS tunneling: structure and volume (Path A)

**Scenario.** DNS is allowed out, and something is abusing it.

**Tasks.** In `dns.log`, find the `(src, parent-domain)` pair that looks like a tunnel. Report the query
count, the average first-label length, the record type, and a rough entropy judgement of the labels. Then
find the **benign** long TXT lookup in the same log and explain why it does *not* alert.

**Success.** You identify `10.0.0.70 → *.exfil-c2.example` (26 TXT queries, ~26-char random labels), and you
correctly exclude the benign SPF TXT lookup — stating the volume+entropy+single-domain test that separates
them. Cross-check with `hunt.py --only dns`.

### Exercise 7 — Write and fire a Suricata rule (Path A; Path B to run it live)

**Scenario.** Turn one finding into a reusable detection.

**Tasks.** Pick one behaviour. Read how it is expressed in `suricata/local.rules` (sids 9000001-9000006).
Write **your own** rule for it (or improve the shipped one): give the full rule line, its `classtype`,
severity, and **two realistic false positives** with how you'd suppress them. State plainly whether your
behaviour is best done as a signature/threshold rule or as a Zeek/analytics detection, and why. (Path B:
drop a matching benign/crafted-in-your-own-lab PCAP and run `docker compose run --rm suricata` to see it
load; the benign PCAP will not trigger the attack rules, which is expected.)

**Success.** A valid, commented Suricata rule for your chosen behaviour, a correct signature-vs-anomaly
judgement, and two plausible FPs with suppression strategy.

### Exercise 8 (capstone) — One-page network incident report (Path A)

**Scenario.** Management wants a single analyst report on the day's network telemetry.

**Tasks.** Produce: (1) a behaviour → source → destination → MITRE technique → detection(D1-D5)/Suricata-sid
→ evidence-field table for **all five** behaviours; (2) for each, the one measurement that proves it
(fan-out ratio, attempt count, CV, orig_bytes, label length/entropy); (3) an explicit list of the benign
traffic in the data (the browsing baseline, the SPF TXT) and why none was escalated; (4) a prioritised set
of mitigations (egress filtering, segmentation, DNS monitoring, JA3/SNI) each tied to the behaviour it
defeats.

**Success.** The report accounts for **every** planted behaviour and the benign baseline, ties each to the
exact evidence field and detection, maps each to MITRE, and matches each mitigation to the behaviour it
stops — no false positive escalated, no true positive missed.

## Teardown / reset

- Path A: read-only; nothing to undo. To rebuild the data: `python3 -I scripts/generate_logs.py`.
- Path B: `docker compose down` and delete `out-zeek/`, `out-suricata/`, `pcap/`. Remove images with
  `docker rmi zeek/zeek:6.0 jasonish/suricata:7.0` if you want the disk back. The `logs/` and `suricata/`
  files are reusable — leave them.
