# Answers: Network Evasion and Tunneling — Detection

Course: SOC-200, Module 11. Worked solutions for the build-then-detect lab. The logs are the synthetic,
fabricated Zeek-style files in `../lab/logs/` (seed=200 snapshot from `../lab/scripts/gen_zeek_logs.py`).
Exact byte counts and `cv` values shift slightly if you regenerate with a new seed — the **shape** of
each result is what matters. All scripts referenced live in `../lab/scripts/`.

---

## Exercise 1 — Orient: read the sensor output

Field map (from each `#fields` header):

| Log | Carries | Key fields for this module |
|-----|---------|----------------------------|
| `conn.log` | connection summaries | `ts` (timeline), `service` vs `id.resp_p` (**protocol mismatch**), `orig_bytes`/`resp_bytes` (**volume/symmetry**, **ICMP size**), `proto` |
| `dns.log` | DNS queries | `query` (label entropy), `qtype_name` (**record type**), `answers` |
| `ssl.log` | TLS handshakes | `server_name` (**SNI**), `ja3`/`ja3s` (**fingerprint**), `version` |
| `http.log` | HTTP requests | `user_agent`, `method`+`uri` (**C2 tells**), `host` (**inner Host** for fronting) |

Internal hosts: `10.10.10.25` (victim/patient zero), `10.10.10.30` (benign), `10.10.10.41` (a little
normal DNS), resolver `10.10.10.53`. **`10.10.10.25`** talks to the most distinct suspicious
destinations (`203.0.113.50`, `203.0.113.60`, `198.51.100.200`, and the tunnel via `10.10.10.53`).

---

## Exercise 2 — Beacon hunting

```
python3 -I beacon_analyzer.py ../logs/conn.log
```

Representative output (sorted by `cv`, lowest jitter first):

```
count    mean_s      cv  orig          resp             port  service  verdict
   32      64.0   0.004  10.10.10.30   198.51.100.123    123  ntp      periodic-but-known(ntp)
   10     303.1   0.033  10.10.10.25   198.51.100.200    443  ssl      BEACON?
   20     118.7   0.055  10.10.10.25   203.0.113.60      443  http     BEACON?
   45      59.6   0.056  10.10.10.25   203.0.113.50      443  ssl      BEACON?
   ...
   20     204.6   0.542  10.10.10.30   198.51.100.10     443  ssl      irregular
   12      42.6   0.622  10.10.10.30   198.51.100.10      80  http     irregular
```

**Flagged beacons (all from `10.10.10.25`):**
- `203.0.113.50:443` (`service=ssl`, 45 conns, mean ~60 s, `cv≈0.06`) — the main HTTPS beacon.
- `203.0.113.60:443` (`service=http`, 20 conns, mean ~120 s) — HTTP C2 (also a protocol mismatch, Ex 5).
- `198.51.100.200:443` (`service=ssl`, 10 conns, mean ~300 s) — the domain-fronting channel (Ex 6).

**Why NTP is not an alert.** The NTP channel has the *lowest* `cv` of all (`~0.004`) — it is the most
regular thing in the log — but its destination/`service` is **NTP on udp/123**, a legitimately periodic
service. Periodicity is a *candidate*, not a verdict; you whitelist known-periodic services first. The
analyzer labels it `periodic-but-known(ntp)` for exactly this reason.

**Why normal browsing has high `cv`.** Human browsing (`10.10.10.30 → 198.51.100.10:443`, `cv≈0.54`) is
bursty and idle by turns, so the inter-arrival times vary widely.

**Corroborating fields for a beacon.** Besides timing, the beacon's `conn.log` rows show **small,
symmetric** `orig_bytes`/`resp_bytes` (~180–240 out, ~300–520 back — a poll and a short reply), unlike
the benign browsing rows whose `resp_bytes` reach the hundreds of thousands (real downloads).

---

## Exercise 3 — DNS tunneling vs. CDN

```
python3 -I dns_entropy.py ../logs/dns.log
```

```
queries  uniq_sub  avg_ent  avg_len  parent                   qtypes / verdict
     62        62     4.15     31.0  evil-tun.example         TXT:62  TUNNEL?
     46        46     2.44      6.0  cdn-good.example         A:46  high-volume(benign?)
      3         2     0.86      4.0  example.com              A:3  ok
   ...
```

**Tunnel = `evil-tun.example`**, from three signals together:
1. **Volume** — 62 queries to one parent in a short window.
2. **Entropy** — average left-most-label entropy **~4.15 bits/char** over ~31-char labels: random base32
   chunks (`a7f3k9x2…`), a new sub-domain essentially every query (62 unique of 62).
3. **Record type** — **all `TXT`**, the classic data-bearing record for DNS tunnel replies.

**Why `cdn-good.example` is NOT a tunnel despite 46 queries.** Its labels are **low entropy (~2.44)**,
short (`img000`, `img001`… ~6 chars), structured/sequential, and all **`A` records**. High volume with
*low* entropy and no data-bearing records is the CDN signature — exactly the false positive that
volume-only detection would raise. Requiring **volume × entropy × record type** separates them.

**Mitigation:** force DNS through monitored internal resolvers (block direct outbound `53`/DoH);
alert on per-domain query-rate spikes and high-entropy labels; threat-intel on newly-seen parent
domains. **MITRE T1071.004 / T1048.003.**

---

## Exercise 4 — ICMP tunneling

```
awk -F'\t' '$7=="icmp"{print $3, $5, $10, $11}' ../logs/conn.log
```

- **Victim `10.10.10.25 → 203.0.113.50`**: ~40 ICMP flows, `orig_bytes`/`resp_bytes` in the
  **~1100–1472-byte** range — far above a diagnostic ping — sustained over minutes. **This is the
  tunnel.**
- **Benign `10.10.10.30 → 198.51.100.10`**: 6 ICMP flows at **~56 bytes** each. That ~56-byte figure is
  the **ping baseline** you compare against.

**Decisive signal:** ICMP **payload size and volume**, not timing. A tunnel stuffs encoded data into the
echo payload, so the bytes balloon far past the tiny fixed size of a real `ping`.

**Why interval/`cv` is the wrong detector here.** The ICMP packets are bursty (sub-second to a few
seconds apart), so `beacon_analyzer.py` rates the channel "irregular" (`cv≈0.23`) and would miss it.
ICMP tunneling is a **payload-size** detection, not a periodicity one.

**Mitigation:** restrict/rate-limit outbound ICMP at the egress; alert on ICMP payload size above the
ping baseline. **MITRE T1095 / T1572.**

---

## Exercise 5 — Protocol mismatch & HTTP C2 over 443

```
awk -F'\t' '$7=="tcp" && $8=="http" && $6==443' ../logs/conn.log   # service=http on port 443
```

**Protocol/port mismatch:** `10.10.10.25 → 203.0.113.60:443` has `service=http` while the port implies
TLS. Zeek derives `service` from the bytes, so this exposes HTTP spoken where HTTPS is expected — a lie
the port number alone would never reveal.

Pivot those `uid`s into `http.log`:

- **User-Agent** `Mozilla/4.0 (compatible; MSIE 6.0)` — an ancient IE6 string from a modern host; a
  hard-coded, outdated UA is a classic framework default.
- **Repetitive `method`+`uri`** `POST /api/v1/updates` on every check-in, with small responses, on a
  ~120 s cadence (the beacon from Ex 2). Machine-like repetition, not human browsing.

**Benign contrast:** `10.10.10.30 → 198.51.100.10:80` (`service=http` on port 80 — *matching*) has a
current browser UA (`Mozilla/5.0 … Firefox/121.0`), **varied** URIs (`/page0.html`, `/page1.html`, …),
large asymmetric downloads, and irregular timing.

**Mitigation:** egress proxy that enforces real-protocol-to-port and inspects HTTP(S) where policy
allows; UA/destination reputation; block direct-to-IP HTTPS. **MITRE T1071.001 / T1572.**

---

## Exercise 6 — Domain fronting & JA3 anomaly

For the victim's `198.51.100.200` connections, join `ssl.log` and `http.log` on `uid`:

- `ssl.log` `server_name` (**SNI**) = `cdn.fastly-good.example` — an allowed-looking CDN front.
- `http.log` `host` (**inner Host**) = `secret-c2.evil-tun.example` — the real target, on the same `uid`.

**Decisive artefact: SNI ≠ Host on the same connection.** The perimeter, allow-listing by SNI, sees only
the benign front; the real destination hides in the encrypted inner request.

**JA3 link.** These connections carry JA3 `e7d705a3286e19ea42f587b344ee6865` — the **same rare JA3** as
the `203.0.113.50` beacon, and one that **never appears** on `10.10.10.30`'s benign browsing (which uses
the common `a0e9f5…`/`cd08e3…`). That coincidence ties the fronted channel to the beacon and marks a
non-browser TLS stack.

**Honest limitation.** The **inner `Host` is only visible with a TLS-inspecting proxy** in the path
(as assumed for this lab's `http.log`). Without inspection you cannot read it and must fall back to
**indirect** tells — a CDN SNI whose resolved IP/ASN is off, the rare JA3, and the beacon timing — which
are weaker and belong in the **[reasoned]** column.

**Mitigation:** egress TLS inspection; CDN/provider controls that enforce SNI=Host; destination
reputation; note many CDNs now block fronting outright. **MITRE T1090.004 (and T1573 for the TLS layer).**

---

## Exercise 7 — Write a detection and fire it

**Option A — beacon rule (pseudo-SIEM):**

```
WHEN   grouping conn.log by (id.orig_h, id.resp_h, id.resp_p):
         count >= 6
         AND cv(inter-arrival times) <= 0.15
         AND median(orig_bytes) < 1500 AND median(resp_bytes) < 4000   # small/symmetric
         AND (id.resp_h, id.resp_p, service) NOT IN <periodic allowlist: ntp/123, update endpoints>
THEN   alert "possible C2 beacon"
```

Fire it: `python3 -I beacon_analyzer.py ../logs/conn.log --max-cv 0.15`. It flags the three
`10.10.10.25` channels and, because of the allowlist clause, **not** the NTP channel (whose `cv` is even
lower). Tighten with `--max-cv 0.08` and the two HTTP/SSL beacons at `cv≈0.05–0.06` still hit while
noisier channels drop.

**Option B — DNS-tunnel rule:**

```
WHEN   grouping dns.log by parent-domain:
         query_count >= 15
         AND avg_label_entropy >= 3.5
         AND qtype in {TXT, NULL, CNAME} is a large fraction of queries
THEN   alert "possible DNS tunnel"
```

Fire it: `python3 -I dns_entropy.py ../logs/dns.log --min-entropy 3.5`. It flags `evil-tun.example`
(`ent≈4.15`, all `TXT`) and **not** `cdn-good.example` (`ent≈2.44`, all `A`) — the CDN fails both the
entropy and the record-type clause.

**Why no false positive:** each benign contrast breaks a required clause — NTP is on the periodic
allowlist; the CDN's entropy is below threshold and it uses `A` records; normal browsing has high `cv`
and large asymmetric transfers.

**Bonus (regenerate):** `python3 -I gen_zeek_logs.py` after changing `SEED` produces fresh labels/jitter;
re-running the analyzers still flags the same families — the detection keys on *shape*, not exact values.

---

## Exercise 8 — Capstone: patient zero and the matrix

**Timeline — every covert shape originates at `10.10.10.25`:**

```
HTTPS beacon      10.10.10.25 -> 203.0.113.50:443   45 conns ~60s cv~0.06   ssl, rare JA3 e7d705...
DNS tunnel        10.10.10.25 -> 10.10.10.53         62 TXT queries to evil-tun.example, ent~4.15
ICMP tunnel       10.10.10.25 -> 203.0.113.50        ~40 ICMP, 1100-1472-byte payloads
HTTP C2 / mismatch 10.10.10.25 -> 203.0.113.60:443   service=http on 443, IE6 UA, POST /api/v1/updates
Domain fronting   10.10.10.25 -> 198.51.100.200:443  SNI cdn.fastly-good.example != Host secret-c2...
                                                       SAME rare JA3 e7d705... as the beacon
```

The rare JA3 links the two TLS channels; the shared origin links all five. `10.10.10.30` produced only
benign look-alikes (NTP, CDN DNS, normal browsing, tiny pings).

**Deliverable matrix** (your exact values may vary by seed):

| Family | MITRE | Unavoidable artefact | Data source / field | Detection logic | Mitigation | Status |
|--------|-------|----------------------|----------------------|-----------------|------------|--------|
| Beaconing w/ jitter | T1071, T1573 | Regular small symmetric check-ins | `conn.log` ts/bytes | low `cv` over many conns + small symmetric bytes, not a periodic-service dest | Egress allow-list; beacon analytics | [reproduced] |
| DNS tunneling | T1071.004, T1048.003 | High volume + high-entropy labels + TXT | `dns.log` query/qtype | volume × entropy × data-record on one parent | Monitored resolvers; query-rate alerts | [reproduced] |
| ICMP tunneling | T1095, T1572 | Oversized, sustained ICMP payloads | `conn.log` proto=icmp/bytes | payload size above ping baseline + volume | Restrict/rate-limit egress ICMP | [reproduced] |
| HTTP C2 / protocol mismatch | T1071.001, T1572 | Protocol ≠ port; machine-like HTTP | `conn.log` service/port; `http.log` UA/uri | `service`≠port; anomalous UA + repetitive URI + beacon timing | Proxy enforce proto/port; TLS/HTTP inspection | [reproduced] |
| Domain fronting | T1090.004, T1573 | SNI ≠ inner Host | `ssl.log` server_name + `http.log` host (same uid) | SNI≠Host with TLS inspection; else IP/ASN+JA3+timing | TLS inspection; enforce SNI=Host | [reproduced] inner / [reasoned] no-inspection |
| JA3 anomaly (cross-cutting) | T1573 | Rare non-browser TLS fingerprint | `ssl.log` ja3 | rare JA3 coinciding with a beacon/odd-SNI dest | JA3 intel; proxy inspection | [reproduced] (lab JA3 fixed) / [reasoned] (live JA3) |

Mark honestly: the inner-`Host` half of fronting depends on TLS inspection, and live JA3 computation
needs real Zeek on a capture — those are **[reasoned]** rather than reproduced offline.

---

## Self-check quiz

1. Why does adding jitter fail to hide a beacon from a `cv`-based detector, and what single number do you
   compute?
2. A channel has the lowest `cv` in the whole log. Why might it still be the *least* interesting finding?
3. Name the three signals that together distinguish a DNS tunnel from a busy CDN, and say which one the
   CDN also triggers.
4. Which covert-channel family does beacon-interval analysis systematically miss, and what do you detect
   it on instead?
5. Zeek shows `service=http` on `id.resp_p=443`. What is this called, and why can't the firewall's port
   rules catch it?
6. What exact field comparison, across which two logs and joined on what key, reveals domain fronting —
   and what must be true of your network for that comparison to be possible?
7. Why is a rare JA3 a prioritisation signal rather than a verdict?
8. Give the MITRE ATT&CK IDs for: web C2, DNS C2, protocol tunneling, ICMP (non-application-layer), and
   domain fronting.
9. Name the single egress control that removes the *precondition* for most direct DNS and HTTP tunnels.
10. Two `dns.log` parents each have 50 queries. One is a tunnel, one a CDN. Which two fields settle it?

### Answers

1. A program on a timer produces inter-arrival times that cluster tightly even with ±N% jitter; a human
   does not. You compute the **coefficient of variation `cv = stdev/mean`** of the inter-arrival times —
   low `cv` over many connections is the beacon tell.
2. Because the *most* regular traffic is often a **legitimately periodic service** (NTP, SSO refresh,
   update polls). Periodicity is a candidate, not a verdict; you whitelist known-periodic
   destinations/services first.
3. **Query volume**, **label entropy**, and **data-bearing record type** (`TXT`/`NULL`/`CNAME`). The CDN
   also triggers **high volume**, but has *low* entropy and uses `A` records — so volume alone
   false-positives on it.
4. **ICMP tunneling** — its packets are bursty, so `cv` looks irregular. Detect it on **ICMP payload
   size** (oversized echoes) and sustained volume to one host.
5. A **protocol/port mismatch (protocol-on-wrong-port)**. The firewall allows `tcp/443` by port and
   cannot see that the *bytes* are HTTP, not TLS; Zeek's `service` field, derived from the bytes, can.
6. **`ssl.log` `server_name` (SNI) ≠ `http.log` `host`**, joined on the connection **`uid`**. It is
   only possible where a **TLS-inspecting proxy** exposes the inner (encrypted) request; without
   inspection the inner `Host` is invisible.
7. JA3 fingerprints the TLS client stack, but uncommon-yet-legitimate clients exist, so a rare JA3 on its
   own is noisy. It becomes strong only when it **coincides** with another tell — a beacon destination,
   an odd SNI, a protocol mismatch.
8. Web C2 = **T1071.001**; DNS C2 = **T1071.004**; protocol tunneling = **T1572**; ICMP /
   non-application-layer = **T1095**; domain fronting = **T1090.004** (TLS channel = **T1573**;
   exfil over alternative protocol = **T1048**).
9. **Egress control / default-deny outbound** forcing DNS and web through **monitored internal
   resolvers and proxies** — a host that cannot talk directly to arbitrary external `53`/`80`/`443`
   cannot run most direct tunnels.
10. **Average label entropy** and **record type (`qtype_name`)**: the tunnel has high entropy and
    `TXT`/`NULL`/`CNAME`; the CDN has low entropy and `A` records.
