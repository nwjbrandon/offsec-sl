# Answers: Network Detections

Course: SOC-200, Module 09. Worked solutions for `lab/README.md`. All field names, counts and values refer
to the synthetic logs in `lab/logs/` and `lab/suricata/`. Detections D1-D5 are implemented in
`lab/scripts/hunt.py`; Suricata signatures (sids 9000001-9000006) are in `lab/suricata/local.rules`. The
data is deterministic, so your numbers should match these exactly (`python3 -I scripts/generate_logs.py`
rebuilds them byte-for-byte).

## The five behaviours in the dataset (reference map)

| Src | Behaviour | Destination | Evidence (the one field) | MITRE | Detection / Suricata sid |
|-----|-----------|-------------|---------------------------|-------|--------------------------|
| 10.0.0.50 | Network/port scan | 10.0.0.11-.40, 7 ports | `conn_state` S0/REJ fan-out, ~98% unanswered | T1046 | D1 / 9000001 |
| 10.0.0.55 | SSH brute force | 10.0.0.10:22 | 28 short conns to one service/min | T1110 | D2 / 9000002 |
| 10.0.0.60 | HTTPS C2 beacon | 203.0.113.45:443 | inter-arrival CV ≈ 0.03 (~60s) | T1071.001 | D3 / 9000003 |
| 10.0.0.65 | Data exfiltration | 198.51.100.20:443 | `orig_bytes` 512 MB (608 MB agg) | T1041 | D4 / 9000004 |
| 10.0.0.70 | DNS tunneling | 10.0.0.10 → *.exfil-c2.example | 26 long high-entropy TXT labels | T1071.004 / T1572 | D5 / 9000005-6 |

Benign traffic that must **not** alert: the browsing baseline from all five hosts (DNS A lookups + normal
`SF` HTTPS sessions with varied timing and bytes to `*.corp.example` / `cdn.vendor.example`), the benign
HTTP GET to `updates.corp.example`, and the single **SPF** TXT lookup (`10.0.0.55 → portal.corp.example`,
answer `v=spf1 ...`).

Quick confirmation of the whole set:

```
$ python3 -I scripts/hunt.py --logdir ../logs
[SCAN]   10.0.0.50 -> 34 hosts, 7 ports, 215 conns, 98% unanswered
[BRUTE]  10.0.0.55 -> 10.0.0.10:22  28 attempts, avg dur 0.40s
[BEACON] 10.0.0.60 -> 203.0.113.45:443  24 callbacks, interval ~60s, CV=0.028
[EXFIL]  10.0.0.65 -> 198.51.100.20:443  single conn orig_bytes=512000000 (512 MB)
[EXFIL-AGG] 10.0.0.65 -> 198.51.100.20 total orig_bytes=608000000 (608 MB)
[DNS-TUN] 10.0.0.70 -> *.exfil-c2.example  26 queries, avg label 26 chars, entropy 4.11, 26 TXT
6 findings across 289 conn / 49 dns records.
```

(The scan's "34 hosts" = 30 internal hosts it swept **plus** the 4 benign external sites it also browsed;
the ~98% failed-state ratio is what proves it is a sweep and not a busy client.)

---

## Exercise 1 — Orient: triage the alerts, pivot to logs

Reading `suricata/eve.sample.json`:

| sid | signature | src | dst:port | sev |
|-----|-----------|-----|----------|-----|
| 9000001 | Horizontal TCP connection sweep | 10.0.0.50 | 10.0.0.25:3389 | 2 |
| 9000002 | SSH connection flood (possible brute force) | 10.0.0.55 | 10.0.0.10:22 | 1 |
| 9000003 | Suspicious TLS SNI (beacon domain) | 10.0.0.60 | 203.0.113.45:443 | 1 |
| 9000004 | Large outbound transfer | 10.0.0.65 | 198.51.100.20:443 | 1 |
| 9000005 | Possible DNS tunneling | 10.0.0.70 | 10.0.0.10:53 | 1 |

**Pivot example (beacon alert 9000003).** The alert's `src_ip=10.0.0.60`, `dest_ip=203.0.113.45`,
`dest_port=443` → the right Zeek log is **`ssl.log`** (it is TLS on 443). Filtering it:

```
$ python3 -I -c "import json;[print(r['ts'],r['server_name'],r['ja3']) for r in \
  map(json.loads,open('../lab/logs/ssl.log')) if r['id.orig_h']=='10.0.0.60']"
```

returns 24 records, all `server_name=sync.cdn-telemetry.example`, `ja3=51c64c77e60f3980eea90869b68c58a8`.
The field tying alert→log is the destination 4-tuple (`src_ip`+`dest_ip`+`dest_port`), and the corroborating
Zeek fields are the repeated `server_name`/`ja3`. (`conn.log` for the same pair shows the 24 connections'
timing and bytes.)

---

## Exercise 2 — Scanning: fan-out and no-answer ratio

Group `conn.log` by `id.orig_h`:

```
$ python3 -I -c "
import json,collections
d=collections.defaultdict(lambda:{'h':set(),'p':set(),'f':0,'n':0})
for r in map(json.loads,open('../lab/logs/conn.log')):
    s=d[r['id.orig_h']]; s['h'].add(r['id.resp_h']); s['p'].add(r['id.resp_p']); s['n']+=1
    s['f']+= r['conn_state'] in {'S0','REJ','RSTO','RSTR','SH'}
for k,s in sorted(d.items()):
    print(k,'hosts',len(s['h']),'ports',len(s['p']),'conns',s['n'],'fail%%',round(100*s['f']/s['n']))
"
```

`10.0.0.50` stands alone: **34 distinct destinations, 7 distinct ports, 215 connections, ~98% in a failed
state** (`S0`/`REJ`/`RSTO`). Every other host shows a handful of destinations and 0% failures (all `SF`).

**Why a busy benign workstation does not match:** a normal client's connections *complete* (`conn_state=SF`)
— it talks to the hosts it actually uses. The scanner's connections overwhelmingly **fail** (`S0`/`REJ`)
because it is probing closed/filtered ports it has no business reaching. The discriminator is the
**failed-state ratio**, not the raw destination count (which is why `hunt.py` gates on `fail_ratio ≥ 0.5`).

---

## Exercise 3 — Scan vs. brute force

Brute-force source: **`10.0.0.55 → 10.0.0.10:22`**, service `ssh`, **28** connections, each `duration ≈ 0.4s`,
`conn_state=RSTO`, spaced ~1.3s apart.

```
$ python3 -I -c "import json;rows=[r for r in map(json.loads,open('../lab/logs/conn.log')) \
  if r['id.orig_h']=='10.0.0.55' and r['id.resp_p']==22]; print(len(rows),rows[0]['service'],rows[0]['conn_state'])"
28 ssh RSTO
```

**Two-part distinguishing rule:**

- **Scanning** = *high destination/port **cardinality**, low volume each* (one or few probes to many
  `id.resp_h`/`id.resp_p`, mostly unanswered).
- **Brute force** = *low cardinality, high **volume*** (many connections to **one** `(id.resp_h, service
  port)`, repeating in a short window).

So D1 counts distinct destinations/ports per source; D2 counts connections per `(src, dst, service-port)`.
The scanner (34 hosts, ~6 conns/port) never trips D2's single-tuple threshold, and the brute-forcer (one
host/port, 28 conns) never trips D1's cardinality threshold. They do not cross-fire.

---

## Exercise 4 — Beaconing: measure the rhythm

Pull `10.0.0.60 → 203.0.113.45:443` from `conn.log`, sort by `ts`, diff consecutive timestamps:

```
$ python3 -I -c "
import json
r=sorted((x for x in map(json.loads,open('../lab/logs/conn.log'))
          if x['id.orig_h']=='10.0.0.60' and x['id.resp_h']=='203.0.113.45'),key=lambda x:x['ts'])
d=[r[i]['ts']-r[i-1]['ts'] for i in range(1,len(r))]
m=sum(d)/len(d); import math; sd=math.sqrt(sum((x-m)**2 for x in d)/(len(d)-1))
print('n',len(r),'mean',round(m,1),'CV',round(sd/m,3),'orig_bytes',{x['orig_bytes'] for x in r})"
n 24 mean 60.0 CV 0.028 orig_bytes {512}
```

**24 callbacks**, mean interval **60.0s**, **CV ≈ 0.028** (far below the 0.15 threshold → clockwork), and
`orig_bytes` is a constant **512** every time. `ssl.log` shows the same `server_name=sync.cdn-telemetry.example`
and a repeated, rare `ja3=51c64c77e...` on `TLSv12`.

**Why timing, not a signature:** the session is TLS — the C2 payload is encrypted, so there is no byte
pattern to write a content rule against. The only thing left exposed is the **rhythm** (and the metadata:
SNI/JA3/byte-constancy). A signature could only catch *this specific* SNI/JA3 (and would miss the next
campaign); the inter-arrival regularity detects the *behaviour* regardless of indicator. That is why sid
9000003's own comment calls itself a stopgap and defers the durable detection to the timing analytic (D3).

---

## Exercise 5 — Exfiltration: direction and volume

```
$ python3 -I -c "
import json,collections; agg=collections.defaultdict(int); big=0
for r in map(json.loads,open('../lab/logs/conn.log')):
    if not r['id.resp_h'].startswith('10.0.0.'):
        agg[(r['id.orig_h'],r['id.resp_h'])]+=r['orig_bytes']; big=max(big,r['orig_bytes']) if r['id.orig_h']=='10.0.0.65' else big
print('max single',big); print([(k,v) for k,v in agg.items() if v>5e7])"
max single 512000000
[(('10.0.0.65', '198.51.100.20'), 608000000)]
```

**`10.0.0.65 → 198.51.100.20`**: a single TLS session with `orig_bytes = 512,000,000` (512 MB) and a 96 MB
follow-on, **608 MB aggregate** uploaded. `resp_bytes` is tiny (180 KB) — this is an **upload**, not a
download.

**Why `orig_bytes`:** it is the count of bytes the **originator sent**. Exfil is data leaving, so
`orig_bytes ≫ resp_bytes` outbound is the signature of the shape; a big `resp_bytes` with small `orig_bytes`
would be an ordinary download and benign. **Why a signature IDS can't see it:** the transfer is inside TLS,
so there is no cleartext body to match — only the connection-summary **byte counts** (a flow/NSM field)
reveal the volume. The shipped Suricata rule 9000004 therefore only catches a large *cleartext HTTP POST*;
the TLS case is a Zeek/analytics (D4) detection by necessity.

---

## Exercise 6 — DNS tunneling: structure and volume

```
$ python3 -I -c "
import json,math,collections
def ent(s):
    f=collections.Counter(s); n=len(s); return -sum(c/n*math.log2(c/n) for c in f.values())
rows=[r for r in map(json.loads,open('../lab/logs/dns.log')) if r['query'].endswith('exfil-c2.example')]
labs=[r['query'].split('.')[0] for r in rows]
print('n',len(rows),'avg_len',round(sum(map(len,labs))/len(labs)),
      'avg_entropy',round(sum(map(ent,labs))/len(labs),2),'TXT',sum(r['qtype_name']=='TXT' for r in rows))"
n 26 avg_len 26 avg_entropy 4.11 TXT 26
```

**`10.0.0.70 → *.exfil-c2.example`**: **26 queries**, average first-label length **26 chars**, average
Shannon entropy **4.11** (close to random base32), **all 26 are TXT**. That combination — high volume +
long high-entropy labels + a single parent domain from one host — is the tunnel.

**The benign long TXT that must not alert:** `10.0.0.55 → portal.corp.example`, `qtype=TXT`, answer
`v=spf1 include:_spf.corp.example ~all`. It is **one** query, to a **known enterprise** domain, with a
short, human-readable, low-entropy label (`portal`). The D5 test requires *all three* (volume ≥ 15, long
label, single tunnel-like domain), so a lone SPF lookup scores nowhere near it. **Lesson:** never alert on
`qtype=TXT` alone — SPF/DKIM/DMARC are legitimate TXT users.

---

## Exercise 7 — Write and fire a Suricata rule

Model answer for **DNS tunneling** (improving on sids 9000005/9000006):

```
alert dns $HOME_NET any -> any 53 (msg:"LOCAL DNS Long-label query burst to single domain (tunneling)"; \
  dns.query; dsize:>80; \
  threshold:type both, track by_src, count 15, seconds 120; \
  classtype:bad-unknown; sid:9100001; rev:1;)
```

- **classtype/severity:** `bad-unknown` / medium — behavioural, needs corroboration before it is a hard
  incident.
- **FP 1 — legitimate high-volume TXT users** (mail-security vendors, some CDNs, antivirus cloud lookups).
  *Suppress:* allowlist the known parent domains (`threshold` + a `pass`/suppression list by domain), and
  baseline which hosts legitimately do this.
- **FP 2 — chatty hosts under one long CNAME chain / CDN** (long but *low-entropy, repeating* names).
  *Suppress:* require entropy/uniqueness, not just length — which a pure signature can't measure, so pair
  with the Zeek D5 analytic.

**Signature vs. analytics judgement:** the *long-label* and *known-bad-domain* parts belong in a
signature/threshold rule (cheap, countable, exact). The *entropy* and *per-host-per-domain uniqueness* parts
are **behavioural** and belong in Zeek/analytics — a content rule cannot compute entropy. Best practice runs
both: IDS for the fast countable half, D5 for the shape. (For beaconing the split is even starker — there is
*no* good signature, only the timing analytic.)

**Path B note:** `docker compose run --rm suricata` loads `local.rules` against the benign PCAP and emits
`out-suricata/eve.json`; it will show the rules **load** but not fire (benign traffic by design). To see a
rule fire you would feed a capture of traffic you generated *in your own lab*, never a third-party capture.

---

## Exercise 8 (capstone) — One-page network incident report

**1. Behaviour inventory** (all five accounted for):

| # | Behaviour | Src → Dst | MITRE | Detection / sid | Proving measurement |
|---|-----------|-----------|-------|-----------------|---------------------|
| 1 | Network/port scan | 10.0.0.50 → 10.0.0.11-.40 (7 ports) | T1046 | D1 / 9000001 | 34 dsts, 7 ports, ~98% failed `conn_state` |
| 2 | SSH brute force | 10.0.0.55 → 10.0.0.10:22 | T1110 | D2 / 9000002 | 28 conns to one service port, ~1.3s apart |
| 3 | HTTPS C2 beacon | 10.0.0.60 → 203.0.113.45:443 | T1071.001 | D3 / 9000003 | 24 callbacks, 60s mean, CV 0.028, const 512 B |
| 4 | Data exfiltration | 10.0.0.65 → 198.51.100.20:443 | T1041 | D4 / 9000004 | `orig_bytes` 512 MB (608 MB agg), tiny `resp_bytes` |
| 5 | DNS tunneling | 10.0.0.70 → *.exfil-c2.example | T1071.004 / T1572 | D5 / 9000005-6 | 26 TXT, ~26-char labels, entropy 4.11 |

**2. Benign baseline (not escalated):** DNS A lookups + normal `SF` HTTPS sessions from all five hosts to
`*.corp.example` / `cdn.vendor.example` with *varied* timing and bytes (no periodicity, downloads not
uploads); the benign HTTP GET to `updates.corp.example`; the single SPF TXT lookup. None meets its
detection's full test — the browsing has no fan-out/rhythm/volume/entropy anomaly, and the SPF lookup is a
lone short-label TXT to a known domain.

**3. A plausible single narrative** (optional but strong): a foothold on the subnet mapped it (scan),
spread by guessing SSH creds (brute force), established encrypted command-and-control (beacon) and two
covert channels for taking data out (bulk TLS upload and DNS tunnel). On the network these are five
independent, separately-detectable behaviours; correlating them by subnet and timeframe is the incident.

**4. Mitigations, each tied to what it stops:**

| Mitigation | Stops |
|------------|-------|
| **Egress default-deny** (allow only required dst/ports) | beacon (3), exfil (4) — blocks arbitrary outbound |
| **Force internal DNS + block outbound 53/DoH; score label entropy/volume** | DNS tunnel (5) |
| **Network segmentation + host firewalls** | scan (1), east-west brute force (2) |
| **Bastion + rate-limit/MFA on SSH/RDP** | brute force (2) |
| **JA3/JA3S + SNI + cert telemetry; TLS inspection where policy allows** | beacon (3), exfil (4) without decryption |
| **NSM coverage (Zeek + Suricata) at egress/inter-segment/DNS with flow retention** | all — ensures the telemetry exists to detect any of the above |

**Success check:** every planted behaviour mapped to evidence + detection + MITRE + mitigation; every
benign item explained; no false positive escalated, no true positive missed.

## Self-check quiz

1. What does Zeek `conn_state=S0` mean, and why is a host full of `S0`/`REJ` records to many destinations
   suspicious?
2. You see one internal host with 28 short connections to `10.0.0.10:22` in 40 seconds — scan or brute
   force? What single property decides it?
3. Which byte field distinguishes data exfiltration from a normal download, and in which direction?
4. Why can a content-matching IDS signature not detect C2 beaconing over HTTPS, and what *can* you measure
   instead?
5. Define the coefficient of variation of inter-arrival times and say what a very low value indicates.
6. Give three features (besides record type) that separate DNS tunneling from legitimate DNS.
7. Why must you never alert on `qtype=TXT` alone? Name a benign high-volume/long TXT use.
8. What is the `uid` field in Zeek logs for, and how would you use it to pivot from an `ssl.log` record to
   its connection?
9. One sentence: when do you reach for a signature rule vs. a behavioural/anomaly detection?
10. Map each of the five behaviours to its primary MITRE ATT&CK technique ID.

### Answers

1. `S0` = SYN sent, no reply (port closed/filtered or the responder silent). A host whose connections are
   *mostly* unanswered across many destinations is probing, not using services — that failed-state fan-out
   is the scan signature (D1).
2. **Brute force.** The deciding property is **cardinality vs. volume**: many connections to **one**
   destination/service port = brute force; many connections spread across **many** destinations/ports =
   scan.
3. **`orig_bytes`** — bytes the originator *sent*. Exfil is `orig_bytes ≫ resp_bytes` **outbound**; a normal
   download is the reverse (large `resp_bytes`).
4. The payload is encrypted inside TLS, so there is no cleartext byte pattern to match. You measure
   **metadata**: inter-arrival timing (periodicity), byte-count constancy, JA3/JA3S fingerprint, SNI, and
   destination reputation.
5. CV = standard deviation ÷ mean of the inter-arrival deltas. A very low CV means highly regular,
   clockwork spacing between connections — the hallmark of automated beaconing (the sample scores ~0.03).
6. Long label length, high label entropy (randomness), and high query volume to a **single parent domain**
   from one host (plus high NXDOMAIN ratio and TXT/NULL abuse as further signals).
7. SPF/DKIM/DMARC records are legitimate TXT lookups, so record type alone is not malicious. The sample's
   `v=spf1 ...` lookup to `portal.corp.example` is benign; tunneling needs volume + entropy + single
   tunnel-like domain together.
8. `uid` is Zeek's unique connection identifier; the same connection's `conn`, `dns`, `http` and `ssl`
   records all share it. Take the `uid` from the `ssl.log` record and filter `conn.log` for the same `uid`
   to get that connection's bytes, duration and state.
9. Reach for a **signature** when the threat is a known, describable, or countable indicator (bad domain,
   exploit bytes, connection-rate threshold); reach for **anomaly/behavioural** detection when the tell is a
   *shape* no rule can name in advance (beacon rhythm, exfil volume, label entropy).
10. Scan → **T1046**; brute force → **T1110**; HTTPS beacon → **T1071.001**; exfil → **T1041**; DNS tunnel →
    **T1071.004 / T1572**.
