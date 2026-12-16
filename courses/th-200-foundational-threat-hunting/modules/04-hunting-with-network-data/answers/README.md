# Answers: Hunting with Network Data

Course: TH-200, Module 04. Worked solutions for every lab exercise: the hypothesis, the commands, the
output, the reasoning at each decision point, and the **benign look-alikes** you must reject. All figures
come from the deterministic dataset produced by `lab/scripts/gen_telemetry.py`; if you regenerated the logs
the numbers below match byte-for-byte. The verifier is `lab/scripts/hunt.py`.

Commands assume you are in `lab/`. Replace `jq` with `python3`/`zeek-cut` if you prefer; the logs are JSON
lines. Run scripts with `python3 -I`.

## The ground truth (so you can mark yourself)

```
  Patient zero  10.10.20.52 (FIN-WS-07)
    tool stager  -> 203.0.113.200:443      one tiny download (rare dst)       T1105-ish / context
    C2 beacon    -> 192.0.2.77:443         ~300s, ±10% jitter, CV~0.10        T1071.001
                                           self-signed 30d cert, rare JA3 e7d705...
    DNS tunnel   -> 10.10.10.5 (resolver)  28 TXT/CNAME to *.sync.updates-cache.example  T1071.004 / T1572
    DGA burst    -> 10.10.10.5             18 NXDOMAIN (33% of its DNS)        T1568-ish
    lateral      -> 10.10.10.10:445        NEW east-west pairs                 T1021.002
                 -> 10.10.30.20:5985 (WinRM) / :3389 (RDP)                     T1021.006 / .001
  File server   10.10.30.20 (FS-01), pivoted
    bulk exfil   -> 198.51.100.50:443      1.82 GB outbound (rare dst)         T1041
  BENIGN look-alikes (do NOT escalate):
    EDR beacon   all wks -> 203.0.113.15   CV=0.000 but COMMON dst+JA3, valid CA cert
    backup       10.10.30.20 -> 203.0.113.60  900 MB but APPROVED/known dst, valid cert
    CDN DNS      10.10.20.45 -> img*.cdn.vendor.example  40 A lookups (short, low entropy)
    SPF TXT      corp.example  TXT v=spf1 ...  (record type alone is not a tunnel)
```

Record counts: `conn.log` 225, `dns.log` 136, `http.log` 4, `ssl.log` 191, `x509.log` 53.

---

## Exercise 1 — Orient and scope the hunt

**Five logs, one question each.**

| Log | Answers |
|-----|---------|
| `conn.log` | who talked to whom, when, how long, how many bytes each way, TCP state |
| `dns.log` | what names were resolved, by whom, record type, success/NXDOMAIN |
| `http.log` | cleartext web transactions (method, host, URI, user-agent, sizes) |
| `ssl.log` | TLS metadata: SNI, version, JA3/JA3S, validation, cert pointer |
| `x509.log` | certificate subject/issuer/validity/SAN (joined from `ssl` via `cert_chain_fuids`) |

**Four testable hypotheses (the hunt plan).**

1. *Beacon:* an internal host makes regular small callbacks to a rare external host → **`conn`/`ssl`**,
   measure inter-arrival **CV** per `(src,dst,443)`.
2. *DNS tunnel:* one host sends long, high-entropy queries to one parent domain → **`dns`**, measure
   avg label length + **entropy** + volume + **NXDOMAIN rate**.
3. *Lateral movement:* a workstation opens SMB/RDP/WinRM to servers it never used before → **`conn`**,
   measure **new internal→internal pairs** vs. a baseline.
4. *Exfil:* a host uploads bulk data outbound → **`conn`**, measure **`orig_bytes`** per `(src,ext-dst)`,
   then check destination **rarity/reputation**.

**Haystack size.** `wc -l logs/*.log` → counts above. Scoping first is the point: you now know which log
each hunt lives in and what a positive looks like *before* you touch the data.

---

## Exercise 2 — Long-tail first: rank external destinations

```bash
jq -r 'select(.["id.resp_h"]|startswith("10.10.")|not)
       | "\(.["id.resp_h"])\t\(.["id.orig_h"])"' logs/conn.log \
  | sort -u | cut -f1 | sort | uniq -c | sort -n
```

The ascending tail (fewest distinct sources first):

```
  1 192.0.2.77        <- C2        sni telemetry.cdn-content.example
  1 198.51.100.50     <- exfil     sni backup.archive-store.example
  1 203.0.113.200     <- stager    sni cdn.pkg-mirror.example
  1 203.0.113.60      <- backup    sni backup.corp-approved.example  (BENIGN, see Ex.5)
  ... 203.0.113.10/12/15/20/40, 198.51.100.30  (many sources = head of distribution)
```

**Reasoning.** Attacker infrastructure is, by definition, rarely contacted. Four destinations have a single
source. Three are the campaign (`192.0.2.77`, `198.51.100.50`, `203.0.113.200`); the fourth,
`203.0.113.60`, is the approved backup — rarity **raises** it for review but does not convict it (resolved
in Exercise 5). Verify: `python3 -I scripts/hunt.py --only rare`.

**Dead end worth knowing.** Do not stop at "rare = bad." The long tail of any enterprise is full of benign
one-offs (a vendor portal one person uses). Rarity is a *prioritiser*, not a verdict; you still corroborate.

---

## Exercise 3 — Beaconing: measure the rhythm, then reject the decoy

```bash
python3 -I scripts/hunt.py --only beacon
```

```
  10.10.20.52 -> 192.0.2.77:443    n=20  interval~301s  CV=0.105  orig_bytes 301-329  <-- CANDIDATE
  10.10.20.xx -> 203.0.113.15:443  n=18  interval~600s  CV=0.000  orig_bytes 900-900  <-- CANDIDATE (x7 hosts)
```

By hand, for one tuple:

```bash
jq -r 'select(.["id.resp_h"]=="192.0.2.77") | .ts' logs/conn.log | sort -n \
  | awk 'NR>1{print $1-p} {p=$1}'   # deltas ~ 273,282,309,...  mean ~301, low spread
```

**The decision.** The EDR beacon to `203.0.113.15` is **CV = 0.000** — *more* regular than the malicious
one. If you ranked by periodicity alone you would escalate the wrong host. You escalate `192.0.2.77` and
clear `203.0.113.15` by **corroboration**:

| Signal | `192.0.2.77` (C2) | `203.0.113.15` (EDR) |
|--------|-------------------|----------------------|
| destination rarity | 1 source (long tail) | 7 sources (common) |
| JA3 | `e7d705…` rare, 1 host | `a0e9f5…` common agent, 7 hosts |
| certificate | **self-signed**, 30-day, `CN=WIN-7K3D9F2.localdomain` | valid public CA, SAN matches SNI |
| `orig_bytes` | tiny + near-constant (301–329) | tiny + constant (benign agent) |

**Why not a content signature?** There is nothing to match inside TLS. Timing + corroboration is the right
tool; a signature can only pin *this* implant's JA3/IP after the fact (see Exercise 7).

---

## Exercise 4 — DNS: separate a tunnel from benign volume

```bash
python3 -I scripts/hunt.py --only dns
```

```
  [TUNNEL?] 10.10.20.52 -> *.updates-cache.example  n=28  avg_label=28.0  entropy=4.20  TXT/CNAME=28
  [NXDOMAIN] 10.10.20.52  18/55 queries NXDOMAIN (33%)
```

By hand:

```bash
# the tunnel: long, high-entropy first labels, one parent, TXT/CNAME
jq -r 'select(.query|test("updates-cache")) | .query' logs/dns.log | head
# the NXDOMAIN burst (DGA-style failed callbacks)
jq -r 'select(.rcode_name=="NXDOMAIN") | .["id.orig_h"]' logs/dns.log | sort | uniq -c
```

**Findings.** 28 `TXT`/`CNAME` queries from `10.10.20.52` to `*.sync.updates-cache.example`, first labels
~28 chars with entropy ~4.2 (random base32), plus an **18-query NXDOMAIN burst** from the same host (33% of
its DNS) — the DGA footprint. Same host as the beacon: the picture is converging on `10.10.20.52`.

**The two benign look-alikes you reject.**

- `10.10.20.45 → img00..img07.cdn.vendor.example`, **40 queries** — *high volume* but short, low-entropy
  labels and `A` records. Volume alone is a chatty CDN client, not a tunnel.
- `corp.example TXT v=spf1 …` — the record **type** (`TXT`) is not the signal; SPF/DKIM/DMARC are
  legitimate long TXT. The tunnel signal is *length + entropy + volume to one parent from one host*,
  together.

**Dead end.** Alerting on `qtype_name=="TXT"` alone drowns you in SPF/DKIM. Alerting on volume alone flags
the CDN client. Only the conjunction is specific.

---

## Exercise 5 — Exfiltration: direction, then reputation

```bash
python3 -I scripts/hunt.py --only exfil
```

```
  [UPLOAD] 10.10.30.20 -> 198.51.100.50  orig_bytes=1820000000 (1820 MB) outbound
  [UPLOAD] 10.10.30.20 -> 203.0.113.60   orig_bytes=900000000  (900 MB)  outbound
```

**The decision.** Both are large **outbound** uploads from the same file server (`orig_bytes ≫ resp_bytes`,
so uploads, not downloads). You separate them by **destination reputation + rarity**:

| | `198.51.100.50` (EXFIL) | `203.0.113.60` (BENIGN backup) |
|--|--------------------------|---------------------------------|
| SNI | `backup.archive-store.example` (look-alike) | `backup.corp-approved.example` (approved) |
| rarity (Ex.2) | 1 source, one-off, same day as the intrusion | known nightly target |
| JA3 / cert | odd JA3 `72a589…`, generic cert | browser JA3, valid CA |
| timing | right after the lateral movement | the regular nightly window |

So `10.10.30.20 → 198.51.100.50` (~1.82 GB) is the exfil; the 900 MB to `203.0.113.60` is the approved
backup. **Why a content IDS cannot see it:** the transfer is inside TLS, so upload *volume* is only visible
in flow/NetFlow (`orig_bytes`), not in any payload signature.

**Pivot.** The exfil source `10.10.30.20` is exactly the server patient zero moved to in Exercise 6 — the
chain is closing.

---

## Exercise 6 — Lateral movement: new east-west pairs

```bash
python3 -I scripts/hunt.py --only eastwest
```

```
  baseline learned from first 60% of the window: 8 pair(s)
  [NEW PAIR] 10.10.20.52 -> 10.10.10.10:445   service=smb   conn_state=SF
  [NEW PAIR] 10.10.20.52 -> 10.10.30.20:5985  service=http  conn_state=SF   (WinRM)
  [NEW PAIR] 10.10.20.52 -> 10.10.30.20:3389  service=-     conn_state=SF   (RDP)
```

**Reasoning.** The benign baseline has workstations talking to the file server on **445** (file shares) and
the admin jump host `10.10.10.50` doing **RDP** to servers — those are learned and *not* flagged. What is
new: a **finance workstation** (`10.10.20.52`) initiating **SMB to the Domain Controller**, and **WinRM +
RDP to the file server** — classic hands-on-keyboard pivot (T1021). It connects the two halves of the
intrusion: the beacon/DNS host is also the host that reached the server that then exfiltrated.

**Sensor-placement note (required).** This hunt is only possible with a sensor **between** the segments
(inter-VLAN span/tap, or host/flow logs from the servers). A single Internet-egress tap — the most common
real deployment — would see the beacon and the exfil but be **blind to this east-west movement**. If your
environment lacks inter-segment visibility, this finding is a *blind spot*, not a clean result — say so.

**Dead end.** A naïve "alert on any RDP" misfires on the legitimate jump host. The signal is a **new** pair
against a learned baseline, and specifically a workstation acting like an admin.

---

## Exercise 7 — Suspicious TLS: JA3 stack + certificate

```bash
python3 -I scripts/hunt.py --only ja3
python3 -I scripts/hunt.py --only x509
```

```
  ja3=e7d705a3286e19ea42f587b344ee6865  conns=20 hosts=1  sni=telemetry.cdn-content.example  <-- RARE
  [SUSP CERT] used in 20 session(s) to 192.0.2.77  sni=telemetry.cdn-content.example
     subject=CN=WIN-7K3D9F2.localdomain  issuer=CN=WIN-7K3D9F2.localdomain  self_signed=True  validity=30d
```

By hand (the ssl→x509 join):

```bash
# find the cert fuid used toward the C2, then look it up in x509.log
jq -r 'select(.["id.resp_h"]=="192.0.2.77") | .cert_chain_fuids[0]' logs/ssl.log | head -1
jq -r --arg f "F0000000000011" 'select(.fuid==$f)' logs/x509.log   # fuid will vary; use the one above
```

**Findings.** JA3 `e7d705…` is used by **one** host (`10.10.20.52`) for **one** destination — the odd one
out in the stack. The cert behind `192.0.2.77` is **self-signed** (issuer == subject), **30-day** validity,
with a **Windows machine-name CN** (`CN=WIN-7K3D9F2.localdomain`) — none of which a real CDN would present.
Three independent corroborating signals on the same host seal the beacon finding.

**Signature vs. analytic (reading `suricata/hunt.rules`).** Pick the self-signed-cert rule (sid 8100004):
it is **signature-ish** and generalises moderately (many C2 use self-signed certs), but must be allowlisted
for appliances/dev that legitimately self-sign. The JA3 pin (8100003) and the C2-IP rule (8100005) are
**one-campaign signatures** — precise but useless against the next actor. The beacon-timing detection is an
**analytic** (no signature can express "every ~300s"). Over the benign Path B pcap all rules load and none
fire — the correct result.

**JA3 honesty.** JA3 is weakened by TLS 1.3 GREASE/ECH and client randomisation; treat it as corroboration,
not proof. JA4+ is the modern successor.

---

## Exercise 8 (capstone) — The hunt report

A model report. Yours should contain all five parts.

**1. Narrative (time order).** `10.10.20.52` (FIN-WS-07) first pulled a small file from a rare host
`203.0.113.200` (stager), then began a **self-signed-TLS HTTPS beacon** to `192.0.2.77` every ~300s (JA3
`e7d705…`). The same host ran a **DNS tunnel** (28 TXT/CNAME to `*.sync.updates-cache.example`) and a DGA
NXDOMAIN burst against the resolver. It then **moved laterally** — SMB to the DC `10.10.10.10`, and WinRM +
RDP to the file server `10.10.30.20`. From that pivoted file server the actor **exfiltrated ~1.82 GB** over
TLS to a rare host `198.51.100.50`.

**2. Findings table.**

| Behaviour | Host(s) | Evidence field | MITRE |
|-----------|---------|----------------|-------|
| HTTPS C2 beacon | 10.10.20.52 → 192.0.2.77 | inter-arrival CV ~0.10; rare JA3; self-signed cert | T1071.001 |
| DNS tunnel | 10.10.20.52 → resolver → `*.updates-cache.example` | 28 TXT/CNAME, label len 28, entropy 4.2 | T1071.004 / T1572 |
| DGA callbacks | 10.10.20.52 | 18 NXDOMAIN (33%) | (C2 infra) |
| Lateral movement | 10.10.20.52 → 10.10.10.10:445, 10.10.30.20:5985/3389 | new east-west pairs | T1021.001/.002/.006 |
| Exfiltration | 10.10.30.20 → 198.51.100.50 | `orig_bytes` 1.82 GB outbound, rare dst | T1041 |

**3. Ruled out (with corroboration).** EDR beacon to `203.0.113.15` — common dst + common JA3 + valid CA
cert (periodic but benign). Backup to `203.0.113.60` — approved/known dst, valid cert (big but benign).
`img*.cdn.vendor.example` DNS — high volume but short, low-entropy `A` records. `corp.example` SPF `TXT` —
record type is not a signal.

**4. Durable detections + controls.** *Detections:* (a) analytic — beacon interval-CV scoring to rare dsts
(generalises); (b) analytic — DNS label-entropy/volume + NXDOMAIN rate; (c) flow analytic — `orig_bytes`
to non-allowlisted external over threshold; plus pinned Suricata sids 8100001–8100006 for the known
indicators. *Controls:* egress default-deny (defeats C2/exfil), force+log enterprise DNS and block direct 53
(defeats tunnel), segment + monitor east-west (defeats/【exposes】lateral movement).

**5. TLP + visibility.** Mark the report **TLP:AMBER** (actionable host/indicator detail for the org and its
defenders, not for public release) per Module 03. Visibility gaps to state plainly: encrypted payloads were
never inspected (metadata only); the east-west finding assumes inter-segment sensor coverage; JA3 is
corroborating, not conclusive.

---

## Self-check quiz

1. What does a **low coefficient of variation** in a connection's inter-arrival times indicate, and why is a
   low CV *not* sufficient to call C2?
2. Which Zeek field tells you a transfer is an **upload** vs. a download, and why is upload volume invisible
   to a content-matching IDS over TLS?
3. Give the three DNS signals that *together* indicate tunnelling, and name a benign source for each signal
   on its own.
4. In long-tail / least-frequency analysis, why is a **rare** external destination a prioritiser rather than
   a verdict?
5. You see an internal workstation opening `445` to a domain controller for the first time today. What
   analytic surfaced it, and what sensor-placement assumption did it depend on?
6. Why is a pinned **JA3 signature** for this implant a weak durable detection, and what should accompany it?
7. Name the three honesty limits stated throughout the module and give one consequence of each for a hunt.
8. Map each campaign behaviour (beacon, DNS tunnel, lateral movement, exfil) to its MITRE technique ID.

### Answers

1. It means the callbacks are **highly regular** (periodic) — a beacon shape. It is insufficient because a
   legitimate EDR/update agent can be *perfectly* periodic (CV = 0.000 in the lab, more regular than the
   malware). You confirm with corroboration: rare destination, rare JA3, self-signed cert.
2. **`orig_bytes`** (bytes the originator sent). Inside TLS the payload is encrypted, so a signature engine
   sees no content; only the flow record's byte counts reveal the volume and direction.
3. **Long/odd label length**, **high label entropy**, and **high query volume to one parent domain** (plus,
   often, a high NXDOMAIN rate for DGA). Benign singles: a long label can be a CDN hash; high entropy can be
   a cache-busting token; high volume can be a chatty CDN client; `TXT` can be SPF/DKIM.
4. Because an enterprise's long tail is full of *benign* one-offs (a vendor portal one user visits). Rarity
   raises a destination for review; you still need reputation/behaviour corroboration to convict.
5. The **new east-west pair** (baseline-deviation) analytic. It depends on a sensor **between** the
   segments (inter-VLAN tap/span or host/flow logs); a single egress tap is blind to east-west traffic.
6. It only matches **this** implant's fingerprint; the next campaign changes it, and TLS 1.3/GREASE/ECH can
   erase JA3 entirely. Accompany it with a behavioural **analytic** (timing/volume) that does not depend on
   a specific indicator.
7. (a) **Encrypted payload** — you hunt on metadata, so content-based conclusions are off the table. (b)
   **Sensor placement** — a hunt you cannot run may be a blind spot, not a clean result. (c) **JA3
   fragility** — never convict on a fingerprint alone.
8. Beacon → **T1071.001**; DNS tunnel → **T1071.004 / T1572**; lateral movement → **T1021** (.001 RDP,
   .002 SMB, .006 WinRM); exfil → **T1041**.
