# Answers: Ransomware, DDoS, and Availability

Course: SEC-100 (Cybersecurity Essentials) · Module 29 · Level 100

Worked solutions for every lab exercise, with the reasoning and the dead ends worth knowing. All commands
run from the `lab/` directory and use only the standard library and shell basics. Nothing here is malware;
the "hit" is the reversible benign stand-in in `simulate_hit.py`.

A filled-in `submission.json` that passes all eleven checks looks like this (work it out yourself first):

```json
{
  "affected_files": ["README.txt","docs/config.ini","docs/handbook.md","records/customers.csv","records/ledger.csv","records/new_order_0601.csv"],
  "recovery_marker": "R3STORE-OK-7F3A2C",
  "lost_file": "records/new_order_0601.csv",
  "rpo_minutes": 480,
  "rto_minutes": 240,
  "top_source_ip": "203.0.113.77",
  "peak_rpm": 150,
  "flood_endpoint": "/search",
  "attack_type": "application-layer",
  "ddos_marker": "DR-FAILOVER-9K42"
}
```

---

## Part A — Backup-and-recovery drill

### Exercise 1 — Know your good state

```bash
find data/backup -type f | sort
find data/production -type f | sort
diff -rq data/backup data/production
```

`diff -rq` reports exactly one difference: `records/new_order_0601.csv` is **Only in data/production**.
That file was saved at 08:30 — *after* the 01:00 backup — so the backup has never seen it. Reading the
backup ledger:

```bash
cat data/backup/records/ledger.csv
```

shows a row `2026-05-30,ACC-SYS,0.00,R3STORE-OK-7F3A2C` — the marker you will recover in Exercise 3.

**Reasoning:** the whole drill turns on the difference between *what the backup holds* and *what was live*.
That one extra file is your eventual RPO data-loss, so spotting it now sets up Exercises 4 and 5.

### Exercise 2 — Detonate the simulation and detect the damage

Read `simulate_hit.py`'s header first — it tells you it XORs with key `0x5A`, renames to `.locked`, drops a
labelled note, and refuses to run outside `data/production/`. Then:

```bash
python3 simulate_hit.py
# [sim] locked 6 files under data/production/ and dropped READ_ME_RECOVERY.txt
find data/production -name '*.locked' | sort
```

Strip the `.locked` suffix to get the original paths. Six files were affected:

```
README.txt
docs/config.ini
docs/handbook.md
records/customers.csv
records/ledger.csv
records/new_order_0601.csv
```

Put those in `affected_files`. The dropped `READ_ME_RECOVERY.txt` is the attacker's note, **not** one of
your files, so it is not in the list.

A quick scripted way to produce the list:

```bash
find data/production -name '*.locked' | sed 's#data/production/##; s#\.locked$##' | sort
```

**Reasoning:** detection in a real incident is the same idea — a single process produced a wave of new
`.locked` files in a short window. That mass-rename burst is the behavioural signature EDR alerts on
(ATT&CK T1486). Here you detect it by enumeration.

### Exercise 3 — Restore from the clean backup

Real ransomware can't be reversed, so you recover from the known-good copy:

```bash
cp -R data/backup data/restored
cat data/restored/records/ledger.csv | grep ACC-SYS
# 2026-05-30,ACC-SYS,0.00,R3STORE-OK-7F3A2C
```

Record `recovery_marker` = `R3STORE-OK-7F3A2C`. `check.py` confirms `data/restored/` matches the backup
file-for-file (by SHA-256) and that the marker is correct.

**Dead end worth knowing:** `simulate_hit.py --reverse` *would* undo this particular simulation, because
the stand-in uses a public, reversible XOR. **Do not build that habit.** Real ransomware uses strong
crypto with a key you never get; the only reliable recovery is a clean backup the attacker could not reach.
That is the single most important lesson of the module.

### Exercise 4 — Account for what the backup can't save

```bash
diff -rq data/backup data/restored     # identical: restore was faithful
# the file the backup never had:
ls data/production/records/ | grep new_order     # new_order_0601.csv.locked
```

`records/new_order_0601.csv` existed only in production and is not in the backup, so restoring cannot bring
it back — it is the real data-loss of this incident. Record `lost_file` = `records/new_order_0601.csv`.

**Reasoning:** this is RPO made tangible. The business lost every change made between the last backup
(01:00) and the hit (09:00). Here that is a single order file; in a real shop it could be hours of
transactions. Shrinking that window (more frequent backups/replication) is how you improve RPO.

### Exercise 5 — Compute RTO and RPO

From `data/incident.txt`:

```
01:00  Last successful nightly backup completed and verified
09:00  Ransomware detonates; file encryption begins (OUTAGE START)
13:00  Restore complete, data verified, service back online (RECOVERY)
```

- **RPO** = outage start − last good backup = 09:00 − 01:00 = **8 hours = 480 minutes**. (Up to 8 hours of
  data was at risk; the realised loss was `new_order_0601.csv`.)
- **RTO** = service restored − outage start = 13:00 − 09:00 = **4 hours = 240 minutes**. (The business was
  down for 4 hours.)

Record `rpo_minutes` = 480 and `rto_minutes` = 240.

**What they mean to the business:** RPO 480 min says "we can lose up to eight hours of work with nightly
backups — if that's too much, back up more often." RTO 240 min says "a from-backup restore keeps us down
for four hours — if that's too long, we need warm standby or faster restore tooling."

**Common mistake:** swapping the two, or measuring RTO from *detection* (09:20) instead of *outage start*
(09:00). The downtime the business feels begins when the service actually stopped, not when you noticed.

---

## Part B — DDoS-resilience analysis

### Exercise 6 — Identify the flood and recover the DR marker

**Top talkers:**

```bash
awk '{print $1}' logs/access.log | sort | uniq -c | sort -rn | head
#    750 203.0.113.77
#     41 198.51.100.23
#     37 198.51.100.24
#     ...
```

`203.0.113.77` sent **750** requests — an order of magnitude more than any legitimate client, which sit in
the 20–40 range. That is the flood source: `top_source_ip` = `203.0.113.77`.

**Peak requests per minute for that source:**

```bash
grep '^203.0.113.77 ' logs/access.log \
  | sed -E 's#.*\[[0-9]+/[A-Za-z]+/[0-9]+:([0-9]{2}:[0-9]{2}):[0-9]{2}.*#\1#' \
  | sort | uniq -c | sort -rn | head
#    150 09:00
#    150 09:01
#    150 09:02
#    150 09:03
#    150 09:04
```

A steady **150 requests/minute** from one client — `peak_rpm` = 150. (The grader allows ±2.) Equivalent in
Python:

```python
import re, collections
c = collections.Counter()
for ln in open("logs/access.log"):
    if ln.startswith("203.0.113.77 "):
        c[re.search(r":(\d\d:\d\d):\d\d ", ln).group(1)] += 1
print(c.most_common(3))   # [('09:00', 150), ('09:01', 150), ('09:02', 150)]
```

**Endpoint and signature:**

```bash
grep '^203.0.113.77 ' logs/access.log | awk '{print $7}' | sed 's/?.*//' | sort | uniq -c
#    750 /search
grep '^203.0.113.77 ' logs/access.log | grep -o '"python-requests/2.31"' | head -1
grep '^203.0.113.77 ' logs/access.log | awk '{print $9}' | sort | uniq -c   # mix of 200 and 503
```

Every flood request hits `/search` (path only → `flood_endpoint` = `/search`), all from a scripted
`python-requests` User-Agent, with a rising share of `503`s as the origin strains.

**Classification:** one source, valid-looking HTTP requests against a single *expensive* endpoint, modest
total volume — this is an **application-layer / Layer-7 flood**, not a volumetric or protocol attack. A
volumetric attack would saturate the link (you'd see it on bandwidth graphs, not necessarily in app logs);
a protocol attack (e.g. SYN flood) would show at the TCP layer, not as completed HTTP requests. Record
`attack_type` = `application-layer` (`layer7`, `l7`, `http-flood` also accepted).

**Recover the DR marker:** filter *out* the flood source and look at the remaining low-volume traffic for
the internal ops request:

```bash
grep -v '^203.0.113.77 ' logs/access.log | grep '/internal/'
# 198.51.100.10 ... "GET /internal/dr-status?marker=DR-FAILOVER-9K42 HTTP/1.1" 200 128 "-" "ops-healthcheck/1.4"
```

Record `ddos_marker` = `DR-FAILOVER-9K42`.

**Reasoning / dead end:** if you had blocked traffic purely by volume without inspecting it, you might have
swept up legitimate clients, and you'd never have seen that the marker request came from a *legitimate* ops
host (`198.51.100.10`), not the attacker. Triage is *identify precisely, then mitigate* — not "block
everything that's busy."

Grade both parts:

```bash
python3 check.py
# [PASS] A1 ... [PASS] B5 ...
# Score: 11/11
```

### Exercise 7 — Capstone resilience brief (model answer)

> **Incident brief — Northwind Labs, 2026-06-01**
>
> **Ransomware (file share).** A ransomware detonation at 09:00 encrypted six files on the production
> share. We detected the mass-rename activity, isolated the host, and restored from the 01:00 nightly
> backup; service was verified back online at 13:00. **RTO = 240 min (4 h) downtime; RPO = 480 min (8 h)
> data-at-risk.** One file saved after the backup (`new_order_0601.csv`) could not be recovered — our
> realised data loss. The two controls that would most improve these numbers: **(1) more frequent
> backups/replication** to shrink the 8-hour RPO, and **(2) an immutable, isolated backup plus a tested
> warm-restore procedure** to shrink the 4-hour RTO and guarantee the backup itself survives the attack.
> Prevention priorities upstream: MFA on all remote access and prompt patching of internet-facing systems.
>
> **DDoS (website).** An **application-layer (Layer-7) flood** hit the site from 09:00. A single source,
> **203.0.113.77**, sent ~**150 requests/minute** (750 total) against the expensive **`/search`** endpoint
> with a scripted `python-requests` client, driving 503 errors. Recommended mitigations: **(1) rate-limit
> per-source and block the offending IP at a WAF**, **(2) put `/search` behind caching/a challenge
> (CAPTCHA or JS check) via a CDN**, and **(3) hide the origin behind the CDN edge**. If the attack
> escalated to **volumetric**, we would additionally need **upstream scrubbing/anycast**, because the
> traffic would exceed our own link before it ever reached the WAF.
>
> **On paying.** Paying the ransom is **not** part of our plan: it may not restore data, it does not
> un-leak anything already stolen, it funds further attacks, and it may be unlawful. Our recovery relies on
> tested, isolated backups instead.

---

## Self-check quiz

Answers follow each question.

1. **Which pillar of the CIA triad do both ransomware and DDoS primarily attack?**
   *Availability.* (Ransomware also hits integrity, and — once attackers steal data first — confidentiality.)

2. **Why can't you just decrypt ransomware-encrypted files yourself?**
   They are encrypted with strong cryptography using a key only the attacker holds. Brute force is
   infeasible; recovery comes from clean backups, not from reversing the encryption.

3. **What is double extortion, and why do backups alone not fully defeat it?**
   Attackers steal a copy of the data *before* encrypting and threaten to publish it. Backups restore your
   operations but cannot un-leak data that has already been exfiltrated — the confidentiality breach stands.

4. **In the RaaS model, what does an Initial Access Broker (IAB) provide?**
   A ready-made foothold into a victim — e.g. valid VPN/RDP credentials or a web shell — sold to affiliates
   who then run the ransomware.

5. **Give the three broad categories of DDoS attack and what each exhausts.**
   Volumetric (raw bandwidth), protocol (connection-state/memory, e.g. SYN flood), application-layer/Layer-7
   (server CPU/app resources via valid-looking requests).

6. **What are reflection and amplification in a DDoS, and what network control curbs them?**
   Reflection spoofs the victim's IP so third-party servers send replies *to the victim*; amplification
   picks protocols where a small request yields a large reply. **Anti-spoofing ingress filtering (BCP
   38 / RFC 2827)** curbs both.

7. **Define RTO and RPO, and say which investment each drives.**
   RTO = maximum acceptable downtime → drives recovery *speed* (warm/hot standby, fast restore). RPO =
   maximum acceptable data loss (in time) → drives backup/replication *frequency*.

8. **State the 3-2-1 backup rule and why "immutable" is added to it for ransomware.**
   3 copies of data, on 2 different media, with 1 off-site/offline. Immutable (write-once) backups can't be
   encrypted or deleted even by a compromised admin account, so the recovery copy survives the attack.

9. **Why is "pay the ransom" not treated as a recovery plan?**
   Decryptors often fail or are incomplete, paying does not un-leak stolen data, it funds and re-targets
   you, and it may be illegal. The engineering goal is to make recovery from backups faster and cheaper
   than paying.

10. **In the lab, you lost `new_order_0601.csv` even after a perfect restore. Which metric does that loss
    correspond to, and how would you reduce it?**
    RPO — it was created after the last backup, inside the data-at-risk window. Reduce it by backing up or
    replicating more frequently (shrinking the window between backups).
