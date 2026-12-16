# Answers: Threat Hunting with IoCs — TH-200 Capstone

Course: TH-200, Module 06 (final module)

> Worked solutions for the capstone hunt. All data is synthetic. A reference
> hunt report is in `solution/hunt-report.md`. Commands assume you are in
> `lab/scripts/` unless noted.

## Exercise 1 — Baseline the IoC list

`intel/iocs.csv` holds **16** indicators:

| Type | Count | Pyramid level |
|------|-------|---------------|
| sha256 | 4 | Hash (trivial) |
| md5 | 1 | Hash (trivial) |
| ipv4 | 4 | IP (easy) |
| domain | 3 | Domain (annoying) |
| url | 1 | Network artifact |
| filepath | 1 | Host artifact |
| regkey | 1 | Host artifact |
| mutex | 1 | Tool (tough) |

The three flagged entries and the expected outcome:

- `203.0.113.15` — **hits but benign** (false positive to reject).
- `0ff5ecabab…` (MD5) — **no hit** (rotated loader → IoC decay).
- `0ff5ecdeadbeef…` (SHA-256) — **no hit** (unrelated old campaign).

Everything else should hit and be real. Note there are *no* TTP-level
indicators in the list — you must derive those yourself in Exercises 4–5.

## Exercise 2 — Sweep the environment

```bash
python3 -I ioc_sweep.py --iocs ../intel/iocs.csv --telemetry ../telemetry
```

Result: **14 indicators hit, 2 produced no hits**, across 219 records in 7
files. `192.0.2.77` appears in **four** files: `edr_netconn.json`,
`net_conn.json`, `net_dns.json`, `net_ssl.json` (43 records total — the beacon
series plus its DNS/TLS setup, seen by both the endpoint and the network
sensor). The two misses are the rotated MD5 and the unrelated SHA-256 from
Exercise 1 — exactly as predicted. **None of the real file hashes decayed**;
they hit in `edr_file.json`/`edr_process.json`.

## Exercise 3 — Confirm hits and reject the false positive

```bash
python3 -I ioc_sweep.py --verbose | less
```

| Indicator | Host(s) | Enrichment | Verdict |
|-----------|---------|-----------|---------|
| `0ff5ec11…` update_check.exe | FIN-WS-07 | written by powershell, then executed | TP |
| `0ff5ec22…` svchost32.exe | FIN-WS-07, FS-01 | implant; beacons to C2 | TP |
| `0ff5ec33…` loot.7z | FS-01 | archive of the finance share | TP |
| `192.0.2.77` | FIN-WS-07 only | **1 host**, self-signed cert, rare JA3, ~300 s | TP (C2) |
| `198.51.100.50` | FS-01 only | 1.28 GB outbound, one-off dst | TP (exfil) |
| `203.0.113.200` | FIN-WS-07 only | stager download host | TP |
| `telemetry.cdn-content.example` | FIN-WS-07 | C2 SNI (self-signed) | TP |
| `sync.updates-cache.example` | FIN-WS-07 | long high-entropy DNS labels | TP |
| `cdn.pkg-mirror.example` | FIN-WS-07 | stager host | TP |
| `/pkg/update_check.exe` | FIN-WS-07 | stager URI in the PS command line | TP |
| `\Users\Public\svchost32.exe` | FIN-WS-07, FS-01 | implant path | TP |
| `…\Run\WindowsUpdateCheck` | FIN-WS-07 | autostart persistence | TP |
| `Global\a7f3c2-wuc-lock` | FIN-WS-07 | implant mutex in the command line | TP |
| **`203.0.113.15`** | **all 4 hosts** | **80 records, 600 s interval, VALID CA cert, common agent JA3** | **FALSE POSITIVE** |

**Why `203.0.113.15` is rejected (≥2 enrichment facts):** it is contacted by
*every* host (not one), on a steady 600 s cadence, with a **valid CA
certificate** and the **common** managed-agent JA3 — the fingerprint of the
organisation's EDR telemetry cloud, not an implant. Compare `192.0.2.77`: a
**single** host, a **self-signed** cert, a **rare** JA3, ~300 s with jitter. Same
"periodic beacon" shape, opposite verdict — the feed entry is stale/mislabelled
and should be reported back to the source (Module 03 feedback loop).

## Exercise 4 — Pivot from the IoC to the process and parent tree

```bash
grep 192.0.2.77 ../telemetry/edr_netconn.json | head -1
# -> host 10.10.20.52, pid 1024, image C:\Users\Public\svchost32.exe
```

Walk the `ppid` chain in `edr_process.json` upward from pid 1024:

```
OUTLOOK.EXE (1014)                                 Initial Access  T1566.001
  └ WINWORD.EXE (1016)                             User Execution  T1204.002
      └ cmd.exe (1018)                             Command/Script  T1059.003
          └ powershell.exe (1020)  -enc -w hidden  PowerShell      T1059.001
              └ update_check.exe (1022)            Ingress Tool    T1105
                  └ svchost32.exe (1024)  <-- C2   Masquerading    T1036.005
                      ├ reg.exe (1026)   Run key   Persistence     T1547.001
                      └ cmd.exe (1028/1030/1032)   Discovery       T1087.002/T1018
```

Network tells you *that* `10.10.20.52` beaconed to `192.0.2.77`; the endpoint
tells you *which process* (`svchost32.exe`, pid 1024) and its entire ancestry
back to the phishing email. That is the core IoC→process pivot.

## Exercise 5 — Pivot from atomic IoC up to a TTP

The Run-value IoC is `…\Run\WindowsUpdateCheck`. The durable version of that
finding is the **behaviour**: *a process executing from a world-writable
directory (`C:\Users\Public`, `ProgramData`, `Temp`) writes an autostart
(`Run`/`RunOnce`) registry value.* That is exactly
`rules/wulfpack_persistence.sigma.yml`.

It still fires if the adversary changes the implant's **hash, C2 IP, file name
and the Run-value name**, because none of those appear in the rule — it keys on
*where the writing process runs from* + *that it created an autostart entry*.

Two detections from this intrusion that survive IoC decay, and when each breaks:

1. **Office app → shell interpreter** (`WINWORD.EXE → cmd/powershell`). Breaks
   only if the actor abandons macro-based execution entirely (e.g. switches to a
   signed-binary proxy / LOLBin chain).
2. **World-writable-path process writes a Run key** (the Sigma rule above).
   Breaks only if the actor moves persistence to a different mechanism (service,
   scheduled task, WMI subscription) *and* runs from a trusted directory.

Both cost the adversary real re-engineering — the point of climbing the Pyramid
of Pain.

## Exercise 6 — Follow the pivot to the second host and the impact

New east-west pairs from `FIN-WS-07` (absent from the baseline) in
`net_conn.json`: `10.10.20.52 → 10.10.10.10:445` (DC SMB),
`10.10.20.52 → 10.10.30.20:445` (FS-01 SMB / admin$ copy) and
`10.10.20.52 → 10.10.30.20:5985` (WinRM). Follow the WinRM to `FS-01`:

```bash
grep '"host": "10.10.30.20"' ../telemetry/edr_process.json
```

On `FS-01`: `wsmprovhost.exe → powershell.exe (pid 1034)` (remote exec,
T1021.006) → `7z.exe` archives `\\FS-01\Finance\*` into `loot.7z` (Collection,
T1560.001). Exfil in `edr_netconn.json`:

```
10.10.30.20  pid 1034 powershell.exe -> 198.51.100.50:443  bytes_sent=1,280,000,000
```

**Exfil = 1.28 GB outbound (upload) from FS-01 to a one-off external host
`198.51.100.50`** (T1041). Two **impact** actions follow: `vssadmin.exe delete
shadows /all /quiet` (**Inhibit System Recovery, T1490**) and the creation of
`C:\Users\Public\HOW_TO_DECRYPT.txt` (ransom note, **Impact / T1486**).

## Exercise 7 — Capstone report

See `solution/hunt-report.md` for the full worked report. Its kill chain:

```
FIN-WS-07 (10.10.20.52, ecorp\jmorales)
  T1566.001  phishing .docm (Invoice_0417.docm) opened from Outlook
  T1204.002  WINWORD.EXE executes the macro
  T1059.001  cmd -> powershell -enc -w hidden
  T1105      downloads update_check.exe from cdn.pkg-mirror.example (203.0.113.200)
  T1036.005  drops/renames to C:\Users\Public\svchost32.exe
  T1547.001  HKCU\...\Run\WindowsUpdateCheck + mutex Global\a7f3c2-wuc-lock
  T1071.001  HTTPS beacon to 192.0.2.77 (self-signed, rare JA3, ~300s)
  T1071.004  DNS signalling to sync.updates-cache.example
  T1087.002/T1018  whoami /groups, net group "Domain Admins", nltest /dclist
  T1021.002/006    SMB + WinRM to FS-01 (10.10.30.20) and DC01 (10.10.10.10)
FS-01 (10.10.30.20)
  T1021.006  wsmprovhost -> powershell (remote exec)
  T1560.001  7-Zip archives the finance share to loot.7z
  T1041      1.28 GB exfil to 198.51.100.50
  T1490      vssadmin delete shadows /all /quiet
  T1486      HOW_TO_DECRYPT.txt dropped
```

Confirmed IoCs: all 13 true positives above. Rejected: `203.0.113.15` (benign
EDR cloud). Decayed/irrelevant and retired: the rotated MD5 and the unrelated
SHA-256. Recommendations: deploy the 13 atomic IoCs as **expiring tripwires**;
operationalise the **TTP detections** (Office→shell, Run-key-from-public-path,
anomalous finance→server SMB/WinRM, `vssadmin delete shadows`); apply the
mitigations from `content.md` (macro blocking, PowerShell constraint, egress
filtering, admin tiering/segmentation, shadow-copy protection).

## Self-check quiz

1. **Why do hashes and IPs sit at the bottom of the Pyramid of Pain?**
   Because they are trivial for an adversary to change — recompile for a new
   hash, rotate a VPS for a new IP — so they decay fastest.

2. **A fresh threat-intel IP matches traffic from 50 of your hosts on a regular
   interval. Escalate or enrich first?**
   Enrich first. Broad, regular, valid-cert traffic from many hosts is far more
   likely a shared legitimate service (the `203.0.113.15` trap). A hit is a lead,
   not a verdict.

3. **What does "no hit" tell you about an environment?**
   Only that the *specific* indicator was not observed. The adversary may have
   rotated it; "no hit" is not "not compromised."

4. **Which format matches events/logs, which matches files/memory, and which
   ships indicators between orgs?**
   Sigma → events/logs; YARA → files/memory; STIX over TAXII → sharing.

5. **Starting from the confirmed C2 IP, name two pivots that widen the
   investigation.**
   IP→process/host (via `edr_netconn`), then process→parent tree and
   process→siblings (via `ppid`); and host→host via the new east-west pairs.

6. **Give one atomic IoC and the TTP-level detection it should graduate into.**
   The Run-value name `WindowsUpdateCheck` → "process in a world-writable path
   writes an autostart key" (the shipped Sigma rule).

7. **Why is the exfil detection in this lab an analytic rather than a
   signature?**
   The content is TLS-encrypted; only the *volume and direction* (large
   `bytes_sent` to a one-off external dst) reveal it — a flow analytic, not a
   payload signature.

8. **What two impact actions indicate ransomware intent on FS-01, and their
   ATT&CK IDs?**
   `vssadmin delete shadows` (T1490, Inhibit System Recovery) and dropping
   `HOW_TO_DECRYPT.txt` (T1486, Data Encrypted for Impact).

9. **How should confirmed atomic IoCs be deployed so they don't cause future
   false positives?**
   As watchlist tripwires tagged with an **expiry/review date**, so decayed
   indicators are retired rather than left to alert on reassigned infrastructure.

10. **One sentence: why hunt with IoCs at all if TTPs are more durable?**
    IoCs are fast, cheap and shareable — they get you to the thread quickly; you
    then pivot up the pyramid to a detection that outlives them.
