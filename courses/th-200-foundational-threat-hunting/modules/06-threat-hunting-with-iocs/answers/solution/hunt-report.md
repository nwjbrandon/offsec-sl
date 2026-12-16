# Threat Hunt Report — WULFPACK intrusion (TLP:AMBER)

**Classification:** TLP:AMBER · **Author:** Example Corp Threat Hunting Team ·
**Date:** 2026-12-16 · **Status:** Confirmed intrusion — handed to IR

> Reference solution for the TH-200 Module 06 capstone. All data is synthetic
> (RFC 1918 / RFC 5737 addressing, `*.example` domains, `0ff5ec`-marked hashes).

## 1. Executive summary

Acting on a partner SOC brief for the WULFPACK intrusion set, we swept Example
Corp's endpoint and network telemetry against 16 supplied indicators. We
confirmed an active, hands-on-keyboard intrusion: a finance workstation
(`FIN-WS-07`) was compromised via a phishing document, established persistence
and HTTPS command-and-control, moved laterally to the file server (`FS-01`), and
exfiltrated ~1.28 GB of finance data before deleting shadow copies and staging a
ransom note. Thirteen indicators were confirmed as true positives; one
(`203.0.113.15`) was a benign endpoint-security telemetry endpoint mislabelled
by the feed and was rejected; two indicators had decayed and were retired. We
recommend immediate IR containment and the detection/mitigation program in §6.

## 2. Scope, data sources and tasking

- **Scope:** Example Corp `10.10.0.0/16` — workstation, server and core subnets.
- **Data sources:** EDR process/file/registry/network telemetry and
  network-sensor DNS/TLS/flow logs (`lab/telemetry/`, 219 records, 7 files).
- **Tasking:** sweep the WULFPACK IoC list (`lab/intel/iocs.csv`), confirm hits,
  reject false positives, pivot to TTPs, and reconstruct the intrusion.
- **Method:** IoC sweep (`ioc_sweep.py`) → enrichment → endpoint/network pivot →
  kill-chain reconstruction.

## 3. Confirmed findings — kill chain with ATT&CK

| # | Time (rel) | Host | Activity | Evidence | ATT&CK |
|---|-----------|------|----------|----------|--------|
| 1 | T+0 | FIN-WS-07 | `Invoice_0417.docm` opened from Outlook | edr_process/file | T1566.001 |
| 2 | T+10s | FIN-WS-07 | `WINWORD.EXE → cmd.exe` (macro) | edr_process ppid tree | T1204.002 |
| 3 | T+15s | FIN-WS-07 | `powershell -enc -w hidden` | edr_process | T1059.001 |
| 4 | T+20s | FIN-WS-07 | downloads `update_check.exe` from `cdn.pkg-mirror.example` (203.0.113.200) | edr_netconn, net_dns/ssl | T1105 |
| 5 | T+45s | FIN-WS-07 | drop/rename to `C:\Users\Public\svchost32.exe` | edr_file (sha256 `0ff5ec22…`) | T1036.005 |
| 6 | T+50s | FIN-WS-07 | Run key `WindowsUpdateCheck` + mutex `Global\a7f3c2-wuc-lock` | edr_registry, edr_process | T1547.001 |
| 7 | T+10m | FIN-WS-07 | HTTPS beacon to `192.0.2.77` (self-signed, rare JA3, ~300 s) | net_ssl/conn, edr_netconn | T1071.001 |
| 8 | T+26m | FIN-WS-07 | DNS signalling to `sync.updates-cache.example` | net_dns | T1071.004 |
| 9 | T+22m | FIN-WS-07 | `whoami /groups`, `net group "Domain Admins"`, `nltest /dclist` | edr_process | T1087.002, T1018 |
| 10 | T+53m | FIN-WS-07 | SMB+WinRM to `FS-01` and SMB to `DC01` (new east-west) | net_conn, edr_netconn | T1021.002, T1021.006 |
| 11 | T+56m | FS-01 | `wsmprovhost.exe → powershell.exe` (remote exec) | edr_process | T1021.006 |
| 12 | T+57m | FS-01 | `7z.exe` archives finance share → `loot.7z` (`0ff5ec33…`) | edr_process/file | T1560.001 |
| 13 | T+67m | FS-01 | 1.28 GB exfil to `198.51.100.50:443` | edr_netconn, net_conn/ssl | T1041 |
| 14 | T+100m | FS-01 | `vssadmin delete shadows /all /quiet` | edr_process | T1490 |
| 15 | T+102m | FS-01 | `HOW_TO_DECRYPT.txt` dropped | edr_file | T1486 |

**Pivot narrative:** the confirmed C2 IP (`192.0.2.77`) resolved via
`edr_netconn.json` to process `svchost32.exe` (pid 1024) on `FIN-WS-07`. Walking
the `ppid` chain upward recovered the entire execution chain (rows 1–6);
walking its children recovered persistence, discovery and lateral movement
(rows 6, 9, 10). The new east-west pairs led to `FS-01`, where the remainder of
the chain (rows 11–15) was reconstructed. One IP indicator thus unfolded the
whole intrusion across both telemetry sources.

## 4. IoC disposition

- **Confirmed (13):** `0ff5ec11…`, `0ff5ec22…`, `0ff5ec33…`, `192.0.2.77`,
  `198.51.100.50`, `203.0.113.200`, `telemetry.cdn-content.example`,
  `sync.updates-cache.example`, `cdn.pkg-mirror.example`, `/pkg/update_check.exe`,
  `\Users\Public\svchost32.exe`, Run value `WindowsUpdateCheck`, mutex
  `Global\a7f3c2-wuc-lock`.
- **Rejected false positive (1):** `203.0.113.15` — contacted by all four hosts
  on a 600 s cadence with a valid CA certificate and the common managed-agent
  JA3; this is the EDR telemetry cloud. Reported back to the feed owner.
- **Decayed / out of scope (2):** MD5 `0ff5ecabab…` (rotated loader) and SHA-256
  `0ff5ecdeadbeef…` (unrelated campaign) — retired.

## 5. Impact assessment

Confirmed **data exfiltration**: ~1.28 GB uploaded from `FS-01` to a one-off
external host. Confirmed **recovery inhibition** (shadow copies deleted) and
**ransom staging** on `FS-01`; encryption of production data is likely imminent
or in progress. Credential exposure on the DC path (SMB/WinRM) is probable and
must be assumed. Priority: isolate `FIN-WS-07` and `FS-01`, reset exposed
credentials, and preserve volatile evidence before remediation.

## 6. Recommendations

**Detections (layered):**
- Deploy the 13 confirmed atomic IoCs as SIEM/EDR tripwires, each tagged with a
  review/expiry date; share as STIX over TAXII.
- Operationalise TTP detections: Office→shell-interpreter; `powershell -enc/-w
  hidden` download-and-execute; a world-writable-path process writing a Run key
  (`wulfpack_persistence.sigma.yml`); anomalous finance→server SMB/WinRM;
  `vssadmin delete shadows`.

**Mitigations:** block internet-sourced macros; enforce PowerShell Constrained
Language Mode + script-block logging + AMSI; deny write+execute in
`C:\Users\Public`; tier admin accounts and segment so workstations cannot reach
the DC over SMB/WinRM; protect/monitor Volume Shadow Copies; egress-filter bulk
outbound from servers to unknown destinations.

**Honest limitation:** the beacon, exfil-volume and east-west detections are
behavioural analytics, not payload signatures — they describe the WULFPACK
*behaviour* and must be validated against this environment's baseline to manage
false positives.
