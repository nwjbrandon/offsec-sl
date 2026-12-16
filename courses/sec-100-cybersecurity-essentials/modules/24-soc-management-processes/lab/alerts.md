# Alert queue — shift 2026-03-14 (00:00-08:00)

Human-readable copy of `alerts.json`. **All data is fictional** and invented for this lab — the hosts,
users, IP addresses and the incident do not refer to anything real. Severity is **as reported by the
source tool**; your job in triage is to decide the real priority and whether each is a true or false
positive.

## Rubric you will use (same as `content.md`, Walkthrough 1)

```
priority score = severity_weight x asset_criticality_weight

severity:   critical = 4   high = 3   medium = 2   low = 1
asset tier: Tier0 = 4 (crown jewels: domain controllers, core databases)
            Tier1 = 3 (production servers, identity/SSO, admin workstations)
            Tier2 = 2 (standard user workstations)
            Tier3 = 1 (dev/test sandboxes, guest)

Work in DESCENDING score. Break ties by higher raw severity, then by earliest timestamp.
```

## Alerts

| ID | Time | Source | Severity | Asset | Tier | Detail (summary) |
|----|------|--------|----------|-------|------|------------------|
| A01 | 02:07 | EDR | critical | DC01 | Tier0 | Non-system process opened a handle to LSASS memory (credential-dumping behaviour, T1003.001); parent is a freshly spawned PowerShell; no change ticket. |
| A02 | 02:14 | SIEM (SSO) | high | SSO-IDP | Tier1 | Impossible-travel login for `jdoe` (two continents, 13 min apart) **plus** 9 MFA push prompts in 3 min, last one approved (MFA fatigue). |
| A03 | 01:12 | Email gateway | high | FIN-WS07 | Tier2 | Phishing email to finance; `jdoe` clicked the link to a newly registered, intel-flagged lookalike login page. |
| A04 | 02:29 | IDS / network | critical | WEB-PROD-02 | Tier1 | Regular 60s jittered HTTPS beacons from the production web server to a known C2 IP on the blocklist (T1071). Traffic leaving, not blocked. |
| A05 | 03:48 | Antivirus | medium | DEV-WS14 | Tier3 | `EICAR-Test-File` detected and quarantined in an isolated dev VM, during the announced "AV smoke test" exercise that tells staff to download EICAR. |
| A06 | 04:05 | Firewall | low | CORP-SUBNET | Tier2 | Horizontal port sweep from `10.20.0.9` — the registered authorised vulnerability scanner — during its scheduled 04:00-05:00 scan window. |
| A07 | 02:41 | SIEM (auth) | high | FILE-SRV01 | Tier1 | 240 failed `svc_backup` logons in 6 min then one success, sourced from FIN-WS07 (not the backup appliance). No change ticket. |
| A08 | 03:21 | EDR | medium | SCCM-MGMT | Tier1 | Encoded PowerShell from the systems-management agent; decodes to a routine inventory script; host is baselined to run encoded PowerShell; signed by the expected internal publisher. |

Full raw detail for each alert is in `alerts.json`.
