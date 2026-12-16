# Threat intelligence brief (SYNTHETIC) — "WULFPACK" intrusion set

**TLP:AMBER** · Prepared for: Example Corp Threat Hunting Team · Date: 2026-12-15

> This brief is **fictional teaching material**. Every host, address, domain and
> hash is synthetic (see the `0ff5ec` hash convention). It exists only to drive
> the Module 06 capstone hunt. Do not treat anything here as real intelligence.

## Summary

A partner SOC and two commercial feeds (CTI-FEED-A/B/C) report a financially
motivated intrusion set tracked internally as **WULFPACK**, overlapping with
ransomware-affiliate tradecraft covered in Module 02. Reported behaviour:

- Phishing with a macro-enabled Office document for initial access.
- A small PowerShell stager that pulls a second-stage implant masquerading as
  `svchost32.exe` and persists via an `HKCU...\Run` value.
- HTTPS beaconing to C2 over a self-signed certificate with a distinctive
  TLS client fingerprint, plus occasional DNS-based signalling.
- Hands-on-keyboard discovery, WinRM/SMB lateral movement to file servers and
  domain controllers, archive-and-exfiltrate collection, and (in some victims)
  shadow-copy deletion and ransomware deployment.

## Indicators

The machine-readable list is in `iocs.csv` (STIX-style fields flattened to
CSV). Indicators are tagged with their **Pyramid of Pain** level so you can
reason about durability:

| Level (hardest→easiest for adversary to change) | In this feed |
|---|---|
| TTPs | *not in this list — you must derive them by pivoting* |
| Tools | the implant mutex `Global\a7f3c2-wuc-lock` |
| Network/Host artifacts | Run-key value, implant path, stager URI |
| Domain names | the three `*.example` domains |
| IP addresses | four IPv4 indicators (one is a likely false positive) |
| Hash values | four SHA-256 / one MD5 (one is stale, one is unrelated) |

## Caveats the feed authors flagged

- **`203.0.113.15` is low confidence.** One feed lists it as a "suspicious
  beacon" but others see it as a benign endpoint-security telemetry cloud.
  **Verify in your own environment before acting.**
- **The MD5 `0ff5ecabab...` is from an older sample.** The actor rotates
  loaders frequently; expect **IOC decay** (it may no longer be present).
- One SHA-256 (`0ff5ecdeadbeef...`) is carried over from an **unrelated** 2026
  campaign and is included only to test your scoping discipline.

## Tasking

Sweep Example Corp's endpoint and network telemetry for these indicators,
confirm which represent real activity here, reject the false positive, then
**pivot from any confirmed indicator to the surrounding behaviour** and
reconstruct the full intrusion. Deliver a hunt report (TLP:AMBER).
