# Incident brief — MERIDIAN-IR-2026-0419

**Classification:** CONFIDENTIAL — IR management team, legal and executives only
**Status:** Active · **Declared:** 2026-04-19 06:12 UTC

## Organisation

**Meridian Pay, Inc.** — a payment platform providing online card processing and merchant
settlement.

- **Publicly traded** on a US stock exchange (ticker `MER`). Quarterly earnings call is in 9 days.
- Incorporated in the US (HQ in New York); operates an **EU subsidiary in Dublin, Ireland** that
  serves merchants and cardholders across the EU.
- Stores and processes **cardholder data** (PAN, expiry) for ~2.1 million cardholders and is a
  **PCI DSS** Level 1 service provider; its acquiring bank is Northbridge Financial.
- Holds **personal data of EU data subjects** (names, emails, addresses) via the Dublin entity.
- US customers reside across **38 states**.
- Does **not** provide healthcare services and holds **no protected health information (PHI)**;
  it is not a HIPAA covered entity or business associate.
- Carries a **cyber-insurance policy** with Harbor Specialty (24h incident-notification clause).
- Retains **Sentinel DFIR** as an external forensics firm on an incident retainer.

## What happened

1. **2026-04-18 ~21:40 UTC** — EDR flags mass file-rename activity on three servers in the
   settlement-processing segment. On-call SOC analyst triages.
2. **2026-04-18 23:05 UTC** — Analyst confirms **ransomware**: production settlement databases and
   two file servers are encrypted; a ransom note (`README_RESTORE.txt`) demands payment and
   **threatens to publish exfiltrated data** on a leak site in 7 days.
3. **2026-04-19 02:30 UTC** — Sentinel DFIR (engaged on retainer) confirms **data exfiltration**:
   outbound transfer of ~340 GB over the preceding 36 hours, including a customer database export
   containing **names, email addresses, postal addresses and cardholder data (PAN)** for an
   as-yet-unconfirmed subset of customers (EU and US).
4. **2026-04-19 04:00 UTC** — Card settlement and new-transaction processing are **degraded**;
   merchant payouts are paused. Affected systems have been **isolated** from the network.
5. **2026-04-19 06:12 UTC** — Incident formally **declared**. Law enforcement engagement under
   discussion. Scope of affected records **not yet confirmed** (forensics ongoing).

## Known facts vs unknowns (as of declaration)

- **Known:** ransomware present; data was exfiltrated; cardholder data and EU/US PII are in the
  exfiltrated export; settlement processing is degraded; systems isolated; DFIR engaged.
- **Not yet known:** the exact number and identity of affected customers; the initial access
  vector; attacker identity/attribution; whether the published-data threat will be carried out.

## Decisions pending (for the comms plan)

- Internal escalation: who must be notified, and how fast, at this severity.
- Which regulators and contractual parties must be notified, and by when.
- What we can say publicly today, and who approves it.
- Whether to engage law enforcement and the cyber-insurer.
- Who speaks for Meridian Pay.

> You are the incident manager building the **communication plan**, not remediating the intrusion.
> The technical response (containment/eradication) is covered in later modules; here you decide
> who gets told what, when, by whom, and through which channel.
