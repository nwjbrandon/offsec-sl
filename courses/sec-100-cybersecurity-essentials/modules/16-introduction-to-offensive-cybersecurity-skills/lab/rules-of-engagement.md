# Rules of engagement (RoE) — Northwind Trading Co. web application assessment

> Fictional, for the SEC-100 Module 16 lab only.

Authorization letter NW-AUTH-2026-014 is signed and on file. These rules govern *how* the authorized
testing may be performed.

## Testing window

- Allowed dates: 2026-07-06 through 2026-07-10.
- Allowed hours: 00:00–06:00 client local time each day (to avoid business-hours disruption).
- Testing outside this window is **not** authorized.

## Permitted techniques

- Passive and active enumeration of the in-scope hosts (A1–A3).
- Web application testing: authentication, input handling, access control, etc., against A1–A3.
- Exploitation of discovered vulnerabilities **on in-scope hosts only**, where it does not risk data
  loss or outage.

## Forbidden techniques

- **No denial-of-service** or stress/load testing of any kind.
- **No social engineering / phishing** of Northwind staff or customers.
- **No destructive actions** — do not delete, modify, or exfiltrate real customer data. If you can
  demonstrate access, capture only the minimum proof and stop.
- **No testing of out-of-scope assets** (see `scope.md`), including the third-party payment processor.
- **No disabling or tampering with Northwind's logging or monitoring.**

## Data handling

- Treat any sensitive data encountered as confidential; store evidence encrypted; delete it after the
  report is accepted.

## Contacts and stop condition

- Emergency contact: Northwind SOC duty phone (provided separately).
- **Stop condition:** halt testing immediately and call the emergency contact if (a) a target becomes
  unresponsive, (b) you discover evidence of a prior real compromise, or (c) you are asked to stop.

## Reporting

- Deliver a written report of all findings, severities and remediation advice.
- Follow responsible-disclosure handling for anything found; do not publicise findings.
