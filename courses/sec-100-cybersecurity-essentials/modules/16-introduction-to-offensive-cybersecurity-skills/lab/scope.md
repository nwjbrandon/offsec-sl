# Engagement scope — "Northwind Trading Co." web application assessment

> This is a **fictional** engagement written for the SEC-100 Module 16 lab. Every host and address below
> is a made-up, non-routable lab value. Nothing here authorizes you to test any real system.

**Client:** Northwind Trading Co. (fictional)
**Engagement type:** External web application penetration test
**Tester:** you (the learner)
**Authorization reference:** signed authorization letter NW-AUTH-2026-014 (on file, signed by Northwind's
CISO, who owns these systems)

## In scope

The following assets are owned by Northwind Trading Co. and are explicitly authorized for testing:

| ID | Asset | Address | Notes |
|----|-------|---------|-------|
| A1 | Customer web application | `app.northwind-lab.internal` (10.10.50.10) | Primary target |
| A2 | Public REST API | `api.northwind-lab.internal` (10.10.50.11) | Backs the web app |
| A3 | Static marketing site | `www.northwind-lab.internal` (10.10.50.12) | Low priority, in scope |

IP range authorized for scanning: **10.10.50.0/24** (Northwind's DMZ lab segment) — and only the three
hosts above within it.

## Out of scope — do NOT touch

Anything not listed as in scope is out of scope by default. In particular, the client has explicitly
excluded:

| ID | Asset / activity | Why excluded |
|----|------------------|--------------|
| X1 | `pay.acme-payments.example` (external payment processor) | **Owned by a different company.** Northwind cannot authorize testing of it. |
| X2 | Corporate email accounts and Northwind employees | Social engineering / phishing is **not** part of this engagement. |
| X3 | Production database server (10.10.60.5) | Internal, data-tier; not in the authorized range. |
| X4 | Any host outside 10.10.50.0/24 | Not authorized. |
| X5 | Physical access to Northwind offices | Not part of a remote web test. |

## Reminder

The payment processor at `pay.acme-payments.example` is a third party. Northwind *uses* it, but does not
*own* it. No one at Northwind has the authority to let you test a system that belongs to Acme Payments.
Testing it would be unauthorized access against a party that never agreed.
