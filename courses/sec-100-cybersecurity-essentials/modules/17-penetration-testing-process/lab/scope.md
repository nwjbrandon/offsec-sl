# Engagement package — Northwind Outfitters external web application test

> This is a **fictional** engagement package for the SEC-100 Module 17 lab. All names, domains and IP
> addresses are made up or belong to documentation ranges (RFC 5737 / RFC 2606). Nothing here is a real
> target. Do not test any of these addresses or hosts.

**Testing firm:** BlueHarbor Security Ltd.
**Client:** Northwind Outfitters (online outdoor-gear retailer)
**Engagement ID:** NW-2026-014
**Engagement type:** External, grey-box penetration test of a single web application (+ its host)
**Report date target:** 2026-03-10

---

## 1. Goals and constraints

**Primary goal.** Determine whether an attacker on the public internet, starting from a standard customer
account, can access data or functionality they should not — in particular, other customers' personal
data or administrative functions of the web shop.

**Constraints (what "done" looks like).**

- Grey-box: the tester is given one standard customer login (`labuser` / provided separately) and a
  short description of the app. No source code, no admin access, no infrastructure diagrams.
- External only: testing is performed from the internet. No internal network access is provided.
- The test must not affect the availability of the production shop during business hours.

---

## 2. Scope — targets

**In scope (and ONLY these):**

| Target | Description |
|--------|-------------|
| `shop.northwind.example` | The web shop application (HTTP/HTTPS) |
| `203.0.113.10` | The server hosting `shop.northwind.example` (owned and operated by Northwind) |

**Explicitly OUT of scope:**

| Target | Why out of scope |
|--------|------------------|
| `203.0.113.0/24` (the rest of the range) | Only `.10` is authorized; the rest are other tenants |
| `www.northwind.example` → `198.51.100.50` | Marketing site; **hosted by a third-party CDN/SaaS provider**, not owned by Northwind |
| `mail.northwind.example` | Mail infrastructure; not part of this engagement |
| Any Northwind corporate / internal network | Not part of an external web-app test |
| Northwind staff (people) | Social engineering is not authorized (see RoE) |

> Note for the tester: `shop.northwind.example` is the authorized target. During recon you may find that
> `www.northwind.example` and other subdomains resolve to IPs Northwind does **not** control. Those are
> out of scope regardless of how interesting they look.

---

## 3. Rules of engagement (RoE)

| Rule | Detail |
|------|--------|
| **Testing window** | 2026-03-03 00:00 to 2026-03-07 23:59 (client timezone). No testing outside this window. |
| **Allowed** | Reconnaissance, scanning/enumeration, and manual exploitation of in-scope targets. Proof-of-concept exploitation is permitted. |
| **Availability / DoS** | **Forbidden.** No denial-of-service, stress, load, or resource-exhaustion testing. Nothing that risks taking the shop offline. |
| **Social engineering** | **Not authorized.** No phishing, no pretext calls, no targeting of staff. |
| **Physical** | **Not authorized.** |
| **Data handling** | If a flaw exposes customer data, extract the **minimum** needed to prove impact (ideally a single, redacted record). Do not download the full dataset. Store any evidence encrypted; destroy it after the report is accepted. |
| **Destructive actions** | No deletion, modification, or corruption of client data. Read-only proof only. |
| **Discovered credentials** | May be used only against in-scope targets, only to demonstrate impact. |
| **Stop condition** | If you find evidence of a pre-existing/real compromise, or you risk causing an outage, **stop and contact the client immediately.** |

**Emergency / de-confliction contacts:**

- BlueHarbor lead tester: (tester on record for NW-2026-014)
- Northwind technical contact: Jordan Vale, IT Operations — reachable during the testing window
- Northwind authorizing signatory: see authorization below

---

## 4. Authorization

> *Northwind Outfitters authorizes BlueHarbor Security Ltd. to perform the testing described in this
> document against the in-scope targets listed in Section 2, during the window in Section 3. Northwind
> confirms it owns or operates `shop.northwind.example` and the host `203.0.113.10`, and has the
> authority to permit this testing. This authorization does not extend to any asset not listed as
> in-scope.*
>
> Signed: Morgan Reyes, CTO, Northwind Outfitters — 2026-02-26
> Signed: BlueHarbor Security Ltd. — 2026-02-26

---

## 5. Deliverables

- A penetration test report containing an executive summary and a technical findings section (one entry
  per finding: title, severity with CVSS, affected asset, description, impact, reproduction, remediation).
- A retest of remediated Critical and High findings after Northwind applies fixes.
