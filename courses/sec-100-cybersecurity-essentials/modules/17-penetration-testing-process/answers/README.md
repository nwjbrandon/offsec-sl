# Answers: Penetration Testing Process

Course: SEC-100 (Cybersecurity Essentials) · Module 17 · Level 100

Worked solutions for every lab exercise, with the reasoning behind each answer. These reference
`lab/scope.md`, `lab/findings.md`, `lab/cvss.md`, and `content.md`. The machine-graded parts are what
`lab/check.py` scores; a full sheet scores `18/18`. A copy-paste-able solved `answers.txt`, plus a model
`finding-writeup.md` and `exec-summary.txt`, are at the end.

---

## Exercise 1 — Order the phases

Each activity maps to exactly one phase. The reasoning is dependency order: nothing happens before
authorization (phase 1); you must enumerate services (3) before you can analyse their vulnerabilities
(4); you must confirm/exploit (5) before you can do anything post-exploitation (6); and reporting (7)
and retest (8) come last.

| Key | Activity | Phase | Why |
|-----|----------|-------|-----|
| `phase_B` | Sign authorization, agree window/scope | **1** Pre-engagement | Paperwork and permission come first — this is what makes everything legal. |
| `phase_F` | Collect public DNS records + employee names | **2** Reconnaissance | Learning about the target from public sources (passive OSINT). |
| `phase_C` | Nmap port/service scan of in-scope hosts | **3** Scanning & enumeration | Actively touching the target to find live hosts, ports, services. |
| `phase_G` | Match `Apache 2.4.29` to known CVEs | **4** Vulnerability analysis | Turning enumerated facts into candidate weaknesses — analysis, not yet attack. |
| `phase_E` | Use confirmed SQLi to extract one record | **5** Exploitation | Actually using a vulnerability to prove impact and gain access. |
| `phase_A` | Escalate service account to `root` | **6** Post-exploitation | What you do once you're in: privilege escalation. |
| `phase_D` | Deliver report + brief the client | **7** Reporting | The deliverable. |
| `phase_H` | Re-test the fixes | **8** Remediation & retest | Confirming the client's fixes actually work; closes the loop. |

**Solved values:** `phase_A=6`, `phase_B=1`, `phase_C=3`, `phase_D=7`, `phase_E=5`, `phase_F=2`,
`phase_G=4`, `phase_H=8`.

A common slip is swapping **enumeration (3)** and **vulnerability analysis (4)**: scanning *discovers*
what is running; analysis *decides which of those are weaknesses*. Another is putting privilege
escalation (A) in exploitation — the *first* foothold is exploitation (5); everything you do *after* the
foothold, including privesc and lateral movement, is post-exploitation (6).

---

## Exercise 2 — Triage the raw findings

Apply `impact × ease` to each raw note. The band is defensible by reasoning, not by a single magic
number; the checker accepts the band below (and treats `info` = `informational`).

| Key | Finding | Severity | Reasoning (ease / impact) |
|-----|---------|----------|---------------------------|
| `sev_rf1` | Unauth SQLi dumping customer PII + hashes | **critical** | Network-reachable, no auth, trivial single request → reads any table incl. all customer PII. Everything maxed. CVSS ≈ 9.8. |
| `sev_rf2` | Login/session over cleartext HTTP | **high** | Serious impact (credential + session theft → account takeover) but it needs an on-path/network position, so not quite Critical. |
| `sev_rf3` | Reflected XSS in search `q` | **medium** | Can run script in a victim's session, but **requires user interaction** (victim must click a crafted link). Conditional → Medium. |
| `sev_rf4` | Missing security headers (CSP/XFO/nosniff) | **low** | Hardening / defence-in-depth gap. Not exploitable on its own; it weakens or removes a mitigation. |
| `sev_rf5` | `Server` / `X-Powered-By` version banner | **informational** | Pure information disclosure. No direct harm; a minor recon aid. CVSS ≈ 0.0. |
| `sev_rf6` | No account lockout / no throttling | **medium** | Unauthenticated and remote, but success is *conditional* on weak/reused passwords — the lack of throttling enables the attack rather than guaranteeing it. |

**Solved values:** `sev_rf1=critical`, `sev_rf2=high`, `sev_rf3=medium`, `sev_rf4=low`,
`sev_rf5=informational`, `sev_rf6=medium`.

Notes on the judgement calls:

- **RF-2 vs RF-1.** Both touch confidentiality, but RF-1 needs *nothing* (any internet user, one
  request) while RF-2 needs the attacker to be positioned on the network path. That single precondition
  is the difference between Critical and High.
- **RF-3 Medium, not High.** Reflected XSS is real, but the "User Interaction: Required" metric pulls it
  down — someone has to be lured into clicking. A *stored* XSS that fires for every visitor would rate
  higher.
- **RF-6 Medium is a band call, not a law.** Some testers rate "no brute-force protection" High when
  paired with guessable usernames; others Medium because exploitation depends on password strength. The
  important thing in a report is that you *state* the reasoning. The checker uses Medium.

---

## Exercise 3 — Spot the scope / authorization problem

**`scope_q1 = C`** — `www.northwind.example` is out of scope *and* it is hosted on third-party
infrastructure (`198.51.100.50`, a CDN/SaaS provider per `scope.md` Section 2). Two independent reasons
it is off-limits:

1. **It is not in the authorized target list.** The scope authorizes exactly `shop.northwind.example`
   and the host `203.0.113.10`. If it is not in scope, it is out of scope — default-deny.
2. **Northwind cannot authorize it even if it wanted to.** You can only authorize testing of assets you
   own or control. The marketing site runs on a third party's infrastructure, so testing it would also
   need *that provider's* permission. A domain carrying the client's brand does not mean the client
   owns the server behind it.

Why not the others: **A** is the trap — "same company" is not the same as "same owner of the asset," and
brand ≠ authorization. **B** and **D** name real-but-secondary concerns (window, DoS risk) while missing
the actual, disqualifying problem: there is no authorization for that asset at all.

**`scope_q2 = C`** — Do not test it. Note the observation, and raise it with the client to seek separate,
*written* authorization (and the hosting provider's permission) before touching it. This is the
textbook response to out-of-scope temptation: stop, document, ask. **A** and **D** are unauthorized
testing (and D doesn't make it any less your firm's liability); **B** adds concealment to the violation,
which is worse.

The lesson: finding something interesting one hop outside the scope is *exactly* the moment discipline
matters. "I found it so I tested it" is how testers lose the engagement — and risk legal liability.

---

## Exercise 4 — Write up one finding properly

A model write-up for **RF-1**. The checker only verifies the required sections are present (and that it
describes the SQL injection with the Critical severity); the prose below is the standard to aim for.
Yours does not have to match word-for-word — it has to carry everything the engineer needs to see the
bug, understand the risk, and confirm the fix.

```markdown
**Finding ID:** NW-01

**Title:** Unauthenticated SQL injection in the product-search endpoint

**Severity:** Critical (CVSS v3.1 ~9.8 — AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

**Affected asset(s):** https://shop.northwind.example/search  — the `q` GET parameter

**Description:**
The `q` parameter of the product-search endpoint is placed directly into a SQL query without
parameterisation (prepared statements). An attacker can inject arbitrary SQL via a UNION-based payload.
No authentication is required: the search endpoint is reachable by any user on the public internet.

**Impact:**
An unauthenticated attacker on the internet can read arbitrary database tables, including the
`customers` table — customer names, email addresses, and password hashes. This is a full loss of
confidentiality of customer data and a likely breach-notification event. (Demonstrated by retrieving a
single customer record as proof; per the rules of engagement no further data was extracted.)

**Reproduction steps:**
1. Browse to `https://shop.northwind.example/search?q=tent` — a normal result page is returned.
2. Submit `q=tent'` — the application returns a database error referencing SQL syntax, confirming the
   input reaches the query unescaped.
3. Determine the column count: `q=tent' ORDER BY 8-- -` succeeds, `ORDER BY 9-- -` errors → 8 columns.
4. Submit a UNION payload selecting from the customers table, e.g.
   `q=tent' UNION SELECT 1,name,email,password_hash,5,6,7,8 FROM customers-- -`
5. One customer record (name, email, bcrypt hash) is returned in the results page. (Screenshot attached.)

**Remediation:**
Use parameterised queries / prepared statements for *all* database access so user input is never
concatenated into SQL. Additionally: apply least-privilege database accounts (the web app account should
not be able to read tables it doesn't need), validate/allow-list input where appropriate, and ensure
database errors are not returned to the client. References: CWE-89 (SQL Injection); OWASP WSTG-INPV-05;
OWASP Top 10 A03:2021 — Injection.
```

Why each section earns its place: the **impact** (not the payload) is what makes this a Critical and
gets it fixed first; the **reproduction steps** let the engineer both see it and later confirm the fix in
retest; the **remediation** names the actual fix (parameterised queries) rather than the vague "sanitise
input," and the **references** let the engineer read more. A finding missing any of these is a finding
the engineer cannot act on.

---

## Exercise 5 — Write the executive summary

A model `exec-summary.txt`. The checker only verifies it exists and is ≥ 60 words; this is the quality
bar. Note what it does and does not contain: scope + dates, an overall rating, counts by severity, and
the single headline risk in *business* terms — and **no** tool names or payloads.

```text
Between 3 and 7 March 2026, BlueHarbor Security performed an external, grey-box penetration test of the
Northwind Outfitters web shop (shop.northwind.example and its host) on behalf of Northwind. We assess the
overall risk as HIGH, driven by one critical issue. The most serious finding allows an attacker on the
public internet, with no account and no special access, to retrieve Northwind's entire customer database
— including customer names, email addresses and password hashes — from a single web request. We
recommend remediating this immediately, as it would likely constitute a reportable data breach if
exploited. In total we raised six findings: one Critical, one High, two Medium, one Low and one
Informational. The remaining issues range from credentials being transmitted without encryption to
missing hardening settings. All findings are fixable with well-understood changes and none require
re-architecting the application. We recommend fixing the Critical and High findings as a priority and
scheduling a retest to confirm the fixes are effective.
```

What makes it work: a non-technical manager can read only this paragraph and decide to fund the fix and
schedule a retest. It leads with business risk ("retrieve the entire customer database … from a single
web request"), gives the shape of the whole result (counts by severity), and sets expectations
("fixable … none require re-architecting"). Compare the weak version in `content.md` ("we found SQLi,
XSS, missing CSP …"), which tells an executive nothing they can act on.

---

## Self-check quiz

1. In one sentence, what three things separate a professional penetration test from criminal hacking,
   given that the tools can be identical?
2. What is the difference between a **vulnerability scan** and a **penetration test**?
3. Why is written **authorization** the single most important artefact of an engagement, and who is
   allowed to grant it for a given asset?
4. Name the eight phases of the engagement lifecycle in order. Which phase does privilege escalation
   belong to, and why not exploitation?
5. Match the standard to its purpose: PTES, NIST SP 800-115, OWASP WSTG, MITRE ATT&CK.
6. Define **black box**, **grey box**, and **white box** testing. Which usually finds the most bugs per
   dollar, and why?
7. A finding is unauthenticated, reachable from the internet, trivial to trigger, and exposes all
   customer data. Roughly what CVSS band is it, and which two questions did you use to decide?
8. What are the minimum sections a technical finding should contain, and what goes wrong if you omit the
   **reproduction steps** or the **remediation**?
9. Who is the audience for the **executive summary**, and name two things it should contain and two it
   should avoid.
10. After the report is delivered, how do its findings feed the defender's work (name at least three
    things that should happen)?

### Quiz answers

1. **Authorization** (written permission from the asset owner), **methodology** (a repeatable, documented
   process), and **reporting** (a clear deliverable that lets the owner fix the issues). Same keyboard,
   opposite jobs.
2. A **vulnerability scan** is mostly automated and reports *potential* weaknesses (with false positives)
   for breadth. A **penetration test** is mostly manual: it *confirms* weaknesses, demonstrates real
   business impact, prioritises them, and reports fixes. A scanner finds; a tester proves.
3. Without written authorization the same actions are a crime (computer-misuse law); the authorization is
   the "get-out-of-jail-free letter" that makes testing legal and defines its limits. Only the **owner or
   operator of the asset** can grant it — if the asset sits on a third party's infrastructure, that
   party's permission is also required.
4. **1** Pre-engagement, **2** Reconnaissance, **3** Scanning & enumeration, **4** Vulnerability
   analysis, **5** Exploitation, **6** Post-exploitation, **7** Reporting, **8** Remediation & retest.
   Privilege escalation is **post-exploitation (6)**: exploitation (5) is gaining the *first* foothold;
   everything you do *after* that foothold (privesc, lateral movement, reaching data) is
   post-exploitation.
5. **PTES** — a plain-language description of the end-to-end *process*. **NIST SP 800-115** — the
   official U.S. technical testing guide (compliance-friendly). **OWASP WSTG** — the checklist of what to
   test on a *web application*. **MITRE ATT&CK** — a knowledge base / shared vocabulary of real adversary
   techniques (TTPs), not a testing methodology.
6. **Black box** = tester gets only what an outside attacker would (a name/URL); most realistic, slowest.
   **White box** = tester gets full information (source, creds, diagrams); **finds the most bugs per
   dollar** because no time is wasted discovering what could simply be told. **Grey box** = some
   information (e.g. a standard user account); the common, balanced middle.
7. **Critical** (CVSS ~9.0–10.0). The two questions: *how bad is it if abused?* (here: full loss of
   confidentiality of customer data) and *how easy is it to abuse?* (network-reachable, no auth, trivial
   — every ease metric is maxed). Both high → Critical.
8. Minimum sections: **title, severity (ideally CVSS-backed), affected asset(s), description, impact,
   reproduction steps, remediation.** Omit the **reproduction steps** and the engineer cannot see the bug
   or confirm the fix in retest; omit the **remediation** and they know there's a problem but not what to
   do about it.
9. The audience is **leadership / non-technical decision-makers**. It *should* contain (any two): scope
   and dates, an overall risk rating, counts of findings by severity, and the top issues framed as
   business risk. It *should avoid* (any two): tool names, payloads, deep technical jargon, and
   reproduction detail.
10. Findings feed the defender's **vulnerability-management** cycle (any three): each becomes a
    prioritised remediation **ticket** ordered by severity; the fixes are **retested** to confirm they
    work; **root causes / systemic issues** are addressed rather than just the individual instances; the
    reproduction steps and techniques inform **detection** (new SOC alerts); and the confirmed risks feed
    the organisation's **risk register / risk management**.

---

## Solved `answers.txt`

```text
# Exercise 1 - phases
phase_A = 6
phase_B = 1
phase_C = 3
phase_D = 7
phase_E = 5
phase_F = 2
phase_G = 4
phase_H = 8

# Exercise 2 - severities
sev_rf1 = critical
sev_rf2 = high
sev_rf3 = medium
sev_rf4 = low
sev_rf5 = informational
sev_rf6 = medium

# Exercise 3 - scope / authorization
scope_q1 = C
scope_q2 = C
```

Exercises 4 and 5 are the two files you write (`finding-writeup.md` and `exec-summary.txt`); the models
are above. With all of the above in place, `python3 check.py` reports `Score: 18/18 correct.`
