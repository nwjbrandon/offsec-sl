# Raw findings notes — NW-2026-014 (unpolished)

> These are the tester's scratch notes, taken during the engagement. They are deliberately messy and
> incomplete — exactly how notes look before they become a report. Your job in the lab is to triage them
> (assign a severity) and turn one of them into a proper, report-ready finding. All targets are the
> fictional in-scope assets from `scope.md`.

---

**RF-1 — search box injectable**

`shop.northwind.example/search?q=` — the `q` GET parameter. Entering `q=tent'` throws a database error
("SQL syntax ... near '''"). `q=tent' ORDER BY 8-- -` works, `ORDER BY 9` errors → 8 columns. A
`UNION SELECT` payload returns rows from what looks like the `customers` table — got back one row:
name, email, and a `$2b$`-prefixed (bcrypt) password hash. No login required — reachable by anyone on
the internet. Stopped at one record per the data-handling rule. This is the big one.

- Reachable: internet, unauthenticated.
- Ease: trivial — a single crafted request.
- Impact: can read arbitrary tables incl. all customer PII + password hashes.

---

**RF-2 — login/checkout over plain HTTP**

`http://shop.northwind.example/login` is served over plain HTTP (no redirect to HTTPS). The login form
POSTs the username and password in cleartext, and the session cookie comes back without the `Secure`
flag, so it rides over HTTP too. Anyone able to observe the traffic (same coffee-shop Wi-Fi, a
compromised router, an on-path position) can capture credentials and session tokens. Not exploitable
from nowhere — needs a network position — but when it lands, it's full account takeover / credential
theft.

- Reachable: needs an on-path/network position.
- Ease: easy once positioned (passive capture).
- Impact: credential + session theft → account takeover.

---

**RF-3 — reflected XSS in search**

Same `q` parameter as RF-1, but this is the HTML-output side: `q=<script>alert(1)</script>` is reflected
unescaped into the results page and executes in the browser. Reflected, not stored — an attacker has to
get a victim to click a crafted link (`.../search?q=<script>...`). Could be used to steal the victim's
session or run actions as them. Needs user interaction.

- Reachable: internet, but needs a victim to click a crafted link.
- Ease: moderate — depends on luring a user.
- Impact: runs script in a victim's session (session theft, actions as the user).

---

**RF-4 — missing security headers**

Responses from `shop.northwind.example` are missing `Content-Security-Policy`, `X-Content-Type-Options:
nosniff`, and `X-Frame-Options` / frame-ancestors. These are hardening/defence-in-depth gaps — on their
own they don't grant access; they make other attacks (like clickjacking or XSS) easier or remove a
mitigation. No direct exploit by itself.

- Reachable: n/a — configuration observation.
- Ease: not directly exploitable alone.
- Impact: weakens defence-in-depth; enables/worsens other attacks.

---

**RF-5 — server version banner**

HTTP responses include `Server: Apache/2.4.29 (Ubuntu)` and an `X-Powered-By` header revealing the app
framework and version. This is information disclosure only — it tells an attacker what software is
running (useful for them to look up CVEs) but is not itself a way in. Good practice is to suppress it.

- Reachable: n/a — visible in every response header.
- Ease: no exploit; pure information.
- Impact: none directly; minor recon aid for an attacker.

---

**RF-6 — no account lockout / weak throttling**

The login endpoint applies no account lockout and no meaningful rate limiting: a script can try
thousands of passwords against a known username without being blocked or slowed. Combined with the fact
that usernames are customer email addresses (easy to guess/enumerate), an attacker can run an online
password-guessing (credential-stuffing / brute-force) attack against real accounts. During the test we
confirmed we could submit 500 attempts in under a minute against the `labuser` account without any block
(we did not actually guess a password — we only confirmed the lack of throttling).

- Reachable: internet, unauthenticated.
- Ease: easy to attempt; success depends on password strength.
- Impact: account takeover of users with weak/reused passwords.
