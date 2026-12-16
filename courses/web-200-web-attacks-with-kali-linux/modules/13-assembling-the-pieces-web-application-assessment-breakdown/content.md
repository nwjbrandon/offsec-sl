# Assembling the Pieces: Web Application Assessment Breakdown

Course: WEB-200 (Web Attacks with Kali Linux) · Module 13 · Level 200 (OSWA)

> This is the capstone. The previous twelve modules each handed you one tool: a way to fire a script
> into someone else's page (XSS, Module 02), a way to ride an authenticated session (CSRF, Module 03),
> a way to read the browser's cross-origin rules wrong (CORS, Module 04), a way to make a database
> describe and then surrender itself (DB enumeration and SQLi, Modules 05–06), a way to climb out of a
> web root (directory traversal, Module 07), a way to turn an XML parser into a file reader (XXE,
> Module 08), a way to run code inside a template engine (SSTI, Module 09), a way to make the server
> make requests for you (SSRF, Module 10), a way to reach the shell (command injection, Module 11), and
> a way to walk through other users' objects (IDOR, Module 12). This module teaches none of those
> again. It teaches the thing that turns a bag of tricks into an **assessment**: a repeatable
> methodology, the discipline to take notes and capture evidence as you go, the instinct to ask of
> every finding *"what does this unlock?"* so that three medium-severity bugs **chain** into one
> critical, and the professional habit of writing it all up — severity ratings, remediation, an
> executive summary — in a report someone can act on. You will run that methodology end to end against
> one deliberately vulnerable "target company" app on `localhost`, chaining recon → IDOR → SQLi → RCE
> to a final flag, plus a stored-XSS → forced-action chain, and you will produce the report as a
> graded deliverable. The point is not any single exploit; it is the **order of operations** and the
> mindset of combination.

## Learning objectives

By the end of this module you can:

1. Run a **structured web assessment methodology** end to end — scoping and rules of engagement for
   your own lab, recon and mapping, enumeration, systematic per-class testing, chaining,
   web-context post-exploitation, and reporting — and explain what each phase produces for the next.
2. **Chain vulnerabilities**: recognise when a low- or medium-severity finding (information
   disclosure, IDOR, reflected error) is a *stepping stone* to a higher-severity one, and build a
   concrete chain such as info disclosure → IDOR → SQLi → credential recovery → RCE, or stored XSS →
   forced state-changing request.
3. Keep **engagement-grade notes and evidence**: a per-finding record with reproduction steps, the
   exact request/response, and a chain-of-custody for captured proof, so that every claim in the
   report is reproducible.
4. Rate findings with a **CVSS-style severity** model, write **actionable remediation** per finding,
   and produce an **executive summary** and findings report that a non-technical stakeholder and a
   remediating developer can both use.
5. Describe, across the whole chain, how a **defender** would detect and stop the assessment —
   in application logs, a WAF, and monitoring — and how each link in the chain is independently
   remediated so that breaking any one link breaks the chain.

## Background

### From individual bugs to an engagement

A single vulnerability is a fact. An **assessment** is an argument: it states, with evidence, what an
attacker can do to this application and how bad that is. The difference between a student who "knows
SQLi" and an assessor is almost never knowledge of any one technique — it is *process*. Process is
what stops you from firing payloads at random, missing the obvious, re-testing the same input three
times, and finishing with a pile of screenshots you cannot turn into a report.

Every reputable methodology — the OWASP Web Security Testing Guide (WSTG), the PTES, OSSTMM — is the
same loop at heart:

```
   ┌─────────────────────────────────────────────────────────────────────┐
   │  scope ──► recon ──► enumerate ──► test ──► chain ──► post-exploit    │
   │     ▲                   │            │        │           │           │
   │     └───────────────────┴────────────┴────────┴───────────┘           │
   │                 (loop: each finding feeds new inputs back)            │
   │                               │                                       │
   │                               ▼                                       │
   │                            report                                     │
   └─────────────────────────────────────────────────────────────────────┘
```

The loop matters more than the list. A finding in the *test* phase (say, a verbose SQL error) is a
new input to the *recon/enumerate* phases (now you know the DB engine and that search is injectable).
You circle back, not forward. You stop circling when you have covered the attack surface and can tell
a complete story.

### The mindset of combination

Severity is not a property of a bug in isolation; it is a property of a bug **in context**. The same
IDOR that is "medium — a user can read another user's order" becomes the keystone of a critical chain
the moment that other order contains an internal note confirming where the SQL injection lives. Train
yourself to ask, of every single finding, three questions:

- **What did this give me?** (data, access, a primitive, a hint)
- **What does that unlock next?** (a credential to try, an endpoint to reach, a parameter to inject)
- **How far does this chain go?** (stop at data exfil, or does it reach the host?)

Two canonical shapes you will meet constantly:

```
Server-side escalation chain:
  info disclosure ──► IDOR ──► SQL injection ──► recovered admin creds ──► authenticated RCE
  (a comment/robots)  (read    (dump the        (log in)                  (command injection in
                      others'  users table)                               an admin-only feature)
                      objects)

Client-side chain:
  stored XSS ──► runs in a privileged user's session ──► performs a state-changing request
  (a review     (admin opens the moderation page)        that has no CSRF protection
   field)                                                 (promote attacker to admin)
```

A chain's severity is the severity of its **endpoint**, not its weakest link. Five "mediums" that end
in remote code execution are, together, a critical. Saying so — and showing the steps — is the assessor's
job.

### Where this fits in WEB-200

You already have every individual technique. This module's references to earlier modules are
deliberate recall, not re-teaching:

| Phase / link in the chain | Technique | Taught in |
|---------------------------|-----------|-----------|
| Recon & mapping | Burp/ZAP, Gobuster/ffuf, Hakrawler, `robots.txt`, source comments | Module 01 |
| Client-side execution | Reflected & stored XSS | Module 02 |
| Forced actions | CSRF, SameSite, anti-CSRF tokens | Module 03 |
| Cross-origin trust | CORS misconfiguration | Module 04 |
| DB self-description | `information_schema`, catalog views | Module 05 |
| Data extraction / authn bypass | SQL injection (error/UNION/blind) | Module 06 |
| File read | Directory traversal | Module 07 |
| File read via parser | XXE | Module 08 |
| Server-side code exec via templates | SSTI | Module 09 |
| Server makes requests | SSRF | Module 10 |
| Shell | Command injection | Module 11 |
| Broken access control | IDOR | Module 12 |

The capstone target in the lab deliberately contains **several** of these (information disclosure,
IDOR, SQLi, command injection, stored XSS, missing CSRF protection) so that one engagement exercises
the whole loop.

## Technique walkthroughs

Each phase below is "the technique" for a capstone. For each: what it is, why it matters, what you
actually do, and what good output looks like. The lab is where you execute them against the Meridian
Outfitters target; here we build the method.

### Phase 0 — Scoping and rules of engagement (for your own lab)

**What.** Write down, before you touch anything, *what* you may test, *where*, and *how hard*. In a
real engagement this is a signed document (targets, IP ranges, allowed test windows, prohibited
actions such as DoS or social engineering, data-handling rules, emergency contacts). In **your own
lab** the discipline is identical even though the stakes are not: it keeps you legal and honest.

**Why it matters.** The single rule that never bends: **you only attack machines you own or are
explicitly authorised to test.** The entire lab for this course runs on `localhost`. Scoping is also
where you decide your evidence standard and note-taking format, so you are not inventing them mid-engagement.

**Do.**
- Define the scope: one host, `http://localhost:8080`, your container. Everything else is out of scope.
- State allowed actions: in a lab, destructive testing is fine; in production, you would list what is
  not (e.g. no automated SQLi on production write endpoints without sign-off).
- Set up your workspace: an evidence folder, a notes file/tool, Burp with a project saved.

**Good output.** A one-paragraph RoE and an empty, organised evidence directory. See
`lab/report-template.md` section 2.

### Phase 1 — Recon and mapping

**What.** Learn the application's shape without yet attacking it: the server and framework, the
endpoints, the inputs, the trust boundaries. (Module 01's toolkit.)

**Why.** You cannot test inputs you have not found. Most "I couldn't find the bug" outcomes are
really "I never mapped the endpoint." Recon is also where **information disclosure** findings live —
and those are the top of most chains.

**Do.**
- Fingerprint: response headers (`Server`, `X-Powered-By`), cookie names and flags, error-page style,
  framework tells.
- Fetch the cheap, high-value files: `robots.txt`, `sitemap.xml`, `/.git/`, backup names
  (`app.py.bak`, `.swp`, `index.php~`), `.env`.
- Read the **HTML source and JavaScript** for comments, hidden form fields, and API routes. Developer
  comments leaking internal endpoints are a classic.
- Crawl and spider (Hakrawler, Burp's crawler) to inventory every URL and parameter.

```bash
curl -s http://localhost:8080/robots.txt
curl -s http://localhost:8080/ | grep -i -E 'TODO|FIXME|api|internal|<!--'
```

**Good output.** An endpoint inventory, a list of inputs (query params, form fields, headers,
cookies, path segments), and any disclosed paths or hints logged as findings.

### Phase 2 — Enumeration

**What.** Expand the map: brute-force content and parameters, enumerate the auth surface, and note
anything that looks like a **guessable object identifier** (sequential IDs, predictable filenames).

**Why.** This is where the shape of chains starts to show. Sequential order IDs plus an API route is
an IDOR waiting to be confirmed. A verbose error on one parameter flags an injection candidate.

**Do.**
- Content/parameter discovery with `gobuster`/`ffuf`/`wfuzz` and a sensible wordlist.
- Enumerate auth: how do you log in, what does the session cookie look like, are its flags set
  (`HttpOnly`, `Secure`, `SameSite`)?
- Catalogue identifiers: for each object (orders, users, documents), is the id sequential?

```bash
ffuf -u http://localhost:8080/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403
```

**Good output.** A richer inventory with inputs classified, and a shortlist of "interesting" inputs to
test first (guessable IDs, inputs reflected in responses, inputs that trigger errors).

### Phase 3 — Systematic testing, per vulnerability class

**What.** Walk every input against every relevant vuln class, *methodically*, not by vibes. The
checklist (`lab/methodology-checklist.md`) is the point: it stops you from testing the same field
three ways and forgetting the field next to it.

**Why.** Coverage. An assessment that finds the flashy SQLi but misses the IDOR that made it reachable
is incomplete.

**Do.** For each input, in roughly this order of cheap-to-expensive:

- **Access control / IDOR (Module 12):** change an id to one you do not own. Does the object come back?
- **Injection probes:** a single quote `'`, a double quote `"`, a backslash — does the response
  change, error, or reflect? This one probe triages SQLi (Module 06), and reflected input triages XSS
  (Module 02).
- **SQL injection:** confirm with a true/false pair, classify (error/UNION/blind), then extract.
- **XSS:** reflected and stored, in *every* field that ends up rendered — including fields an
  **admin** later views (stored XSS into an admin panel is how client-side chains reach privilege).
- **Command injection (Module 11):** inputs that plausibly feed a system utility (a "ping this host"
  diagnostics feature is the textbook sink). Probe with `;`, `|`, `$(…)`, `` ` ``.
- **Also consider** directory traversal (07), XXE (08), SSTI (09), SSRF (10), CORS (04) wherever the
  surface suggests them (file params, XML bodies, template-rendered input, URL fetchers, cross-origin
  reads).

**Good output.** One confirmed finding per issue, each with a minimal proof-of-concept request saved.

### Phase 4 — Chaining

**What.** Assemble confirmed findings into attack paths. This is the module's whole reason to exist.

**Why.** It is where severity is decided and where the report's narrative comes from.

**Do.** For each finding, apply the three questions. Then connect them:

```
/dev-notes.txt leaks the orders API and that search is injectable   (info disclosure)
        │  "what does this unlock?" → an endpoint to test, and where to inject
        ▼
GET /api/v1/orders/1003 returns a staff order with an internal note (IDOR)
        │  → confirms the SQLi target and context
        ▼
/search?q=' UNION SELECT … FROM users --  dumps admin's password     (SQL injection)
        │  → a credential to try
        ▼
POST /login with recovered admin creds → authenticated admin session (auth)
        │  → access to admin-only features
        ▼
POST /admin/diagnostics host=127.0.0.1; cat /flag → command execution (RCE, final objective)
```

**Good output.** A written chain (and ideally a diagram) that a reader can follow from
unauthenticated outsider to code execution, each arrow justified by a captured request.

### Phase 5 — Post-exploitation within the web context

**What.** Once you have access (an admin session) or a primitive (RCE), establish **impact** —
carefully, within scope.

**Why.** "I got a shell" is a claim; "I read the application's config and ran `id` as the service
user" is evidence of impact. Impact is what sets severity and drives remediation urgency.

**Do.**
- With an admin session: enumerate admin-only features, look for further weaknesses (the diagnostics
  RCE lives here), and confirm what data admin access exposes.
- With RCE: identify who you run as (`id`, `whoami`), what you can read, and whether you could
  pivot — *without* actually damaging the target or exceeding scope.
- Capture the minimum proof. Do not exfiltrate real data, plant backdoors, or break the app.

**Good output.** Evidence that quantifies impact (the user you run as, the sensitive file you could
read, the final flag) — nothing gratuitous.

### Phase 6 — Note-taking, evidence, and the report

**What.** The deliverable. Everything above exists to feed this.

**Note-taking (continuous, not at the end).** Keep a running log: timestamp, what you sent, what came
back, and what you concluded. Burp's logger/project file plus a Markdown notes file is a fine setup.
The test: *could someone else reproduce this finding from your notes alone?* If not, the note is
incomplete.

**Evidence capture.** For each finding save the **exact request and response** (Burp "copy to file",
or `curl -v`), plus a screenshot for anything visual. Keep a **chain-of-custody** for flags/proof:
which request produced which value. Redact nothing in the lab; in production, handle captured data per
the RoE.

**Severity (CVSS-style).** Rate each finding so stakeholders can prioritise. CVSS 3.1 base metrics in
plain terms for web work:

| Metric | Question | Typical web answer |
|--------|----------|--------------------|
| Attack Vector (AV) | Where from? | Network (internet-facing) = highest |
| Attack Complexity (AC) | Reliable? | Low if it just works |
| Privileges Required (PR) | Logged in? | None for pre-auth bugs |
| User Interaction (UI) | Need a victim? | Required for XSS/CSRF; None for SQLi |
| Scope (S) | Breaks out of the component? | Changed if it affects more than the app |
| C / I / A | Confidentiality / Integrity / Availability impact | High for RCE and full data read |

Rough bands: **Critical** (RCE, auth bypass to admin, full DB dump), **High** (significant data
exposure, stored XSS in a privileged context), **Medium** (IDOR of limited data, reflected XSS),
**Low**/ **Info** (verbose errors, info disclosure with no direct impact — *but note its role in a
chain*). When findings chain, report the chain as its own critical finding **and** the individual
findings, because each is remediated independently.

**Report structure.** Executive summary (plain-language, risk-focused) → scope & methodology →
findings summary table (title, severity, CVSS) → **attack-chain narrative** → detailed findings
(description, reproduction, evidence, impact, remediation) → prioritised recommendations → appendix.
Use `lab/report-template.md`.

**Remediation and executive summary.** Each finding gets a *specific* fix (not "sanitise input" but
"use parameterised queries; the search handler must bind `q`"). The executive summary tells leadership
the one thing that matters: *an unauthenticated internet user can chain several issues into full
server command execution.*

## Tools reference

These are the Module 01 toolkit, used in assessment roles. One-line examples target the lab only.

| Tool | Role in the assessment | Example |
|------|------------------------|---------|
| **Burp Suite** (Community) | Proxy, repeater, intruder; the backbone — saves requests as evidence | Proxy traffic; `Repeater` to iterate `/api/v1/orders/<id>` |
| **curl** | Scriptable requests and raw bodies; reproducible PoCs | `curl -s "http://localhost:8080/search?q='"` |
| **ffuf / gobuster / wfuzz** | Content and parameter discovery | `ffuf -u http://localhost:8080/FUZZ -w common.txt` |
| **Hakrawler** | Crawl for endpoints and JS references | `echo http://localhost:8080 | hakrawler` |
| **Nmap** | Service/version of the host (one box here) | `nmap -sV -p 8080 127.0.0.1` |
| **sqlmap** | Confirm/accelerate SQLi *after* you understand it | `sqlmap -u "http://localhost:8080/search?q=1" -p q --batch` |
| **jq** | Parse JSON API responses (the orders API) | `curl -s …/api/v1/orders/1003 | jq .note` |
| A notes tool | Continuous notes + evidence (CherryTree, Obsidian, plain Markdown) | one file per engagement |

## Common pitfalls

- **Skipping recon to get to the "fun" bug.** You will miss the information disclosure that is the top
  of the chain, or the endpoint the bug even lives on. Map first.
- **Dismissing low-severity findings in isolation.** An "info" leak or a "medium" IDOR is often the
  keystone. Always ask what it unlocks before you rate it.
- **Testing by vibes instead of by checklist.** You retest one field three ways and never touch the
  field beside it. Coverage is the assessor's product.
- **Taking notes "later."** Later never comes, and you cannot reproduce what you did not record. Note
  as you go, with the exact request/response.
- **Reporting the endpoint only.** "I got RCE" with no chain narrative robs the client of the
  remediation insight: each link is fixed separately, and they need to know all of them.
- **Severity by gut.** Use a consistent model (CVSS). Two assessors rating the same bug "High" and
  "Low" destroys the report's credibility.
- **Scope drift.** The one unforgivable error is testing something you were not authorised to. In the
  lab: `localhost` only, never point a payload at a third party.
- **Trashing the target in post-exploitation.** Prove impact; do not cause it. Dropping tables or
  planting web shells on a client system is out of scope unless explicitly authorised.

## Detection and mitigation

A capstone deserves a synthesis: how each link is independently stopped, and how a defender sees the
whole assessment. The strategic point of chaining cuts both ways — **breaking any one link breaks the
chain** — so defence in depth is not a slogan here, it is the direct lesson.

### Remediation, per link

| Link | Root cause | Fix (specific) |
|------|-----------|----------------|
| Information disclosure | Sensitive hints shipped to clients (comments, `robots.txt`, dev notes) | Remove internal comments/endpoints from production builds; never use `robots.txt` to "hide" sensitive paths — it advertises them. Serve nothing that is not meant to be public. |
| IDOR | No per-object authorisation check | Enforce an ownership/authorisation check **server-side** on every object access: the orders API must verify the session owns the requested order. Use unpredictable identifiers (UUIDs) as defence in depth, not as the control. |
| SQL injection | User input concatenated into SQL | **Parameterised queries / prepared statements** everywhere; bind `q` instead of concatenating. Least-privilege DB account. Suppress verbose SQL errors in production. |
| Credential exposure | Passwords stored/recoverable in plaintext | Store only salted, slow password hashes (bcrypt/argon2); SQLi then yields hashes, not usable logins. Rotate the hardcoded app secret into a secret manager. |
| Command injection | User value passed to a shell | Never build shell strings from input. Call binaries with an argument array and no shell (`subprocess.run(["ping","-c","1",host], shell=False)`); validate/allowlist the host; drop the feature if it is not essential. |
| Stored XSS | Output rendered unescaped | Contextual output encoding by default (the template auto-escapes; do not mark review bodies `|safe`); a strict Content-Security-Policy as a second layer; `HttpOnly` cookies so script cannot read the session. |
| Missing CSRF protection | State-changing request with no anti-forgery control | Anti-CSRF tokens on every state-changing request; `SameSite=Lax/Strict` cookies; re-authentication for sensitive actions like privilege changes. |

Fixing the SQLi alone still leaves IDOR, RCE, and XSS. Fixing all of them is the job; the chain just
makes the priority obvious.

### How a defender detects this assessment

An assessment that walks this methodology leaves a recognisable trail. A defender watching logs, a
WAF, and monitoring would see:

- **Recon/enumeration fingerprints.** A burst of 404s from content discovery (`ffuf`/gobuster), hits
  on `robots.txt`, `/.git/`, backup names, and a non-browser `User-Agent`. **Detect:** rate/404
  anomaly rules, alerts on access to sensitive-but-nonexistent paths, bot/UA heuristics.
- **IDOR enumeration.** One session requesting a sweep of sequential object IDs, many of which it does
  not own. **Detect:** per-session access-pattern monitoring; alert when one principal reads many
  objects belonging to others; **and** the authorisation check that makes those requests fail is
  itself the log signal.
- **SQL injection.** Requests containing `'`, `UNION SELECT`, `--`, `information_schema`, or
  `ORDER BY` in parameters; a spike of DB errors; unusual `UNION`/catalog queries in the DB log.
  **Detect:** WAF signatures for injection syntax, DB query logging and anomaly detection, alerting on
  application error-rate spikes. (Signatures are bypassable — treat them as detection, not prevention;
  parameterised queries are the prevention.)
- **Command injection.** Shell metacharacters (`;`, `|`, `$(`, backticks) in parameters; and, at the
  host, the web service process spawning unexpected children (`ping`, `cat`, `sh`). **Detect:** WAF
  payload signatures **and** host/EDR process-ancestry monitoring — a web worker spawning a shell is a
  high-fidelity alert that survives WAF evasion.
- **XSS / forced actions.** Script-like content (`<script>`, `onerror=`, `javascript:`) submitted into
  stored fields; state-changing requests (a role promotion) arriving without the expected anti-CSRF
  token or with a mismatched `Origin`/`Referer`. **Detect:** input monitoring on stored fields,
  server-side CSRF-token validation (a missing/invalid token is both the control and the alert),
  CSP violation reports.
- **The shape of the whole engagement.** Individually these events are noise; together — recon burst,
  then IDOR sweep, then injection, then a privileged login from the same source, then a shell spawn —
  they are a **kill chain**. The defensive equivalent of this module's lesson is **correlation**: a
  SIEM that stitches these events into one incident sees the assessment that any single rule would
  miss.

The symmetry is the takeaway: the attacker wins by combining weak findings; the defender wins by
combining weak signals.

## Key takeaways

- An assessment is a **process**, not a pile of exploits. The loop — scope, recon, enumerate, test,
  chain, post-exploit, report — is what produces coverage and a story.
- **Severity lives in context.** Rate findings by what they unlock, not by what they are in isolation.
  A chain's severity is its endpoint's.
- **Ask of every finding: what does this unlock?** That one question turns info disclosure → IDOR →
  SQLi → RCE from four separate bugs into one critical chain.
- **Notes and evidence are the deliverable's foundation.** Capture the exact request/response as you
  go; if you cannot reproduce it from your notes, it is not a finding yet.
- **Report for two readers:** leadership (executive summary, risk) and developers (specific
  remediation per link). Rate with a consistent CVSS-style model.
- **Defence is the mirror image:** fix every link (breaking one breaks the chain), and detect by
  correlating the weak signals the methodology leaves behind.

## Further reading

- OWASP **Web Security Testing Guide (WSTG)** — the canonical phase-by-phase web testing methodology.
- OWASP **Top 10** (current edition) — especially A01 Broken Access Control, A03 Injection, A05
  Security Misconfiguration.
- **Penetration Testing Execution Standard (PTES)** — engagement phases and reporting.
- **CVSS v3.1 Specification** (FIRST.org) — the severity model and calculator.
- **NIST SP 800-115**, *Technical Guide to Information Security Testing and Assessment*.
- **MITRE ATT&CK** — Initial Access `T1190` (Exploit Public-Facing Application), Execution `T1059`
  (Command and Scripting Interpreter); **CWE** `CWE-89` (SQLi), `CWE-78` (OS Command Injection),
  `CWE-79` (XSS), `CWE-352` (CSRF), `CWE-639`/`CWE-284` (IDOR / broken access control), `CWE-200`
  (information exposure).
- OWASP **Cheat Sheet Series** — SQL Injection Prevention, XSS Prevention, CSRF Prevention, Access
  Control.
