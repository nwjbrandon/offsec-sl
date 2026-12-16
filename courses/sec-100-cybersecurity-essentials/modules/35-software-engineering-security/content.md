# Software Engineering Security

Course: SEC-100 (Cybersecurity Essentials) · Module 35 · Level 100 (OSCC-SEC)
Previous: Introduction to Building Skills for Cybersecurity · Next: Foundational Input Validation Concepts

Module 34 introduced the **security mindset** for people who *build* things — developers, sysadmins,
anyone whose code or configuration becomes someone else's attack surface. This module turns that mindset
into a discipline: **secure software engineering**. The core idea is simple and, once you see it, hard to
unsee: *security is not a feature you add at the end; it is a property of how the software was built.* A
bug found in a design review costs minutes to fix; the same bug found by an attacker in production costs
an incident, a breach notification, and sometimes the company. This module is about building so that the
expensive version never happens.

This is a level-100 module, so we define every term and build every concept from first principles. You
will meet the **Secure Software Development Life Cycle (SDLC)** and the idea of **shifting security
left**; **threat modeling** with STRIDE and data-flow diagrams; the handful of **secure-coding
principles** that prevent most vulnerabilities; the common **vulnerability classes seen from the
developer's side** and the concrete code change that fixes each; the **application-security testing
tools** (SAST, DAST, IAST, SCA, secret scanning) and where each belongs in a CI/CD pipeline; and
**security code review**. The hands-on lab is an **entirely offline** secure code review: you take a
small, deliberately insecure Python module, find and fix every planted flaw, and prove the fix with a
pinned scanner, an offline dependency check, and a security unit test.

> Scope note. Module 36 goes deep on **input validation** specifically (how to safely handle untrusted
> input). This module stays broad — the *whole* secure development life cycle — and treats input
> validation as one principle among many. Module 38 covers **assurance testing** and compliance. We
> keep those depths for their modules and point to them where they connect.

## Learning objectives

By the end of this module you should be able to:

1. Describe the **Secure SDLC** phase by phase (requirements → design → implementation → testing →
   deployment → maintenance) and explain what **"shift left"** means and why it saves money and risk.
2. Perform a basic **threat model**: draw a **data-flow diagram** with **trust boundaries** and apply
   **STRIDE** to enumerate threats against a simple system.
3. State and apply the core **secure-coding principles** — least privilege, defense in depth, fail
   securely, complete mediation, minimize attack surface, secure defaults, and never trust input.
4. Recognise the common **vulnerability classes from a developer's point of view** (injection, XSS,
   broken authn/session, hardcoded secrets, weak crypto, insecure deserialization, vulnerable
   dependencies) and name the **specific code fix and CWE** for each.
5. Explain the **application-security testing types** — SAST, DAST, IAST, SCA, secret scanning — and
   place each at the right **stage of a CI/CD pipeline**.
6. Conduct a **security code review**, and describe the secure-development practices (threat modeling,
   SAST/DAST/SCA in CI, dependency pinning + SBOM, secrets management, security regression tests) that
   keep flaws out at awareness level, referencing **OWASP ASVS / Proactive Controls** and **SLSA**.

## Background

### Why build security in — the cost argument

Software defects are cheapest to fix the earlier you catch them. A requirement written carefully, or a
design flaw caught at a whiteboard, costs a conversation. The same flaw caught in code review costs a
pull-request comment. Caught by a scanner in CI it costs a build. Caught in production it costs an
emergency patch; caught by an attacker it costs a breach. The curve is steep — each stage later is
roughly an order of magnitude more expensive — and security defects follow the same curve as any other
defect. That single observation is the economic engine behind everything in this module: **the earlier
in the life cycle security attention lands, the less it costs and the less risk it leaves.**

Security defects also differ from ordinary bugs in one important way. A functional bug annoys a user who
did not do anything unusual. A **security** bug sits quietly until someone *deliberately* does something
unusual to trigger it. Your test suite exercises the happy path; an attacker exercises the path you never
imagined. So "it passed QA" tells you nothing about security — you have to go looking for the unhappy
paths on purpose. That is what threat modeling, secure review, and the AppSec tools below are all for.

### The Secure Software Development Life Cycle (SDLC)

A normal SDLC is just the stages software passes through from idea to retirement. A **Secure** SDLC adds
a security activity to every stage instead of bolting a single "security test" onto the end. The stages,
and the security work in each:

```
  REQUIREMENTS  ──▶   DESIGN     ──▶  IMPLEMENTATION ──▶   TESTING    ──▶  DEPLOYMENT  ──▶  MAINTENANCE
  ────────────       ────────         ───────────────      ─────────       ──────────       ───────────
  security &         threat model,    secure coding,        SAST / DAST     secure config,   patching,
  abuse-case         secure design,   code review,          IAST / SCA,     secrets mgmt,    monitoring,
  requirements;      trust bounds;    SCA + secret          security unit    hardening,       dependency
  data classify;     pick safe        scanning in the       & fuzz tests;    SBOM publish,    updates, IR,
  compliance         defaults &       IDE and on commit     pen test         SLSA provenance  retirement
                     patterns
      │                                                                                            │
      └─────────────────────────── feedback: findings re-enter earlier stages ◀───────────────────┘
```

The arrows at the bottom matter: it is a **loop**, not a line. A vulnerability found in a pen test during
deployment becomes a new requirement and a new threat-model entry for the next release. Nothing here is
"done once."

### "Shift left"

Read the diagram left to right as time. **Shifting left** means moving security activities *toward the
left* — doing them earlier. Instead of a security team finding problems in a pen test the week before
launch (far right, expensive, late), developers catch them while designing and coding (far left, cheap,
early): the IDE flags a dangerous function as you type, a pre-commit hook blocks a hardcoded secret, a
pull request runs a scanner before a human reviews it. Shift-left does **not** mean "delete the pen test";
it means stop *relying* on the pen test to find things that a design review or a linter should have caught
first. The pen test then finds the subtle, design-level issues worth a human's time.

A closely related modern phrase is **DevSecOps**: folding security into the DevOps pipeline so that
security checks run automatically on every commit and build, as code, rather than as a manual gate.

### Threat modeling

**Threat modeling** is structured thinking about what could go wrong, done *before* you build, so you
design the defenses in rather than discover you needed them later. The classic way to start is four
questions (from Adam Shostack):

1. **What are we building?** — draw it.
2. **What can go wrong?** — enumerate threats.
3. **What are we going to do about it?** — decide mitigations.
4. **Did we do a good job?** — validate.

**Data-flow diagram (DFD) and trust boundaries.** You answer "what are we building?" with a simple
picture: **external entities** (users, other systems), **processes** (your code), **data stores**
(databases, files), and **data flows** (arrows between them). Then you draw **trust boundaries** —
dotted lines where data crosses from somewhere less trusted to somewhere more trusted (e.g. from the
public internet into your server, or from your app to the database). *Every arrow that crosses a trust
boundary is where attacks happen*, because that is where untrusted input meets trusted code.

```
         ┌ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ┐
         .  trust boundary: public internet │ your server .
   ┌──────────┐   HTTP request   ┌────────────────┐   SQL   ┌──────────────┐
   │  Browser │ ───────────────▶ │  Web app (proc) │ ──────▶ │  Database    │
   │ (user)   │ ◀─────────────── │                 │ ◀────── │  (data store)│
   └──────────┘   HTML response  └────────────────┘  rows   └──────────────┘
         .                       │        ▲                                 .
         └ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ │ ─ ─ ─ ─│ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─┘
                                  ▼        │
                              ┌──────────────┐
                              │ Secrets /    │   <- another boundary: app │ secret store
                              │ config store │
                              └──────────────┘
```

**STRIDE.** To answer "what can go wrong?" for each element and each boundary-crossing flow, walk the
**STRIDE** mnemonic (from Microsoft). Each letter is a threat category and the property it violates:

| Letter | Threat | Violates | Example | Typical defense |
|---|---|---|---|---|
| **S** | **Spoofing** identity | Authentication | Logging in as someone else | Strong authentication, MFA |
| **T** | **Tampering** with data | Integrity | Changing a price in transit | Signing, hashing, input validation, TLS |
| **R** | **Repudiation** | Non-repudiation | "I never made that transfer" | Secure audit logging |
| **I** | **Information disclosure** | Confidentiality | Leaking other users' data | Encryption, access control, least data |
| **D** | **Denial of service** | Availability | Flooding the service | Rate limits, quotas, timeouts |
| **E** | **Elevation of privilege** | Authorization | A normal user becoming admin | Least privilege, complete mediation |

Notice STRIDE maps neatly onto the CIA triad you met in Module 01 (plus authentication,
authorization, and non-repudiation). For a level-100 model you do not need a tool — a diagram on a
whiteboard and one pass of STRIDE per trust boundary already surfaces most of the serious problems.

### The secure-coding principles

Decades of vulnerabilities reduce to a short list of principles (Saltzer and Schroeder first wrote many
of them down in 1975; OWASP restates them as **Proactive Controls** and the design requirements in
**ASVS**). Internalise these seven and you will avoid most flaws before you write them:

- **Least privilege.** Every component runs with the *minimum* permissions it needs and no more. The web
  app connects to the database as a user that can read and write its own tables, *not* as `root`/`sa`. A
  container runs as a non-root user. If that component is compromised, the blast radius is small.
- **Defense in depth.** Never rely on a single control. Validate input *and* parameterize the query
  *and* run the DB user with least privilege. If one layer fails, another still stops the attack.
- **Fail securely.** When something goes wrong, fail *closed* (deny), not *open* (allow). An error in the
  authorization check must deny access, not skip the check. Do not leak stack traces or internal details
  in error messages.
- **Complete mediation.** Check authorization on *every* access to a protected resource, every time —
  not once at login and then trust the session blindly. Never assume "they already passed the check
  earlier."
- **Minimize the attack surface.** Every feature, endpoint, parameter, open port, and dependency is a
  thing an attacker can poke. Turn off what you do not use; do not ship debug endpoints to production.
- **Secure defaults.** The out-of-the-box configuration must be the safe one. Security should be opt-out
  for the user, never opt-in. No default passwords; TLS on by default; the framework's auto-escaping
  left enabled.
- **Never trust input.** Treat *all* data from outside your trust boundary as hostile until proven
  otherwise — request parameters, headers, cookies, file uploads, data from other services, even data
  read back from your own database. This is the principle Module 36 expands into a full discipline.

Two more worth naming: **keep it simple** (complex code hides bugs — the simplest design that works is
the most secure) and **don't roll your own crypto / auth** (use vetted libraries; the odds you implement
AES or a password hash correctly from scratch are poor).

## Technique walkthroughs

This section is organised as the lab is: each common vulnerability class, seen from the *developer's*
side, with the concrete fix and the **CWE** (Common Weakness Enumeration — MITRE's dictionary of software
weakness *types*; a CWE is a *class* of bug, where a CVE from Module 26 is a specific *instance* in a
specific product). These are the planted flaws you will hunt in the lab.

### 1. Injection → parameterize (CWE-89, SQL injection)

**What goes wrong.** The developer builds a command or query by *gluing untrusted input into a string*:

```python
# VULNERABLE - CWE-89
cur.execute("SELECT * FROM users WHERE name = '" + username + "'")
```

If `username` is `' OR '1'='1`, the query's *meaning* changes — the data became code. This is the root of
all injection: mixing a trusted command with untrusted data in the same string.

**The fix — parameterized queries (prepared statements).** Hand the query and the data to the database
*separately* so the data can never be parsed as SQL:

```python
# SECURE - the ? is a bound parameter; username can never become code
cur.execute("SELECT * FROM users WHERE name = ?", (username,))
```

The same idea generalises: for **OS commands**, pass an argument *list* and never a shell string (see
next). For **LDAP, XML, NoSQL**, use the library's parameterized/escaping API. The principle is one line:
**keep code and data in separate channels.**

### 2. OS command injection → no shell, pass an argument list (CWE-78)

```python
# VULNERABLE - CWE-78: a shell parses the whole string, so "; rm -rf /" runs
subprocess.check_output("ping -c 1 " + host, shell=True)
```

```python
# SECURE: no shell, host is one argv element and cannot inject extra commands
subprocess.check_output(["ping", "-c", "1", host])
```

`shell=True` with any untrusted substring is the red flag. Dropping the shell and passing a list fixes it;
for cases that genuinely need a program's own argument parsing, validate against a strict allowlist first.

### 3. Cross-site scripting (XSS) → output encoding (CWE-79)

Injection's cousin on the *output* side: untrusted data placed into an HTML page without encoding, so the
browser runs it as script.

```python
# VULNERABLE - CWE-79: a name of "<script>steal()</script>" executes in the victim's browser
return "<h1>Hello " + name + "</h1>"
```

```python
# SECURE: encode for the HTML context so < becomes &lt; and the browser renders, never executes
import html
return "<h1>Hello " + html.escape(name) + "</h1>"
```

The fix is **context-aware output encoding**: encode data for the exact place it lands (HTML body, HTML
attribute, JavaScript, URL — each needs different encoding). In practice you let a template engine with
**auto-escaping on by default** (Jinja2, React, etc.) do this — a secure default — and you do *not* turn
it off. (Where to *validate* that input in the first place is Module 36.)

### 4. Broken authentication and session management (CWE-287, CWE-384)

Common developer-side mistakes: storing passwords in plaintext or with a fast hash; no account lockout or
rate limit on login (lets attackers brute-force); predictable or non-expiring session tokens; not
rotating the session ID after login (**session fixation**). Fixes: authenticate with a vetted library;
store passwords with a **slow, salted password hash** (bcrypt, scrypt, Argon2, or PBKDF2 — *never* MD5 or
raw SHA-256, see next); generate session tokens with a **cryptographically secure random source**
(`secrets` in Python, not `random`); set `HttpOnly`, `Secure`, `SameSite` on cookies; expire and rotate
sessions. This is **complete mediation** plus **don't roll your own auth**.

### 5. Hardcoded secrets → a secrets manager / environment (CWE-798)

```python
# VULNERABLE - CWE-798: the key is in source control forever, visible to everyone with repo access
API_KEY = "sk_live_51Hf4keK3Y_do_not_use"
```

Secrets committed to a repository are one of the most common real-world leaks — they end up in Git
history, in CI logs, in forks, on laptops. **The fix:** load secrets at runtime from the environment or a
dedicated **secrets manager** (HashiCorp Vault, AWS Secrets Manager, cloud KMS), never from source:

```python
import os
API_KEY = os.environ["API_KEY"]        # supplied by the deploy environment / secrets manager
```

Then: add a **secret scanner** (below) to CI so a committed secret fails the build, and **rotate** any
secret that was ever committed — removing it from the current file does not remove it from history.

### 6. Weak cryptography (CWE-327)

Using a broken or inappropriate algorithm: MD5 or SHA-1 for anything security-relevant (both have
practical collisions), a fast hash for passwords, ECB mode, hardcoded IVs, or a home-grown cipher.

```python
# VULNERABLE - CWE-327: MD5 is fast and broken; terrible for password storage
digest = hashlib.md5(password.encode()).hexdigest()
```

```python
# SECURE: a slow, salted KDF built for passwords
import os, hashlib
salt = os.urandom(16)
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
```

Rule of thumb: **use well-known algorithms through well-maintained libraries** and pick the one built for
the job (password hashing ≠ general hashing ≠ encryption).

### 7. Insecure deserialization (CWE-502)

Turning attacker-controlled bytes back into objects with a deserializer that can execute code or
instantiate arbitrary types:

```python
# VULNERABLE - CWE-502: pickle can run arbitrary code during loads()
session = pickle.loads(cookie_bytes)
```

```python
# SECURE: a data-only format with no code execution
import json
session = json.loads(cookie_text)
```

The fix is to deserialize untrusted data with a **data-only format** (JSON) and never a code-capable one
(`pickle`, `yaml.load` without `SafeLoader`, Java native serialization). If you must use such a format,
only do so for data you fully trust.

### 8. Vulnerable and unmanaged dependencies → SCA, pinning, SBOM (CWE-1104, CWE-1395)

Most of a modern application is code you did not write — open-source libraries and their transitive
dependencies. A known **CVE** (Module 26) in any of them is *your* vulnerability. And the **supply chain**
itself is an attack surface: a maintainer account gets compromised, a malicious version is published, a
typosquatted package name is installed. Three practices manage this:

- **Software Composition Analysis (SCA):** a tool that reads your dependency manifest/lockfile, lists
  every direct and transitive dependency, and flags ones with known CVEs. Run it in CI. (`pip-audit`,
  OWASP Dependency-Check, `npm audit`, Trivy, Grype.)
- **Pinning + a lockfile.** Pin exact versions (`requests==2.32.3`, not `requests>=2`) and commit a
  lockfile with hashes, so every build uses the *same, reviewed* code and a malicious new upload cannot
  silently enter.
- **SBOM (Software Bill of Materials).** A machine-readable inventory of every component in your build
  (formats: **CycloneDX**, **SPDX**). When the next Log4Shell lands, an SBOM answers "are we affected?"
  in seconds instead of days.

At awareness level, **SLSA** (Supply-chain Levels for Software Artifacts, "salsa") is an industry
framework of increasing guarantees about *build provenance* — proof that an artifact was built from the
source you think it was, by a trusted builder, unmodified. You do not implement SLSA in this course; you
should recognise the name and know it addresses the "did this binary really come from that source?"
problem.

### 9. Application-security testing — the tool types and where they fit

Five categories of automated security testing, and the stage of the pipeline each belongs to. None
replaces the others; defense in depth applies to tooling too.

| Type | Full name | How it works | Needs running app? | Finds | CI stage |
|---|---|---|---|---|---|
| **SAST** | Static Application Security Testing | Reads source/bytecode without running it (pattern + data-flow analysis) | No | Code-level flaws: injection, hardcoded secrets, weak crypto | IDE + on every commit/PR |
| **SCA** | Software Composition Analysis | Reads the dependency manifest, matches against CVE databases | No | Vulnerable/malicious dependencies | On commit + nightly |
| **Secret scanning** | — | Regex/entropy over the code & git history | No | Committed keys, tokens, passwords | Pre-commit + on push |
| **DAST** | Dynamic Application Security Testing | Attacks a *running* app from outside (like a scanner/pen-tester) | Yes | Runtime/config issues, some injection, auth flaws | Against a test/staging deploy |
| **IAST** | Interactive Application Security Testing | An agent *inside* the running app watches execution during tests | Yes | Confirmed runtime flaws, fewer false positives | During functional/integration tests |

Mapped onto the pipeline, shifting left:

```
  developer IDE ─▶  git commit ─▶  pull request ─▶  build  ─▶  deploy to staging ─▶  release
  ───────────      ──────────      ────────────    ──────     ──────────────────     ───────
  SAST plugin,     secret scan     SAST + SCA       build      DAST / IAST against    SBOM +
  linters          (pre-commit)    gate the PR      SBOM       the running app        provenance
```

The guiding idea: **cheap, fast, no-app-needed checks (SAST, SCA, secret scanning) run early and often;
expensive checks that need a running app (DAST, IAST) run later against a deployed test environment; a
human pen test (Module 17) finds what the tools cannot.** Every tool produces **false positives** (it
flags something that is not a real bug) and **false negatives** (it misses a real one) — a developer must
triage findings, not trust them blindly.

### 10. Security code review

A **security code review** is a human reading code specifically for security, complementing (not
replacing) the automated tools. It catches logic and design flaws tools miss — a missing authorization
check, a trust boundary crossed without validation, a subtle race. A practical approach for a reviewer:

1. **Start at the trust boundaries.** Follow untrusted input from where it enters (request params,
   headers, uploads, external APIs) to where it is used (a query, a command, a file path, HTML output).
   Every such path is a candidate.
2. **Check the dangerous sinks.** Grep for the usual suspects: query/command execution, `eval`/`exec`,
   deserialization, file-path handling, template rendering, crypto calls, and anything named `secret`,
   `key`, `token`, `password`.
3. **Verify the controls exist and run every time.** Is input validated and output encoded? Is the query
   parameterized? Is authorization checked on *this* path (complete mediation)? Does it fail closed?
4. **Map each finding to a CWE and a fix**, and write it up so the author can act on it.

Reviews are most effective as a required step on every pull request (shifted left), with the AppSec tools
running first so the human spends time on judgment, not on things a linter already flagged.

## Tools reference

All tools below are *representative*; the graded lab uses a small stdlib scanner so it runs with zero
installs, and names the real tools here for awareness. Pin exact versions in real pipelines.

| Tool | Category | One-line example |
|---|---|---|
| `semgrep` | SAST (multi-language, rule-based) | `semgrep --config ./rules/ src/` — run pinned, offline rules |
| `bandit` | SAST for Python | `bandit -r app/` — flags `eval`, `shell=True`, weak hashes |
| `pip-audit` | SCA (Python) | `pip-audit -r requirements.txt` — CVEs in pinned deps |
| OWASP Dependency-Check | SCA (multi-language) | scans a project tree, emits an HTML/JSON report |
| `gitleaks` / `trufflehog` | Secret scanning | `gitleaks detect` — secrets in working tree + git history |
| OWASP ZAP | DAST | spiders and attacks a running app in staging |
| `syft` / CycloneDX tools | SBOM generation | `syft dir:. -o cyclonedx-json` — produce an SBOM |
| `scan.py` (this lab) | SAST substitute (stdlib) | `python3 scan.py app/app.py` — offline AST + regex checks |
| `depcheck.py` (this lab) | SCA substitute (stdlib) | `python3 depcheck.py app/requirements.txt` — offline advisory match |

## Common pitfalls

- **Treating security as a final gate.** A single pen test the week before launch finds problems too late
  and too expensively. Spread the activities across the whole SDLC.
- **Blocking on noise.** Tools produce false positives; a pipeline that fails on every low-confidence
  finding gets disabled by frustrated developers. Tune rules, triage, and gate on what matters.
- **Validating input but concatenating it anyway.** Input validation is *not* a substitute for
  parameterizing the query or encoding the output. Do both (defense in depth).
- **"We removed the secret from the file."** Deleting a committed secret does not remove it from git
  history or undo its exposure — you must **rotate** it.
- **Pinning direct deps but ignoring transitive ones.** The vulnerable library is usually three levels
  deep. Use a lockfile and SCA that sees the whole tree.
- **Encoding for the wrong context.** HTML-encoding data that lands in a JavaScript string or a URL does
  not protect it. Encode for the exact sink.
- **Trusting data from your own database.** Data you stored earlier may have come from a user. Re-encode
  on output; a stored value is still untrusted input (stored XSS).
- **Rolling your own crypto or auth.** Almost always introduces a flaw. Use vetted libraries.

## Detection and mitigation

Secure-development practices, pulled together — this is the checklist a team builds security in with.

- **Threat model early, in the design phase.** Draw the DFD, mark trust boundaries, run STRIDE over each
  boundary-crossing flow, and turn the mitigations into requirements and backlog items. Re-model when the
  design changes. This is the single highest-leverage "shift-left" activity.
- **Adopt secure-coding standards and safe defaults.** Write to OWASP **Proactive Controls** and the
  relevant **ASVS** level; prefer frameworks with safe defaults (auto-escaping templates, parameterized
  ORMs) and keep those defaults on. Codify the standard so reviews check against it.
- **Put SAST, SCA, and secret scanning in CI, shifted left.** Run SAST and secret scanning on every
  commit/PR (and in the IDE); run SCA on every build and nightly against the CVE feed; fail the build on
  high-confidence, high-severity findings; triage the rest. Add **DAST/IAST** against a staging deploy for
  runtime and config issues.
- **Pin dependencies, keep a lockfile, publish an SBOM.** Pin exact versions with hashes so builds are
  reproducible and a malicious upload cannot slip in; generate a CycloneDX/SPDX **SBOM** per build so you
  can answer "are we affected?" instantly; watch build **provenance** (**SLSA**) at awareness level.
- **Manage secrets properly.** No secrets in source; load from environment or a secrets manager; scan to
  keep them out; **rotate** anything exposed; use least-privilege, short-lived credentials.
- **Require security code review on every change.** Humans find the logic, authorization, and
  design-level flaws tools miss. Review at the trust boundaries and the dangerous sinks; map findings to
  CWEs and fixes.
- **Write security regression tests.** For every security bug you fix, add a **unit/integration test that
  reproduces the attack and asserts it now fails** — so the fix cannot silently regress in a later change.
  This is how a one-time fix becomes a permanent guarantee.

## Key takeaways

- Security is a **property of how software is built**, not a feature added at the end. Build it in across
  the whole **Secure SDLC** and **shift left** — the earlier a flaw is caught, the cheaper and safer.
- **Threat model** before you build: draw a **data-flow diagram**, mark **trust boundaries**, and walk
  **STRIDE** over each crossing. Attacks live where untrusted data meets trusted code.
- Internalise the **secure-coding principles** — least privilege, defense in depth, fail securely,
  complete mediation, minimize attack surface, secure defaults, never trust input — and most
  vulnerabilities never get written.
- Know the common **vulnerability classes and their one-line fixes**: injection → parameterize; XSS →
  context-aware output encoding; broken authn → vetted libraries + slow password hashes + secure session
  tokens; hardcoded secrets → secrets manager + rotate; weak crypto → vetted algorithms; insecure
  deserialization → data-only formats; vulnerable deps → **SCA + pinning + SBOM**.
- Use the right **AppSec test at the right stage**: SAST, SCA, and secret scanning early and often
  (no running app needed); DAST/IAST against a running staging deploy; human **security code review** and
  pen testing for what tools miss. Every tool has false positives and negatives — triage, don't trust
  blindly.
- Reference the industry's shared language: **OWASP ASVS / Proactive Controls** for what secure code must
  do, **CWE** for weakness types, **SBOM** (CycloneDX/SPDX) for component inventory, and **SLSA** for
  build provenance.

## Further reading

Public references only.

- OWASP — *Application Security Verification Standard (ASVS)*: https://owasp.org/www-project-application-security-verification-standard/
- OWASP — *Top 10 Proactive Controls*: https://owasp.org/www-project-proactive-controls/
- OWASP — *Threat Modeling* and the *Threat Modeling Cheat Sheet*: https://owasp.org/www-community/Threat_Modeling
- Microsoft — *The STRIDE Threat Model*: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- NIST SP 800-218 — *Secure Software Development Framework (SSDF)*: https://csrc.nist.gov/pubs/sp/800/218/final
- MITRE — *CWE (Common Weakness Enumeration)* and the *CWE Top 25*: https://cwe.mitre.org/
- Saltzer & Schroeder — *The Protection of Information in Computer Systems* (1975), origin of the design principles
- *SLSA — Supply-chain Levels for Software Artifacts*: https://slsa.dev/
- OWASP — *CycloneDX* SBOM standard: https://cyclonedx.org/ · SPDX: https://spdx.dev/
- OWASP — *Code Review Guide*: https://owasp.org/www-project-code-review-guide/
