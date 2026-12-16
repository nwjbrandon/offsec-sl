# Assembling the Pieces: Java Security Essentials

Course: SJD-100, Module 09 (capstone) · Level 100 (OSCC-SJD) · Previous: *08 Using Databases with
Java* · Next: none. This module **chains** every earlier module in the course rather than teaching a
new topic. Assumes the course prerequisites (working Java; basic HTML/JavaScript/CSS/SQL and HTTP)
and Modules 01-08.

> **Scope and honesty.** This is the course **capstone**. There is no new vulnerability class here:
> the job is to pull the eight earlier modules together into one skill — a **secure code review** of a
> real, if tiny, Java web application, followed by remediation that you prove with a test suite. You
> audit a single deliberately-insecure **Spring Boot 3.x** app (`vuln-notes-app`) that contains **one
> representative flaw from each earlier module**: a verbose error / credential-logging leak (Module 02),
> missing input validation (Module 03), an output-encoding / XSS gap (Module 04), an insecure session
> cookie (Module 05), a security misconfiguration (Module 06), session fixation and weak logout
> (Module 07), and SQL injection (Module 08) — all under the lens of the secure-coding principles from
> Module 01. Everything runs on **your own machine**: the app plus a **local Docker PostgreSQL**
> (`postgres:16.4-alpine`). The only "attack" is you sending **your own** app crafted-but-benign input
> and watching a flaw fire — including a harmless canary row (`LAB-MARKER-5C1D9A2E`) you planted
> yourself. We do **not** cover password hashing, TLS termination, authorization models, CSRF tokens
> end-to-end, or dependency CVEs in depth — each is flagged where it belongs and several are out of
> scope for a 100-level course. We are also honest that a few properties (the cookie `Secure` flag,
> `SameSite`, session rotation, wildcard CORS) **cannot** be asserted reliably by a plain-HTTP JUnit
> client; those are verified with `curl` and config review instead, and we say so each time. This is a
> **build-then-fix** capstone: the app compiles and runs as shipped, the audit suite starts **red**,
> and you turn it **green** one flaw category at a time without weakening a single assertion.

## Learning objectives

By the end of this module you should be able to:

1. Perform a **structured secure code review** of a small Java web application: locate the trust
   boundaries, follow untrusted data from each entry point to each sink, and classify what you find
   by **CWE** and by the SJD-100 module that owns the fix.
2. Recognise, in real Spring Boot code and configuration, the **seven flaw categories** this course
   taught — and demonstrate each one **benignly against your own local app**.
3. **Remediate** each flaw with the canonical fix (parameterized queries, context-aware output
   encoding, Bean Validation, secure cookie attributes, hardened configuration, session-id rotation
   and real logout, safe error handling) **without breaking legitimate functionality**.
4. Prove remediation with a **measurable success condition**: a pinned JUnit + `curl` suite that goes
   from red to green as each category is fixed.
5. Explain **defense in depth** across the stack — why no single control is the whole answer — and map
   each finding to a layer (code, framework config, data store, deployment).
6. Describe how to **fold these checks into a secure SDLC**: SAST, DAST, dependency and secret
   scanning in CI, and peer code review, so the same flaws are caught before they ship.

## Background

### What a capstone review is

The earlier modules each drilled one idea in isolation. Real code does not arrive labelled. A
**secure code review** is the practitioner skill of reading an unfamiliar codebase and finding the
places where an ordinary coding decision was made *without the security question in mind* — exactly
the framing from Module 01. The capstone gives you that experience on a codebase small enough to hold
in your head but realistic enough that the flaws look the way they look in production.

A repeatable review method, which this module follows:

1. **Map the entry points.** Every place untrusted data crosses the **trust boundary** into your code:
   HTTP request parameters, form fields, headers, cookies, path variables. In `vuln-notes-app` these
   are the `/login`, `/notes` (GET search + POST add) and `/logout` endpoints, plus the actuator URLs.
2. **Follow the data to its sinks.** A **sink** is where data does something dangerous: a SQL query, an
   HTML response, a log line, an error message, a cookie. *Tainted input reaching a sink without the
   right control is the bug.*
3. **Classify.** Give each finding a **CWE** id, a location, a severity, and the one control that fixes
   it. Write it down — the review artifact is a report, not a feeling.
4. **Remediate and prove.** Apply the canonical fix and show, with a test, that the exploit no longer
   works **and** the feature still does.

### The target application

`vuln-notes-app` is a ~15-file Spring Boot 3.3.4 app on Temurin JDK 21: a user logs in, views and
searches their own notes, and adds notes. It talks to a local PostgreSQL via `JdbcTemplate` and renders
pages with Thymeleaf. It is deliberately insecure. Here is the data flow and where each flaw lives.

```mermaid
flowchart LR
    B[Your browser / curl / tests] -->|HTTP, local only| A

    subgraph A[vuln-notes-app  Spring Boot 3.3.4 - Java 21]
        AC["AuthController\n/login /logout"]
        NC["NotesController\n/notes GET+POST"]
        TPL["notes.html (Thymeleaf)"]
        CFG["application.properties\n+ WebConfig"]
        REPO["NoteRepository (JdbcTemplate)"]
    end

    A -->|JDBC as notes_app\nleast privilege| DB[("PostgreSQL 16.4\nlocal Docker\nnotes / users / secret_notes")]

    AC -. "F2 verbose error + log leak (CWE-209/532)" .-> B
    AC -. "F7 session fixation / weak logout (CWE-384/613)" .-> B
    AC -. "F8 SQL injection (CWE-89)" .-> REPO
    NC -. "F3 missing input validation (CWE-20)" .-> REPO
    TPL -. "F4 XSS / output encoding (CWE-79)" .-> B
    CFG -. "F5 insecure cookie (CWE-614/1004)" .-> B
    CFG -. "F6 misconfiguration: actuator + CORS (CWE-16/942)" .-> B
```

### Flaw-to-module map

Every flaw traces back to exactly one earlier module, so the capstone is a tour of the whole course.

| ID | Flaw (benign demo) | Module | CWE | Location | Canonical fix |
|----|--------------------|--------|-----|----------|---------------|
| F2 | Verbose error returned to client; password written to log | 02 Error Handling & Logging | CWE-209, CWE-532 | `AuthController` | Generic error to caller; never log secrets |
| F3 | Empty / oversized note accepted | 03 Input Validation | CWE-20 | `NoteForm`, `NotesController` | Bean Validation constraints + `@Valid` |
| F4 | `<script>` in a note body executes | 04 Output Encoding | CWE-79 | `notes.html` | `th:text` (context-aware escaping) not `th:utext` |
| F5 | Session cookie lacks `HttpOnly`/`Secure` | 05 HTTP Cookie Security | CWE-1004, CWE-614 | `application.properties` | `http-only=true`, `secure=true`, `same-site=strict` |
| F6 | `/actuator/env` leaks config; wildcard CORS | 06 Security Misconfiguration | CWE-16, CWE-942, CWE-200 | `application.properties`, `WebConfig` | Expose only `health`; remove wildcard CORS |
| F7 | Session id survives login; logout doesn't invalidate | 07 Web Session Management | CWE-384, CWE-613 | `AuthController` | `changeSessionId()` on login; `invalidate()` on logout |
| F8 | `admin' --` logs in; UNION leaks the canary | 08 Using Databases | CWE-89 | `AuthController`, `NoteRepository` | `PreparedStatement` / bound parameters |

Module 01 is not a row because it is the **lens**, not a single line: trust boundaries, *validate
input / encode output*, fail securely, least privilege and defense in depth show up in every fix.

## Technique walkthroughs

Each subsection is one finding: **what** it is, **why** it works, **where** it lives, how to see it
**benignly**, and the **fix principle**. (The lab asks you to apply the fixes yourself; the full
worked remediation with code is in `answers/`.)

### F8 — SQL injection in login and search (Module 08, CWE-89)

**What / why.** `AuthController.login` and `NoteRepository.searchByTitle` build SQL by **string
concatenation**, so untrusted input changes the query's **structure**, not just its data. The login
query becomes `... WHERE username = 'admin' --' AND password = '...'`: the `--` comments out the
password check. The search concatenates the term into a `LIKE`, so
`' UNION SELECT id, 'x','x', body FROM secret_notes --` pulls your planted `LAB-MARKER-5C1D9A2E` canary
out through the notes list.

**Benign demo.** POST `/login` with `username=admin' --`; you are logged in as admin with no password.

**Fix principle.** Parameterize every query — send a template with `?` placeholders and bind the
values separately, so a bound value is only ever **data** (Module 08). For a dynamic *identifier* (a
sort column), which cannot be bound, use an **allowlist**. Keep the least-privilege `notes_app` role as
a second layer: it has no `SELECT` on `secret_notes`, so even an un-fixed UNION hits a permission wall.

### F3 — Missing input validation (Module 03, CWE-20)

**What / why.** `NoteForm` carries no constraints and `NotesController.addNote` never validates it, so
the trust boundary has no gate: an empty title, a 10 MB body, or control characters all become a row.
Missing validation does not *by itself* cause the XSS or SQLi here (those are fixed at their own output
edges), but it enlarges every downstream attack surface and is the Module 03 skill.

**Benign demo.** POST a note with a 500-character title; it is stored without complaint.

**Fix principle.** Validate at the boundary with **Jakarta Bean Validation** (`@NotBlank`,
`@Size(max = …)`) on `NoteForm` and `@Valid` on the controller parameter, so a bad request returns
**400** instead of a bad row. Validation is an **allowlist** of what is acceptable, not a denylist of
what is not (Module 03).

### F4 — Output-encoding gap / stored XSS (Module 04, CWE-79)

**What / why.** `notes.html` renders the note body with Thymeleaf **`th:utext`**, which writes the value
**unescaped** into HTML. A stored body of `<script>…</script>` executes in any viewer's browser —
**stored** (persistent) XSS, the most dangerous kind. The note *title* beside it uses `th:text` and is
safe; the contrast is the lesson.

**Benign demo.** Add a note whose body is `<script>document.title='xss'</script>`, reload `/notes`,
watch it run in *your own* browser.

**Fix principle.** Encode output for its context (Module 04). In Thymeleaf that means `th:text`, which
HTML-escapes by default; reserve `th:utext` for values you have deliberately sanitised. Validation
(F3) is defense in depth here, **not** the fix — the fix is encoding at the output edge.

### F5 — Insecure session cookie (Module 05, CWE-1004 / CWE-614)

**What / why.** `application.properties` ships the session cookie with `http-only=false` (JavaScript can
read it, so an XSS like F4 can steal the session — the two flaws compound), `secure=false` (it rides
plaintext HTTP), and `same-site=none` (it is sent on cross-site requests, enabling CSRF-style abuse).

**Benign demo.** `curl -D - http://localhost:8080/notes` and read the `Set-Cookie` line: no `HttpOnly`,
no `Secure`.

**Fix principle.** Set `server.servlet.session.cookie.http-only=true`, `secure=true`, and
`same-site=strict` (or `lax`) (Module 05). *Honesty:* the `Secure` flag only takes effect over HTTPS and
cannot be asserted by a plain-HTTP test — verify it by config review and `curl`.

### F6 — Security misconfiguration (Module 06, CWE-16 / CWE-942 / CWE-200)

**What / why.** Two config-level flaws. `management.endpoints.web.exposure.include=*` with
`show-values=ALWAYS` publishes **every actuator endpoint**, so `/actuator/env` hands anyone your
configuration, including the datasource password placeholder. `WebConfig` adds a **wildcard CORS** rule
with `allowCredentials(true)`, letting any website make credentialed calls to your API.

**Benign demo.** `curl http://localhost:8080/actuator/env` returns your environment; a request with
`Origin: https://evil.example` comes back with permissive CORS headers.

**Fix principle.** Expose only what you need (`management.endpoints.web.exposure.include=health`), turn
off value disclosure, and remove the global CORS rule (this app serves its own pages and needs none)
(Module 06). Keep secrets in the environment, never in a file committed to the repo.

### F7 — Session fixation and weak logout (Module 07, CWE-384 / CWE-613)

**What / why.** `AuthController.login` reuses the **pre-login session id** instead of rotating it, so an
attacker who fixes a victim's session id before login rides the authenticated session afterwards
(**session fixation**). `logout` merely `removeAttribute`s the user instead of calling
`invalidate()`, so the session — and its cookie — stays alive after "logout" (**weak logout**).

**Benign demo.** With `curl -c`/`-b`, note the `JSESSIONID` before and after login: it does not change.

**Fix principle.** Call `request.changeSessionId()` immediately after successful authentication, and
`session.invalidate()` on logout (Module 07). *Honesty:* these are verified with `curl` in
`probe.sh`, not JUnit, because observing the id rotation reliably needs explicit cookie handling.

### F2 — Verbose error and credential logging (Module 02, CWE-209 / CWE-532)

**What / why.** `login` logs the username **and password** at INFO (`CWE-532`: secrets in logs), and its
`catch` block returns `"query failed: " + e.getMessage()` to the client, leaking the raw PostgreSQL
error — which, with F8, is a gift to an attacker tuning an injection (`CWE-209`).

**Benign demo.** POST `/login` with `username=x'`; the response contains a PostgreSQL `ERROR: …` string.
Grep the console: the password is printed in cleartext.

**Fix principle.** **Fail securely** (Module 01/02): log the event without the secret, return a generic
message to the caller, and keep the detail server-side at an appropriate level. Never log credentials,
tokens or session ids.

## Tools reference

| Tool | Pinned version | Use in this capstone | One-line example |
|------|----------------|----------------------|------------------|
| Temurin JDK | 21 LTS | Build/run the app and tests | `java -version` |
| Maven | 3.9.x | Build, test, SAST | `mvn test` |
| Spring Boot | 3.3.4 | The app framework (parent BOM pins starters) | `mvn spring-boot:run` |
| Docker + Compose | current | Local PostgreSQL | `docker compose up -d` |
| PostgreSQL | `postgres:16.4-alpine` | The database | `docker compose exec db psql -U postgres -d notesdb` |
| SpotBugs + FindSecBugs | 4.8.5.0 / 1.13.0 | SAST (SQLi, XSS findings) | `mvn spotbugs:check` |
| OWASP dependency-check | 10.0.4 | Dependency (SCA) scan | `mvn org.owasp:dependency-check-maven:check` |
| curl | system | Observe cookies, CORS, actuator, sessions | `curl -D - http://localhost:8080/notes` |

## Common pitfalls

- **Fixing the symptom, not the sink.** Escaping quotes by hand instead of parameterizing; HTML-encoding
  in the controller instead of at the template; validating length but still concatenating into SQL.
  Each flaw has one **canonical** fix at its **own** edge — apply that.
- **Treating validation as the fix for injection.** Input validation (F3) shrinks the attack surface but
  is **not** the fix for SQLi (F8) or XSS (F4). Those are fixed at the output edge.
- **Weakening the tests to pass them.** The assertions are the specification. If a test is red, the code
  is wrong, not the test.
- **Leaving one layer unfixed.** The cookie (F5) and XSS (F4) flaws **compound**: fix both. Least
  privilege (the `notes_app` role) contains F8 but does not remove it.
- **Forgetting the DB must be up.** The JUnit suite talks to the real local PostgreSQL; a connection
  error is almost always a container that is not `healthy` yet.
- **Assuming green JUnit means "done".** The `Secure` flag, `SameSite`, CORS and session rotation are
  verified by `curl`/config review, not JUnit — check those too.

## Key takeaways

- A capstone is a **skill**, not a topic: read unfamiliar code, follow untrusted data to its sinks,
  classify by CWE, fix at the right edge, and prove it.
- The seven flaws are the seven earlier modules wearing production clothes. The fixes are the same ones
  you already learned — the new thing is finding them yourself.
- **Defense in depth** means layers: validate input, encode output, harden config, scope DB privileges,
  secure the session and its cookie. No single control is the whole answer.
- Security is **provable**. A red-to-green test suite turns "I think it's fixed" into "here is the test
  that fails on the vulnerable code and passes on the fix."

## Further reading

- OWASP **Top 10 (2021)** — maps directly onto these flaws (A01 Broken Access/CORS, A03 Injection,
  A05 Security Misconfiguration, A07 Identification & Authentication). <https://owasp.org/Top10/>
- OWASP **Cheat Sheet Series**: *Injection Prevention*, *Cross Site Scripting Prevention*, *Input
  Validation*, *Session Management*, *Error Handling*, *Logging*. <https://cheatsheetseries.owasp.org/>
- OWASP **Code Review Guide** (methodology). <https://owasp.org/www-project-code-review-guide/>
- OWASP **ASVS** (Application Security Verification Standard) — a checklist to grade against.
- **MITRE CWE**: CWE-20, CWE-79, CWE-89, CWE-209, CWE-384, CWE-532, CWE-614, CWE-942, CWE-1004.
  <https://cwe.mitre.org/>
- **Spring Boot reference**: *Actuator endpoints*, *Session cookie properties*; **Thymeleaf**:
  *escaped vs. unescaped text*; **Jakarta Bean Validation 3.0** spec.

## Detection and mitigation

The capstone's final skill is making these findings **repeatable in a pipeline** so the next
developer cannot reintroduce them. This is the secure SDLC wrap-up for the whole course.

**1. SAST (static analysis) in CI.** `mvn spotbugs:check` with **FindSecBugs** flags the concatenated
`JdbcTemplate`/`Statement` SQL (F8) and other taint-to-sink patterns before code merges. Run it on
every pull request and fail the build on new high-confidence findings. SAST is strong on injection and
weak on logic/config — pair it with the checks below.

**2. DAST (dynamic analysis).** Point **OWASP ZAP** (baseline scan) at your *running* local app to
catch what SAST cannot see from source: the reflected/stored XSS (F4), the missing cookie flags (F5),
the exposed actuator endpoints and permissive CORS (F6), and verbose error responses (F2). Keep it on
localhost against your own app.

**3. Dependency scanning (SCA).** `mvn org.owasp:dependency-check-maven:check` (pinned 10.0.4) compares
your declared dependencies against the NVD and fails on known-vulnerable libraries — the supply-chain
layer this capstone's hand-written flaws don't cover but every real app needs. (First run downloads the
NVD data cache and is slow; cache it in CI.)

**4. Secret scanning.** Run **gitleaks** (or the platform's native secret scanning) in CI so a password
or token pasted into `application.properties` — the F6 anti-pattern — is caught before it is committed.
In this lab the DB password is a placeholder read from `DB_PASSWORD`; keep real secrets in the
environment or a vault, never in the repo.

**5. Peer code review.** Tooling misses intent. A human reviewer using the method in *Background* —
map entry points, follow data to sinks, classify, demand a test — catches the session (F7) and
authorization gaps that scanners rubber-stamp. Make "where is the test that proves this is fixed?" a
required review question.

**6. The checklist, mapped to this course.** Before merge, confirm for every change:

| Check | Owning module | Fires on |
|-------|---------------|----------|
| All SQL uses bound parameters / allowlisted identifiers | 08 | F8 |
| Untrusted input validated at the boundary (allowlist) | 03 | F3 |
| All dynamic output encoded for its context | 04 | F4 |
| Session cookies set `HttpOnly` + `Secure` + `SameSite` | 05 | F5 |
| Framework hardened: minimal actuator surface, no wildcard CORS, no secrets in files | 06 | F6 |
| Session id rotated on login; invalidated on logout; sensible timeout | 07 | F7 |
| Errors fail securely; no secrets or internals in responses/logs | 02 | F2 |
| Secure-coding principles applied throughout (least privilege, defense in depth) | 01 | all |

Run SAST + SCA + secret scanning on every push, DAST on a schedule against a running instance, and
require code review with a passing security test suite to merge. That pipeline, not heroics, is what
keeps the seven flaws from coming back.
