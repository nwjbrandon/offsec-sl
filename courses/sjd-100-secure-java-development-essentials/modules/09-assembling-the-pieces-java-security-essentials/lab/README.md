# Lab: Assembling the Pieces — Secure Code Review of vuln-notes-app

Course: SJD-100, Module 09 (capstone)

## Goal

Audit one small, deliberately-insecure **Spring Boot 3.x** web application
(`vuln-notes-app`), find the **seven** planted flaws — one representative flaw
from each earlier module (02-08) — demonstrate each one **benignly against your
own local app**, then **remediate every flaw without breaking functionality**.

Success = the pinned audit suite goes from **red to green**, one flaw category
at a time, with the assertions **unchanged**. The JUnit suite
(`SecurityAuditTests`) covers the categories a plain-HTTP test can prove; the
`curl` script (`curl/probe.sh`) covers the ones it cannot (cookie `Secure`
flag, `SameSite`, session rotation, weak logout, wildcard CORS). You are done
when `mvn test` is all-green **and** every `probe.sh` section reads the way its
"want after fix" line says.

This is a **build-then-fix** lab: the app compiles and runs as shipped, and the
audit suite fails on purpose. Everything runs on **your own machine** — the app
plus a local Docker PostgreSQL. No network, no third-party systems. The only
"secret" is a harmless canary string (`LAB-MARKER-5C1D9A2E`) you seeded
yourself. **There is no solution in this folder** — worked remediation lives in
[`../answers/`](../answers/). Try it first.

## Requirements

- **Temurin (Eclipse Adoptium) JDK 21 LTS** — pinned. Check with `java -version`.
- **Maven 3.9.x** — pinned. Check with `mvn -v`.
- **Docker** with the **Compose** plugin — check with `docker compose version`.
- The project in [`vuln-notes-app/`](vuln-notes-app/). Pinned pieces:
  - **Spring Boot 3.3.4** (the parent BOM pins every starter, the PostgreSQL
    driver, Thymeleaf and JUnit 5 — see `pom.xml`)
  - PostgreSQL **`postgres:16.4-alpine`** (tag pinned in `docker-compose.yml`)
  - SpotBugs **4.8.5.0** + FindSecBugs **1.13.0**; OWASP dependency-check **10.0.4**
- Roughly 400 MB for the Maven cache plus the PostgreSQL image; a few minutes on
  the first build/pull. No other host resources needed.

## Project layout

```
vuln-notes-app/
  pom.xml                                      Spring Boot 3.3.4 parent + pinned plugins
  docker-compose.yml                           PostgreSQL 16.4 (tag pinned)
  db/init.sql                                  schema, benign seed, least-privilege role, canary
  src/main/resources/
      application.properties                   F5 cookie flaws + F6 misconfiguration
      templates/notes.html                     F4 XSS (th:utext)
  src/main/java/com/example/vulnnotes/
      VulnNotesApplication.java                entry point + audit map
      WebConfig.java                           F6 wildcard CORS
      AuthController.java                       F8 SQLi, F7 session, F2 error/log leak
      NotesController.java                      F3 missing validation, F8 search sink
      NoteRepository.java                       F8 concatenated SQL
      Note.java / NoteForm.java                data + form object (F3 lives on the form)
  src/test/java/com/example/vulnnotes/
      SecurityAuditTests.java                  the red->green spec (do NOT edit)
  curl/probe.sh                                manual checks for the non-JUnit categories
```

## Data flow

```
   you (browser / curl / tests)                     notes_app role (LEAST PRIVILEGE)
   benign, local only                                SELECT/INSERT on users,notes only
          |                                                      |
          v                                                      v
   +---------------+   HTTP    +----------------------+  JDBC   +----------------------+
   | /login /notes |---------->|  Auth/NotesController |------->|  PostgreSQL 16.4      |
   | /logout       |           |  NoteRepository       |        |  (local Docker)       |
   +---------------+           +----------------------+         |  users / notes /      |
          ^                         |        |                  |  secret_notes         |
          |   HTML / cookies / errors|        |                 |   -> LAB-MARKER-5C1D.. |
          +--------------------------+        +-----------------+----------------------+
   F8 admin' --            auth bypass        F8 UNION           leaks the canary
   F4 <script> in body     stored XSS         F5 Set-Cookie      no HttpOnly/Secure
   F6 /actuator/env        config leak        F7 JSESSIONID      unchanged on login
   F2 username=x'          raw DB error back  F3 500-char title  accepted
```

## Setup

```
cd vuln-notes-app

# 1. Start the local database (pulls postgres:16.4-alpine on first run) and seed it.
docker compose up -d
docker compose ps          # wait until the db service shows "healthy"

# 2. Build and watch the audit suite FAIL (expected on day one).
mvn test

# 3. Run the app to see the flaws live (in a second terminal).
mvn spring-boot:run
#    then, from the project root:
./curl/probe.sh            # the non-JUnit checks (cookies, CORS, actuator, session)
#    and open http://localhost:8080/notes in a browser for the XSS demo.
```

On the shipped code, **all six** JUnit tests fail and every `probe.sh` section
shows the insecure value. Your job is to turn every test green and every probe
to its "want after fix" state **without editing the tests**.

> If `mvn test` fails with a connection error, the database is not up yet. Run
> `docker compose ps` and wait for `healthy`. To point at a DB elsewhere set
> `DB_PASSWORD` and the `spring.datasource.*` properties.

## Exercises

Work in order — the list is roughly easy to hard, and the last exercise ties the
review together. Fix only `src/main` and `application.properties`; the tests and
`probe.sh` are the specification. Run `mvn test` (and re-run the relevant probe)
after each exercise.

### Exercise 0 — Map the attack surface (orientation)

**Scenario.** Before fixing anything, do what a reviewer does first: build the
map. Read `VulnNotesApplication.java`'s audit comment, then open each controller
and find every point where untrusted data crosses the trust boundary and where
it reaches a sink (SQL, HTML, log, error, cookie).

**Task.** Produce a short finding list: for each of the seven flaws, write its
**entry point**, its **sink**, a **CWE** id, and the **module** that owns the
fix. (Use the audit comments as hints, not as the whole answer — confirm each by
reading the code.)

**Success condition.** You have a seven-row finding table and can run `mvn test`
and `./curl/probe.sh` to *observe* each flaw before you touch it.

### Exercise 1 — SQL injection (CWE-89, Module 08)

**Scenario.** `AuthController.login` and `NoteRepository.searchByTitle`
concatenate input into SQL. `username=admin' --` logs in with no password; a
`UNION` in the search box pulls the `LAB-MARKER-5C1D9A2E` canary out of
`secret_notes`.

**Task.** First *observe*: POST `/login` with `username=admin' --` and confirm a
200. Then rewrite both the login query and `searchByTitle` to use **bound
parameters** (`PreparedStatement` / `JdbcTemplate` with `?` placeholders). Keep
method signatures and legitimate behaviour (the term `O'Brien` must still work).

**Success condition.** `SecurityAuditTests.sqlInjectionAuthBypassIsBlocked`
passes (payload returns 401) and the app still logs in valid users and searches
notes.

### Exercise 2 — Fail securely: errors and logs (CWE-209 / CWE-532, Module 02)

**Scenario.** `login` logs the password in cleartext and returns the raw
PostgreSQL error text to the client on failure.

**Task.** Stop logging the password (log the username/event only). Replace the
`catch` block's `"query failed: " + e.getMessage()` with a **generic** message
to the caller; keep the detail in a server-side log at an appropriate level.

**Success condition.** `sqlErrorIsNotLeakedToClient` passes (response contains no
`ERROR`/`org.postgresql`), and a cleartext password no longer appears in the app
console (the F2 probe section).

### Exercise 3 — Input validation (CWE-20, Module 03)

**Scenario.** `NoteForm` has no constraints and `NotesController.addNote` never
validates it, so an empty or oversized note is stored.

**Task.** Add Jakarta Bean Validation constraints to `NoteForm` (a non-blank
title of at most 120 chars; a non-blank body of at most 5000) and mark the
controller parameter `@Valid` so a bad note returns **400**.

**Success condition.** `oversizedNoteIsRejected` passes (a 500-char title → 400)
and legitimate notes still save.

### Exercise 4 — Output encoding / stored XSS (CWE-79, Module 04)

**Scenario.** `notes.html` renders the note body with `th:utext` (unescaped). A
note body of `<script>…</script>` executes for anyone who views the page.

**Task.** Observe it first (add such a note, open `/notes` in your browser). Then
change the body rendering from `th:utext` to `th:text` so Thymeleaf
context-escapes it. Do not change the title (already safe) — compare the two.

**Success condition.** `storedNoteBodyIsHtmlEncoded` passes (the page contains
`&lt;script&gt;…`, not the raw tag) and notes still render normally.

### Exercise 5 — Cookie and configuration hardening (CWE-614/1004 + CWE-16/942, Modules 05 & 06)

**Scenario.** `application.properties` ships an insecure session cookie and an
over-exposed actuator; `WebConfig` adds a wildcard CORS rule.

**Task.**
1. Set the session cookie to `http-only=true`, `secure=true`,
   `same-site=strict` (or `lax`).
2. Expose only `management.endpoints.web.exposure.include=health` and turn off
   `show-values`.
3. Remove the global CORS mapping in `WebConfig` (this app serves its own pages).

**Success condition.** `sessionCookieIsHttpOnly` and `actuatorEnvIsNotExposed`
pass. In `probe.sh`: the `Set-Cookie` line shows `HttpOnly` (and `SameSite`);
`/actuator/env` returns **404**; the cross-origin request shows **no**
`Access-Control-Allow-*` headers.

> **Honesty on `Secure`:** the `Secure` flag is only emitted/enforced over HTTPS,
> so a plain-HTTP probe may not show it even when set correctly. Verify it by
> config review (and, if you want, by running the app behind a local TLS proxy).
> This is noted because it is **not** fully reproducible over local plain HTTP.

### Exercise 6 — Session lifecycle: fixation and logout (CWE-384/613, Module 07)

**Scenario.** `login` keeps the pre-login session id (fixation); `logout` only
removes an attribute, leaving the session alive.

**Task.** After successful authentication call `request.changeSessionId()` (or
create a fresh session and copy the needed attributes). In `logout`, call
`session.invalidate()`.

**Success condition.** In `probe.sh` the pre-login and post-login `JSESSIONID`
**differ**, and after logout the old cookie no longer names a live
authenticated session (reusing it starts a new, anonymous session).

### Exercise 7 — Catch it in the pipeline (detection)

**Scenario.** You want CI to catch these before they ship.

**Task.** On the code, run the SAST and SCA tools:

```
mvn spotbugs:check     # FindSecBugs flags the concatenated SQL (and more)
mvn spotbugs:gui       # inspect findings visually
mvn org.owasp:dependency-check-maven:check   # SCA (first run is slow; caches NVD)
```

Note which flaws SAST catches (injection) and which it does **not** (cookie
flags, CORS, session logic) — those need DAST (e.g. an OWASP ZAP baseline scan
against your running local app) and code review.

**Success condition.** You can show one `spotbugs:check` finding on the
vulnerable SQL and a clean run after the parameterization fix, and you can state
which of the seven flaws each tool class (SAST / DAST / SCA / review) is
responsible for.

### Exercise 8 — Final: all green, and write the report

**Scenario.** A review is not finished until it is proven and documented.

**Task.** With every fix applied, run the whole suite and every probe, then write
a one-page secure-code-review report: the seven findings (CWE, location, risk),
the fix applied, and the evidence (which test/probe now proves it).

**Success condition.** `mvn test` is all-green, every `probe.sh` section matches
its "want after fix" line, **no assertion was changed**, and your report maps
each finding to its fix and its proof. (Compare against
[`../answers/`](../answers/) only after you finish.)

## Teardown / reset

- `docker compose down -v` stops PostgreSQL and **deletes** its data; the next
  `docker compose up -d` re-seeds from `db/init.sql` (a full reset).
- `mvn clean` removes `target/`. To restore the original vulnerable code, discard
  your edits with `git checkout -- .` (scoped to this lab folder).
- The Maven cache (`~/.m2`) and the dependency-check NVD cache persist between
  runs; delete them only to reclaim disk.
