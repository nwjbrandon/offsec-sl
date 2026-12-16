# Lab: HTTP Cookie Security with Java

Course: SJD-100, Module 05 · Level 100 (OSCC-SJD)

## Goal

Run a tiny Spring Boot web app on your own machine, inspect the `Set-Cookie`
headers its `/login` endpoint sends, identify the missing cookie protections,
and **fix them** so that a currently-failing security test turns green and the
SAST scanner stops flagging the unprotected cookies.

This is a **build-then-fix** lab: the app compiles and runs as shipped — it is
*insecure by design*, not broken — and your job is to harden the cookies without
breaking the login behaviour.

Everything runs locally on `localhost`. There is no remote target and no attack
against any system but your own code.

## Requirements

- **Temurin (Eclipse Adoptium) JDK 21 (LTS).** Verify: `java -version` → `21`.
  (Download: <https://adoptium.net/temurin/releases/?version=21>.)
- **Apache Maven 3.9.x.** Verify: `mvn -version`.
  (Download: <https://maven.apache.org/download.cgi>.)
- Internet access on first run so Maven can download Spring Boot 3.3.4, JUnit and
  the SpotBugs/FindSecBugs plugins into `~/.m2`. After that the lab runs offline.
- About 400 MB of disk for the Maven cache; no admin rights needed.
- Optional (Exercise 6): a way to serve HTTPS locally (self-signed cert or
  `mkcert`) to watch a browser actually enforce `Secure`/`__Host-`.

The project is in [`cookie-security-app/`](cookie-security-app/):

```
cookie-security-app/
├── pom.xml                                   # pinned: JDK 21, Spring Boot 3.3.4, SpotBugs+FindSecBugs
└── src/
    ├── main/java/com/example/cookies/
    │   ├── CookieApp.java                     # Spring Boot entry point
    │   ├── SessionController.java             # <-- /login sets cookies INSECURELY (you fix this)
    │   └── ProfileStore.java                  # server-side store for the secure fix to use
    └── test/java/com/example/cookies/
        └── SetCookieHeaderTest.java           # asserts Set-Cookie attributes; FAILS until you fix
```

## Setup

```bash
cd cookie-security-app

# 1. Build. This should SUCCEED — the code is insecure, not broken.
mvn -q clean compile

# 2. Run the app (serves on http://localhost:8080).
mvn spring-boot:run
```

In a second terminal, log in and read the raw response headers:

```bash
curl -i -X POST http://localhost:8080/login -d username=alice
```

Stop the server with Ctrl-C when you are done inspecting. (You do not need the
server running to execute the tests in the exercises below.)

## "Network" diagram

One process, one browser/`curl` client, all on `localhost`. The trust boundary
is the `Set-Cookie` header your app emits — the only part of the cookie the
server controls.

```
   CLIENT (curl / browser)            │   YOUR APP (Spring Boot, localhost:8080)
                                      │
   POST /login  username=alice ──────▶│  SessionController.login(...)
                                      │
   Set-Cookie: SID=...; Path=/   ◀────│  (shipped: no HttpOnly/Secure/SameSite,
   Set-Cookie: profile=email=...;     │   and a sensitive 'profile' cookie)
               role=admin        ◀────│
                                      │
                           trust boundary = the Set-Cookie attributes
```

## Exercises

Work in order; they go easy to hard, and the last ties the module together. Each
lists a **success condition** — a command whose output tells you objectively
whether you are done. No solutions here; worked solutions are in
[`../answers/README.md`](../answers/README.md).

### Exercise 1 — Build, run, and read the `Set-Cookie` headers

Run the setup steps, then inspect the login response with `curl -i`.

- **Success condition:** you can quote both `Set-Cookie` lines and state, in one
  sentence each, what is wrong — which protections are missing from the session
  cookie, and what sensitive data the second cookie leaks.

### Exercise 2 — Watch the security test fail, and read the contract

Run the test suite:

```bash
mvn -q test
```

Read the failures in `SetCookieHeaderTest`. Each test name states a requirement
(`sessionCookieIsHttpOnlySecureAndSameSite`, `...UsesHostPrefixAndCorrectScoping`,
`...HasBoundedLifetime`, `noSensitiveDataIsSentInAnyCookie`).

- **Success condition:** you can list the four requirements the tests encode and,
  for each, name the attribute (or design change) and the CWE it maps to
  (CWE-614 / CWE-1004 / CWE-1275, plus the "no sensitive data" rule).

### Exercise 3 — Harden the session cookie (`HttpOnly`, `Secure`, `SameSite`)

Rewrite `SessionController.login` so the session cookie is `HttpOnly`, `Secure`,
and `SameSite=Lax` (or `Strict`). You will need to switch from the Servlet
`Cookie` API to Spring's `ResponseCookie`, because the Servlet `Cookie` has no
way to set `SameSite`.

- **Success condition:** `sessionCookieIsHttpOnlySecureAndSameSite` passes:
  ```bash
  mvn -q -Dtest=SetCookieHeaderTest#sessionCookieIsHttpOnlySecureAndSameSite test
  ```

### Exercise 4 — Scope it: `__Host-` prefix, `Path=/`, no `Domain`, bounded `Max-Age`

Rename the session cookie to use the `__Host-` prefix and give it a bounded
lifetime. Remember the `__Host-` rules: it must be `Secure`, `Path=/`, and have
**no** `Domain`.

- **Success condition:** both scoping/lifetime tests pass:
  ```bash
  mvn -q -Dtest=SetCookieHeaderTest#sessionCookieUsesHostPrefixAndCorrectScoping+sessionCookieHasBoundedLifetime test
  ```

### Exercise 5 — Get the sensitive data out of the cookie

The shipped `profile` cookie carries `email=...;role=admin` in cleartext, which
the client can read and edit. Remove it: store the profile server-side in the
provided `ProfileStore` (keyed by the opaque session id) and send only the
session id to the browser.

- **Success condition:** `noSensitiveDataIsSentInAnyCookie` passes, and the full
  suite is green:
  ```bash
  mvn -q test        # all 4 tests, 0 failures
  ```

### Exercise 6 — See `Secure` / `__Host-` enforced over HTTPS (optional)

Over plain `http://localhost:8080` a browser will not store a `Secure` (or
`__Host-`) cookie — that is correct behaviour. Serve the app over HTTPS with a
self-signed certificate (or `mkcert`) and confirm the browser now stores the
cookie and refuses it on a plain-HTTP request.

- **Success condition:** you can explain, from what you observed (or from the
  attribute rules if you skip the HTTPS setup), why the `Secure` cookie was
  absent over HTTP and present over HTTPS, and why a JUnit header check does not
  need TLS to verify the attribute is set.

### Exercise 7 — SAST, and what it does and doesn't catch

Run the static analyser against the shipped code and again after your fix:

```bash
mvn -q clean compile
mvn spotbugs:check          # fails the build if findings remain
# or read findings interactively:  mvn spotbugs:gui
```

On the *original* code FindSecBugs reports unprotected cookies. After your fix,
confirm whether it still does.

- **Success condition:** you can name the two bug patterns FindSecBugs raised on
  the shipped code and the CWE each maps to, state whether `spotbugs:check`
  passes after your fix, and explain **one** thing SAST did **not** catch here
  (hint: which of the four test requirements has no suspicious API call for a
  scanner to flag?).

### Exercise 8 (capstone) — Full green build and the cookie checklist

Tie it together: a complete, passing, security-clean build, plus a written
mapping.

```bash
mvn -q clean test            # all tests, 0 failures
mvn spotbugs:check           # no SpotBugs/FindSecBugs findings
```

Then write a short note (3-6 bullets) that, for the hardened session cookie,
records each attribute you set (`HttpOnly`, `Secure`, `SameSite`, `Path`,
`Max-Age`, the `__Host-` prefix, no `Domain`), the threat it defends against, and
the detection layer (header inspection / SAST / the JUnit test) that most
reliably catches a regression of it.

- **Success condition:** both commands report success, and your mapping covers
  every attribute of the final cookie and the "no sensitive data" rule.

## Teardown / reset

No system changes are made outside the project directory; the server runs only
while `mvn spring-boot:run` is in the foreground. To reset build artifacts:

```bash
cd cookie-security-app
mvn -q clean               # removes target/
```

To start over from the original insecure code, restore the controller from
version control (e.g.
`git checkout -- src/main/java/com/example/cookies/SessionController.java`), or
re-copy it from a fresh clone.
