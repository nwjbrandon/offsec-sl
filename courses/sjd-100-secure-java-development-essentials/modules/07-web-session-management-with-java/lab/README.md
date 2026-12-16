# Lab: Web Session Management with Java

Course: SJD-100, Module 07 · Level 100

You will take a small, **learner-owned** Spring Boot app that is vulnerable to
**session fixation**, with a **weak logout**, **no sensible timeouts**, and
**CSRF disabled**. First you demonstrate the fixation flaw *benignly against your
own app on `localhost`*, then you fix the session lifecycle: rotate the id on
login, invalidate on logout, add idle + absolute timeouts, and enforce a CSRF
token. This is a **build-then-fix** lab. No solutions appear here; worked
solutions are in `../answers/`.

## Goal

Turn the shipped failing tests green without breaking login:

- Session id **changes on login** (defeats fixation, CWE-384).
- Logout **invalidates** the server-side session (CWE-613).
- Idle **and** absolute **timeouts** bound session lifetime (CWE-613).
- A state-changing POST without a valid **CSRF token is rejected** (CWE-352).

Measured by `mvn test` (the `SessionManagementTest` suite) plus the curl checks
below.

## Requirements

All local; nothing leaves your machine.

- **Temurin (Eclipse Adoptium) JDK 21 LTS** — `java -version` shows `21.x`.
- **Apache Maven 3.9.x** — `mvn -version`.
- **`curl`** (any recent version) and a terminal.
- ~400 MB disk for the Maven dependency download; no network target other than
  Maven Central for the first build.
- The app in `session-management-app/` (shipped in this folder).

> Legal/scope note: every request in this lab targets `http://localhost:8080`,
> an app you own and run. Do not point any of these techniques at a system you
> do not own.

## What is in the app

```
session-management-app/
  pom.xml                               Spring Boot 3.3.4, JDK 21, Spring Security
  src/main/java/com/example/session/
    SessionApp.java                     main()
    SecurityConfig.java                 <-- VULNERABLE; this is what you fix
    SessionController.java              / , /whoami , POST /account/email
  src/main/resources/application.properties   <-- vulnerable timeout
  src/test/java/com/example/session/
    SessionManagementTest.java          the success conditions (fail until fixed)
```

Credentials for the lab user: **alice / password** (in-memory, lab only).

## Setup

```bash
cd session-management-app
mvn -q test        # expect FAILURES: this proves the app is vulnerable
mvn spring-boot:run  # serves http://localhost:8080  (Ctrl-C to stop)
```

Three of the tests fail on the shipped config. That is the starting point.

## Request flow

```
  you (curl)                 Spring Security filter chain            app
  ----------                 ----------------------------            ---
  GET /            ------>   (permitAll)                   ------>  create session A
                   <------   Set-Cookie: JSESSIONID=A

  POST /login      ------>   authenticate alice
   (cookie A)               [session fixation strategy]     <-- the switch you fix
                   <------   vulnerable: still A  /  fixed: new id B

  GET /whoami      ------>   report id + authenticated
   (cookie)        <------   {sessionId, authenticated, user}

  POST /logout     ------>   [logout handler]               <-- the switch you fix
                            vulnerable: session kept / fixed: invalidated

  POST /account/email -->   [CSRF filter]                   <-- the switch you fix
                            vulnerable: accepted / fixed: 403 without token
```

## Exercises

Work in order; each builds on the last. The final exercise verifies everything
together.

### Exercise 1 — Confirm the baseline (recon)

Run the app and read what it hands out.

```bash
curl -i -c jar.txt http://localhost:8080/
```

**Success condition:** you can state the value of the `JSESSIONID` cookie
(call it *A*) and confirm `GET /whoami` reports `authenticated: false` for it.

### Exercise 2 — Demonstrate session fixation against your own app (CWE-384)

Reuse id *A* across the login, playing both attacker (holds *A*) and victim
(logs in).

```bash
curl -i -b jar.txt -c jar.txt \
     -d "username=alice&password=password" \
     http://localhost:8080/login
curl -s -b jar.txt http://localhost:8080/whoami
```

**Success condition:** `/whoami` shows `authenticated: true`, `user: alice`,
and the **same** `sessionId` *A* you captured in Exercise 1 — proving a planted
id survived authentication. Record this; it is the flaw you remove.

### Exercise 3 — Rotate the session id on login

Edit `SecurityConfig.java` so the id changes at authentication.

**Success condition:** repeat Exercise 2; after login `/whoami` shows an id that
is **not** *A*. `mvn test` → `sessionIdChangesOnLogin` passes.

### Exercise 4 — Make logout invalidate the session (CWE-613)

Fix the `logout(...)` block. Then, logged in, capture your id, log out, and try
to reuse the old cookie.

```bash
curl -i -b jar.txt http://localhost:8080/logout      # (include CSRF token once enabled)
curl -s -b jar.txt http://localhost:8080/whoami
```

**Success condition:** after logout the reused id reports `authenticated: false`
(a new anonymous session may be issued). `mvn test` → `logoutInvalidatesSession`
passes.

### Exercise 5 — Add idle and absolute timeouts (CWE-613)

Shorten the idle timeout in `application.properties` to a sane value and add an
absolute-lifetime cap so even an active session expires.

**Success condition:** `HttpSession.getMaxInactiveInterval()` reflects your idle
value (check via a short-lived run or a log line), and your absolute cap
invalidates a session once its lifetime is exceeded. Document both bounds and
why you chose them.

### Exercise 6 — Prove the CSRF hole, then close it (CWE-352)

With CSRF still disabled, show that a cross-site style POST is accepted; then
enable protection and show it is rejected without a token.

```bash
# While vulnerable (logged in, cookie jar): no token, still works.
curl -i -b jar.txt -d "email=attacker@evil.example" \
     http://localhost:8080/account/email
```

**Success condition:** before the fix the POST succeeds; after enabling CSRF the
same tokenless POST returns **403**, while a request carrying a valid token
succeeds. `mvn test` → `stateChangingPostRequiresCsrfToken` passes and
`stateChangingPostWithTokenIsAccepted` still passes.

### Exercise 7 — Harden the session cookie (ties to Module 05)

Configure the session cookie attributes so the browser helps defend the session:
`HttpOnly`, `SameSite`, and `Secure` (document why `Secure` needs HTTPS).

**Success condition:** `GET /` shows a `Set-Cookie: JSESSIONID=...` line carrying
`HttpOnly` and `SameSite`, and you can explain how each complements the
server-side fixes.

### Exercise 8 — Green build, unbroken login (capstone)

With all fixes in place, confirm the whole lifecycle at once.

**Success condition:** `mvn test` passes **all** tests; and the manual flow still
works end to end — anonymous `GET /` → login → id rotated → authenticated
`/whoami` → tokened action accepted → logout invalidates → reused id is
anonymous. Write a one-paragraph note mapping each fix to its CWE
(384 / 613 / 352).

## Teardown / reset

```bash
# Stop the running app with Ctrl-C, then:
cd session-management-app
mvn clean          # remove target/
rm -f ../jar.txt jar.txt   # delete the curl cookie jars
# To restart from the vulnerable baseline, restore SecurityConfig.java and
# application.properties from git:  git checkout -- src/
```

Nothing is installed system-wide; deleting the folder removes the lab.
