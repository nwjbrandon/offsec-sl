# Answers: Web Session Management with Java

Course: SJD-100, Module 07 · Level 100

Full worked solutions for the lab. Drop-in fixed files are in `solution/`:

- `solution/SecurityConfig.java` — rotation on login, strong logout, CSRF on,
  `maximumSessions(1)`.
- `solution/AbsoluteTimeoutFilter.java` — absolute (max-lifetime) cap.
- `solution/application.properties` — idle timeout + hardened cookie.

Apply them by copying over the lab files:

```bash
cd lab/session-management-app
cp ../../answers/solution/SecurityConfig.java        src/main/java/com/example/session/
cp ../../answers/solution/AbsoluteTimeoutFilter.java src/main/java/com/example/session/
cp ../../answers/solution/application.properties     src/main/resources/
mvn test          # all green
```

## Exercise 1 — Baseline

```bash
curl -i -c jar.txt http://localhost:8080/
```

Response carries `Set-Cookie: JSESSIONID=<A>; Path=/` and a JSON body echoing
the same id. Reading it back:

```bash
curl -s -b jar.txt http://localhost:8080/whoami
# {"sessionId":"<A>","authenticated":false,"user":null}
```

So *A* is an **anonymous** id. That is the id we will try to smuggle through
login in Exercise 2.

## Exercise 2 — Session fixation demonstrated (CWE-384)

```bash
curl -i -b jar.txt -c jar.txt \
     -d "username=alice&password=password" \
     http://localhost:8080/login
curl -s -b jar.txt http://localhost:8080/whoami
# {"sessionId":"<A>","authenticated":true,"user":"alice"}
```

The id is **still *A*** but now authenticated. Reasoning: the login succeeded,
Spring created a security context, but because `sessionFixation().none()` is set
the servlet session id was **not** regenerated. In a real attack the "attacker"
cookie jar (which also holds *A*) is now a logged-in session for alice — classic
fixation. The whole point of the fix is to break the link between the pre-login
id and the post-login id.

Dead end worth knowing: hardening the *cookie* (Module 05's `HttpOnly`/`Secure`/
`SameSite`) does **not** fix fixation. Those flags stop the id being stolen or
sent cross-site; they do nothing about an id that simply never changes. Fixation
is a server-side lifecycle bug, fixed server-side.

## Exercise 3 — Rotate the id on login

In `SecurityConfig.java` replace

```java
.sessionManagement(session -> session
    .sessionFixation(fix -> fix.none()))
```

with

```java
.sessionManagement(session -> session
    .sessionFixation(fix -> fix.changeSessionId()))
```

(`changeSessionId()` is Spring Security's default; `migrateSession()` and
`newSession()` are alternatives — the first keeps attributes, the second drops
them. `changeSessionId()` uses the servlet container's native
`request.changeSessionId()` and is the recommended choice on Servlet 3.1+.)

Re-run Exercise 2: `/whoami` now reports an id **different** from *A*. The
planted id is worthless.

```bash
mvn test -Dtest=SessionManagementTest#sessionIdChangesOnLogin   # PASS
```

Why the test proves it: it logs in carrying a known `MockHttpSession` and
asserts the post-login session id differs from the pre-login one. With `.none()`
the ids match and the assertion fails; with `changeSessionId()` they differ.

## Exercise 4 — Logout invalidation (CWE-613)

Change the `logout(...)` block to:

```java
.logout(logout -> logout
    .logoutUrl("/logout")
    .invalidateHttpSession(true)
    .clearAuthentication(true)
    .deleteCookies("JSESSIONID")
    .logoutSuccessUrl("/?loggedout"))
```

Verify (note: once CSRF is enabled in Exercise 6, the logout POST needs a
token; before that it is a plain POST):

```bash
curl -i -b jar.txt http://localhost:8080/logout
curl -s -b jar.txt http://localhost:8080/whoami
# {"sessionId":"<new-or-null>","authenticated":false,"user":null}
```

The old id is dead server-side (`HttpSession.invalidate()` ran) and the browser
is told to delete the cookie. Reusing the captured id no longer authenticates.

```bash
mvn test -Dtest=SessionManagementTest#logoutInvalidatesSession   # PASS
```

The test logs in, grabs the `MockHttpSession`, performs `logout()`, and asserts
`session.isInvalid()`.

## Exercise 5 — Idle and absolute timeouts (CWE-613)

Two independent bounds; you need both.

Idle timeout — `application.properties`:

```properties
server.servlet.session.timeout=15m    # was 24h
```

This maps to `HttpSession.getMaxInactiveInterval()` (= 900 seconds). A session
with no request for 15 minutes is reaped by the container.

Absolute timeout — add `AbsoluteTimeoutFilter` (see
`solution/AbsoluteTimeoutFilter.java`). It stamps `CREATED_AT` on first sight
and calls `session.invalidate()` once 8 hours have elapsed, no matter how active
the session was. Rationale for the values: 15-minute idle and 8-hour absolute
are reasonable for a general business app; a bank would use far shorter (e.g.
5 min idle, 30 min absolute). The requirement is simply that *both* exist and
both come from a conscious risk decision.

Why idle alone is not enough: idle timeout resets on every request, so a tab
that polls every minute keeps the session alive forever. The absolute cap is
the backstop.

## Exercise 6 — CSRF (CWE-352)

Remove `.csrf(csrf -> csrf.disable())`; rely on the default (or write
`.csrf(Customizer.withDefaults())` for clarity).

Before the fix, the tokenless POST succeeds:

```bash
curl -i -b jar.txt -d "email=attacker@evil.example" \
     http://localhost:8080/account/email
# HTTP/1.1 200  -> the forgery would have worked
```

After the fix, the same tokenless POST is rejected:

```bash
curl -i -b jar.txt -d "email=attacker@evil.example" \
     http://localhost:8080/account/email
# HTTP/1.1 403 Forbidden  (Invalid CSRF token)
```

A legitimate browser gets the token from the server-rendered form; a
fetch/SPA client reads it from the `XSRF-TOKEN` cookie
(`CookieCsrfTokenRepository`) and sends it as the `X-XSRF-TOKEN` header. A
cross-site attacker cannot read either because of the Same-Origin Policy, so it
cannot forge a valid request.

```bash
mvn test -Dtest=SessionManagementTest#stateChangingPostRequiresCsrfToken   # PASS
```

The test posts to `/account/email` as an authenticated user **without** a token
and asserts a 403; the companion test posts **with** `.with(csrf())` and asserts
success, guarding against over-correcting (e.g. accidentally forbidding
everything).

## Exercise 7 — Harden the session cookie

In `application.properties`:

```properties
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.same-site=lax
server.servlet.session.cookie.secure=true
```

Confirm:

```bash
curl -i http://localhost:8080/
# Set-Cookie: JSESSIONID=...; Path=/; HttpOnly; SameSite=Lax   (Secure added over HTTPS)
```

How each helps: `HttpOnly` keeps XSS (Module 04) from reading the id;
`SameSite=Lax` stops the browser attaching the id to most cross-site POSTs,
blocking CSRF before the token check; `Secure` keeps the id off plaintext HTTP.
These are defence-in-depth around the server-side fixes, not a replacement for
them. (Over plain-HTTP localhost you may set `secure=false` to test, but keep it
`true` anywhere real.)

## Exercise 8 — Capstone: green build, working login

```bash
mvn test     # BUILD SUCCESS, all tests pass
mvn spring-boot:run
# Manual end-to-end:
curl -i -c jar.txt http://localhost:8080/                    # anon id A
curl -i -b jar.txt -c jar.txt -d "username=alice&password=password" \
     http://localhost:8080/login                             # id rotates A -> B
curl -s -b jar.txt http://localhost:8080/whoami              # authenticated, id = B (not A)
curl -s -b jar.txt http://localhost:8080/logout              # (send CSRF token) invalidates
curl -s -b jar.txt http://localhost:8080/whoami              # authenticated: false
```

CWE mapping of the fixes:

| Fix | CWE |
|-----|-----|
| `sessionFixation().changeSessionId()` | CWE-384 Session Fixation |
| `invalidateHttpSession(true)` + idle timeout + `AbsoluteTimeoutFilter` | CWE-613 Insufficient Session Expiration |
| CSRF token (on by default) + `SameSite` | CWE-352 Cross-Site Request Forgery |

## Self-check quiz

1. What is session fixation, and which single lifecycle transition fixes it?
2. Why do `HttpOnly`/`Secure`/`SameSite` cookie flags not prevent fixation?
3. What is the difference between an idle timeout and an absolute timeout, and
   why do you need both?
4. In Spring Security, what do `sessionFixation().none()`, `csrf.disable()`, and
   `invalidateHttpSession(false)` each turn off?
5. How does a synchronizer-token CSRF defence stop a cross-site POST that
   already carries the victim's session cookie?
6. Your logout clears the `JSESSIONID` cookie in the browser but does not call
   `invalidate()`. Why is the account still at risk?
7. With plain servlets (no Spring Security), which method rotates the session id
   at login, and when exactly must you call it?
8. What does `maximumSessions(1)` protect against?

### Answers

1. An attacker gets the victim to authenticate under a session id the attacker
   already knows; if the id does not change at login, the attacker's copy is now
   authenticated. Fix: **rotate (regenerate) the session id on successful
   login**.
2. Those flags stop the id being **read by script, sent over HTTP, or attached
   cross-site** — i.e. theft and CSRF. Fixation does not require stealing the id;
   the attacker supplies one. Only changing the id at login removes the attack.
3. **Idle** expires after N minutes of *inactivity* (resets each request);
   **absolute** expires N hours after *creation* regardless of activity. Idle
   alone never expires a continuously active (or polling) session, so the
   absolute cap is the backstop.
4. `sessionFixation().none()` disables id rotation on login (→ CWE-384);
   `csrf.disable()` turns off the synchronizer-token check (→ CWE-352);
   `invalidateHttpSession(false)` leaves the server-side session alive after
   logout (→ CWE-613).
5. The server stores a random per-session token and embeds it in its own forms;
   a genuine request echoes it. A cross-site page **cannot read** the token
   (Same-Origin Policy), so even though the browser attaches the session cookie
   automatically, the forged request lacks the token and is rejected.
6. The server-side session is still valid, so anyone holding the id (a proxy
   log, a shared machine, an earlier XSS capture) can keep using the account.
   Always `invalidate()` server-side.
7. `request.changeSessionId()` (Servlet 3.1+). Call it **immediately after you
   verify the credentials and before you store the authenticated user in the
   session**, so the authenticated state only ever lives under the new id.
8. Concurrent-session abuse: it stops one account from having more than one live
   session at a time, so a stolen id cannot be used alongside the real user
   (Spring can either reject the new login or expire the older session).
