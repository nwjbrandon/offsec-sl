# Web Session Management with Java

Course: SJD-100, Module 07 · Level 100 (beginner; every term is defined)

Module 05 secured the *cookie* that carries a session: it taught `HttpOnly`,
`Secure` and `SameSite` so the browser handles the identifier safely, and it
left a `ProfileStore` keyed by an "opaque session id" with a note that the
session itself is this module's subject. This module is that subject: the
**server-side session** the cookie points at. A cookie flag is worthless if the
session it names can be planted before login, outlives logout, never expires, or
can be driven by a forged cross-site request. Here we fix the *lifecycle* of the
session: how its id is generated, how it is rotated on login, when it dies, and
how a state-changing request proves it came from your own page.

## Learning objectives

By the end of this module you should be able to:

1. Define *session*, *session identifier*, and *session lifecycle*, and explain
   how a Java servlet container (`HttpSession`) and Spring Security create and
   track them.
2. Explain **session fixation** (CWE-384): why a session id that does *not*
   change at login lets an attacker who planted it ride the victim's
   authenticated session, and demonstrate it benignly against your own app.
3. **Rotate the session id on authentication** and **invalidate it on logout**
   so a pre-login id can never become an authenticated one and a logged-out id
   can never be reused.
4. Apply **idle and absolute session timeouts** (CWE-613) so an abandoned or
   long-lived session expires on its own.
5. Explain **Cross-Site Request Forgery** (CWE-352) and enforce a
   **synchronizer token** plus `SameSite` so a state-changing request must carry
   proof it came from your origin.
6. Verify all of the above with JUnit/MockMvc tests and know what to monitor for
   session abuse in production.

## Background

### Vocabulary (100-level)

- **Session:** server-side state that remembers who a user is across many HTTP
  requests. HTTP itself is *stateless* — each request stands alone — so the
  server keeps a per-user record (logged-in username, cart, CSRF token) and
  hands the browser a ticket that points back to it.
- **Session identifier (session id):** that ticket. A long, random, opaque
  string. In a Java web app it is usually the value of the `JSESSIONID` cookie.
  It is a **bearer token**: whoever holds it *is* the session, so it must be
  unguessable and must change at the right moments.
- **`HttpSession`:** the Java servlet API's session object
  (`jakarta.servlet.http.HttpSession`). `request.getSession()` creates one on
  first use; the container (embedded Tomcat, here) generates the id, sets the
  `JSESSIONID` cookie, and stores your attributes in memory keyed by that id.
- **Entropy:** the amount of randomness in the id, measured in bits. More bits =
  more unguessable. Tomcat's default id is 128 bits of randomness from a secure
  generator — strong. The danger is almost never weak generation; it is the
  *lifecycle* around the id.
- **Session fixation:** an attack where the attacker first obtains or plants a
  valid session id, gets the victim to authenticate under *that same id*, and —
  if the id does not change at login — is now sharing the victim's
  authenticated session. CWE-384.
- **Session hijacking:** stealing an already-authenticated id (via XSS, a
  sniffed non-`Secure` cookie, or a leaked URL). Module 04 (XSS) and Module 05
  (`HttpOnly`/`Secure`) closed those doors; this module closes fixation and
  expiration.
- **Idle (inactivity) timeout:** the session dies after *N* minutes with no
  requests. Limits the window for a stolen id.
- **Absolute (maximum) timeout:** the session dies *N* hours after it was
  created, no matter how active. Caps the total lifetime even of a busy session.
- **CSRF (Cross-Site Request Forgery):** a malicious page tricks the victim's
  browser into sending a *state-changing* request (transfer money, change email)
  to a site where the victim is already logged in. The browser attaches the
  session cookie automatically, so the request looks authentic. CWE-352.
- **Synchronizer token:** the standard CSRF defence. The server embeds a secret,
  per-session random token in its own forms; a genuine request echoes it, a
  forged cross-site request cannot read it, so the server rejects the forgery.
- **CWE:** the Common Weakness Enumeration, a public catalogue of weakness
  types. Three matter here: **CWE-384** (session fixation), **CWE-613**
  (insufficient session expiration), **CWE-352** (CSRF).

### The session lifecycle

Everything in this module is a point on one timeline. Get each transition right
and the session is safe; miss one and you get a named CWE.

```
   anonymous visit        LOGIN              active use            LOGOUT / timeout
        |                   |                     |                       |
   getSession()      authenticate            requests                invalidate()
        |                   |                     |                       |
   id = A (anon)   ==> id MUST change ==>   id = B (auth)   ==>    id = B destroyed
   JSESSIONID=A        to B (CWE-384           same id B              cookie cleared
                       if it stays A)                                (CWE-613 if it
                                                                      lingers)
```

- **Create.** First `getSession()` → container makes a 128-bit id, sends
  `Set-Cookie: JSESSIONID=A`. The visitor is still anonymous.
- **Authenticate.** On successful login the id *must* be regenerated (A → B).
  If it is not, any id the attacker planted as A is now the victim's logged-in
  id. This single rotation is the fixation fix.
- **Expire.** Idle and absolute timeouts end the session automatically.
- **Invalidate.** Logout destroys the server-side session *and* clears the
  cookie, so the old id is dead.

### How Java and Spring manage sessions

- **Plain servlets / `HttpSession`.** You call `request.getSession()`,
  `session.setAttribute(...)`, `session.invalidate()`. To rotate an id you call
  `request.changeSessionId()` (Servlet 3.1+) — but *you* must remember to call
  it at login. Nothing does it for you. This is where hand-rolled auth gets
  fixation wrong.
- **Spring Security.** It wires the lifecycle for you and, by default, does the
  right thing: on login its `SessionAuthenticationStrategy` rotates the id
  (`changeSessionId`), its `LogoutFilter` invalidates the session and clears
  `JSESSIONID`, and CSRF protection is **on by default**. The common mistake is
  turning these *off* — `csrf.disable()`, `sessionFixation().none()`,
  `invalidateHttpSession(false)` — because a tutorial said so or a test was
  failing. The vulnerable lab app does exactly that, so you can see what each
  switch protects.

## Technique walkthroughs

Each technique is shown the SJD-100 way: the **vulnerable** code, the **risk**,
the **secure fix**, demonstrated against *your own* local app (the lab's
`session-management-app`). The app ships vulnerable and the shipped JUnit test
`SessionManagementTest` fails on all three counts; the fix makes it pass.

### 1. Session id generation and entropy

**What.** The id must be long, random and from a cryptographically secure
source. Weak ids (sequential, timestamp-based, low entropy) can be guessed or
brute-forced.

**Vulnerable pattern (what *not* to do):**

```java
// A home-grown "session id" — predictable and low-entropy. Never do this.
String sid = Long.toHexString(System.currentTimeMillis());   // guessable
String sid2 = Integer.toString(new java.util.Random().nextInt()); // not secure
```

**Why it is wrong.** `System.currentTimeMillis()` is public knowledge;
`java.util.Random` is a linear congruential generator whose output is
predictable once you see a few values. An attacker can enumerate valid ids.

**Secure fix.** Do not invent session ids. Let the container do it — Tomcat uses
`SecureRandom` for a 128-bit id. If you ever need your own token, use
`java.security.SecureRandom` and at least 128 bits:

```java
byte[] raw = new byte[16];                 // 16 bytes = 128 bits
java.security.SecureRandom.getInstanceStrong().nextBytes(raw);
String token = java.util.Base64.getUrlEncoder().withoutPadding()
        .encodeToString(raw);
```

In the lab you confirm the container's strength: log in twice and observe two
long, unrelated `JSESSIONID` values. Entropy is the one part you get for free;
the rest of this module is the lifecycle, which you do not.

### 2. Session fixation — demonstrate, then prevent (CWE-384)

**What.** If the session id does not change when a user logs in, an id chosen or
planted *before* login becomes the authenticated id *after* login.

**The attack against your own app (benign).** With the vulnerable config you
play both roles on `localhost`:

```bash
# 1. As the "attacker", obtain an anonymous session id from your own app.
curl -i -c jar.txt http://localhost:8080/
#    -> Set-Cookie: JSESSIONID=ANON123...   (note this id; call it A)

# 2. As the "victim", log in REUSING that same id A (cookie jar jar.txt).
curl -i -b jar.txt -c jar.txt \
     -d "username=alice&password=password" \
     http://localhost:8080/login

# 3. Read the id now that you are authenticated.
curl -s -b jar.txt http://localhost:8080/whoami
#    Vulnerable: still JSESSIONID=A, but authenticated=true, user=alice.
#    The attacker still holds A -> the attacker is now logged in as alice.
```

**Why it works.** The vulnerable `SecurityConfig` sets
`sessionManagement(s -> s.sessionFixation(sf -> sf.none()))`, disabling Spring's
default id rotation. The anonymous id survives authentication.

**Secure fix.** Rotate the id on login. In Spring Security that is the default;
be explicit:

```java
http.sessionManagement(s -> s
    .sessionFixation(sf -> sf.changeSessionId()));  // A -> B at login
```

`changeSessionId()` keeps the session's attributes but gives it a fresh id (it
calls the servlet `request.changeSessionId()`). After the fix, step 3 shows a
*different* id than A, and the planted id A is now worthless. With plain
servlets the equivalent is calling `request.changeSessionId()` yourself
immediately after you verify the password, before storing the user in the
session.

### 3. Logout and invalidation

**Vulnerable:**

```java
http.logout(l -> l
    .logoutUrl("/logout")
    .invalidateHttpSession(false)   // BUG: server session survives logout
    .clearAuthentication(false));   // BUG: Authentication stays in context
```

**Risk.** After "logout" the id is still valid server-side. Anyone who captured
it (shared computer, proxy log, earlier XSS) can keep using the account.

**Secure fix.** Destroy the session and clear the cookie:

```java
http.logout(l -> l
    .logoutUrl("/logout")
    .invalidateHttpSession(true)         // HttpSession.invalidate()
    .clearAuthentication(true)
    .deleteCookies("JSESSIONID")         // tell the browser to drop it
    .logoutSuccessUrl("/?loggedout"));
```

With plain servlets: `request.getSession(false).invalidate();` and overwrite the
`JSESSIONID` cookie with an expired one. Verify by reusing the old id after
logout — `/whoami` must report `authenticated=false`.

### 4. Idle and absolute timeouts (CWE-613)

**Vulnerable.** No timeout, or an enormous one, means an abandoned session on a
shared machine stays live for days.

**Secure fix — idle timeout** (the servlet container enforces it). In
`application.properties`:

```properties
server.servlet.session.timeout=15m      # idle: 15 min with no request -> expire
```

The servlet spec rounds this to whole minutes; `HttpSession.getMaxInactiveInterval()`
reflects it. Idle timeout alone does not cap a *continuously active* session, so
add an **absolute timeout** with a small filter that stamps the creation time
and invalidates once it is exceeded:

```java
@Component
public class AbsoluteTimeoutFilter extends OncePerRequestFilter {
    private static final long MAX_LIFETIME_MS = 8 * 60 * 60 * 1000L; // 8 hours
    @Override protected void doFilterInternal(HttpServletRequest req,
            HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        HttpSession s = req.getSession(false);
        if (s != null) {
            Long created = (Long) s.getAttribute("CREATED_AT");
            if (created == null) {
                s.setAttribute("CREATED_AT", System.currentTimeMillis());
            } else if (System.currentTimeMillis() - created > MAX_LIFETIME_MS) {
                s.invalidate();                       // absolute cap reached
                res.sendRedirect("/?expired");
                return;
            }
        }
        chain.doFilter(req, res);
    }
}
```

Pick values from a risk assessment (a bank uses minutes; a wiki uses hours). The
point is that *both* bounds exist.

### 5. CSRF protection (CWE-352)

**Vulnerable:**

```java
http.csrf(csrf -> csrf.disable());   // BUG: any site can POST on the user's behalf
```

**Risk.** A page the victim visits elsewhere contains
`<form action="http://localhost:8080/account/email" method="post">` that
auto-submits. The browser attaches the victim's `JSESSIONID`, so the server
changes the email believing it was the user.

**Secure fix — synchronizer token.** Spring Security enables it by default; do
not disable it. Each session gets a random CSRF token that the server embeds in
its forms; a state-changing request (`POST`/`PUT`/`DELETE`) must echo it, and a
cross-site attacker cannot read it (Same-Origin Policy):

```java
http.csrf(Customizer.withDefaults());   // on by default; shown for clarity
```

In a server-rendered form the token rides along automatically; for a fetch/AJAX
client, Spring's `CookieCsrfTokenRepository` exposes it in a readable
`XSRF-TOKEN` cookie the client copies into an `X-XSRF-TOKEN` header.

**Defence in depth — `SameSite` (ties back to Module 05).** Setting the session
cookie `SameSite=Lax` (Spring Boot's default) or `Strict` tells the browser not
to attach it to cross-site POSTs at all, blocking most CSRF *before* the token
check. Use *both*: `SameSite` is a strong default, the synchronizer token is the
authoritative check. In `application.properties`:

```properties
server.servlet.session.cookie.same-site=lax
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.secure=true     # over HTTPS
```

After the fix, a `POST /account/email` without a valid token returns **403**.

## Tools reference

| Tool | Purpose | One-line example |
|------|---------|------------------|
| Temurin JDK 21 (LTS) | Pinned Java runtime/compiler | `java -version` → 21.x |
| Apache Maven 3.9.x | Pinned build + test runner | `mvn -q test` |
| Spring Boot 3.3.4 + Spring Security | Session + CSRF lifecycle | `mvn spring-boot:run` |
| `curl` | Replay requests, inspect `Set-Cookie`, reuse an id | `curl -i -b jar.txt localhost:8080/whoami` |
| JUnit 5 + MockMvc + `spring-security-test` | Encode success conditions as tests | `formLogin()`, `logout()`, `csrf()` |
| `HttpSession` / `request.changeSessionId()` | Servlet-level session control | `request.getSession(false).invalidate()` |

Key Spring Security switches to recognise in review: `sessionFixation()`,
`invalidateHttpSession()`, `clearAuthentication()`, `deleteCookies(...)`,
`maximumSessions(...)`, `csrf(...)`.

## Common pitfalls

- **Disabling CSRF "to make the API work."** `csrf.disable()` is the single most
  common session-security regression. If the client is a browser, keep it on;
  use `CookieCsrfTokenRepository` for SPAs instead of disabling.
- **Trusting `SameSite` alone.** It is a strong default but browser- and
  version-dependent and does not cover every case. Keep the synchronizer token.
- **Forgetting to rotate on login in hand-rolled auth.** Plain-servlet code that
  never calls `request.changeSessionId()` at login is fixation-vulnerable even
  though the ids themselves are strong.
- **Logout that only clears the cookie, not the server session.** The id is
  still valid server-side; always `invalidate()`.
- **Putting the session id (or sensitive data) in the URL.** It lands in logs,
  history and `Referer`. Keep it in the cookie (Module 05) only.
- **Idle timeout but no absolute timeout.** A continuously polling tab lives
  forever. Set both bounds.
- **Concurrent sessions ignored.** Without `maximumSessions(1)` a stolen id and
  the real user can be logged in at once; decide your policy deliberately.

## Detection and mitigation

**Session monitoring (what to watch in production).** Session abuse leaves a
telemetry trail; log and alert on it:

- A single account active from two widely separated IPs/geos at once, or an id
  used from a new IP mid-session — possible hijack or fixation.
- A `JSESSIONID` that is authenticated but was first seen *before* the login
  event for that account — the fingerprint of fixation.
- A spike in `403` responses from the CSRF filter — probing, or a broken fix.
- Logins that do not produce a *new* session id in the access/security log — a
  regression that re-opened CWE-384.

Log login, logout, session creation, id rotation and invalidation as structured
security events (Module 02's practice), never logging the id value itself.

**Let the framework manage sessions.** The durable mitigation is to stop
hand-rolling the lifecycle and let Spring Security own it with its secure
defaults: id rotation on login, invalidation on logout, CSRF on. Pin the version
(Spring Boot 3.3.4 here), review every place a default is turned *off*, and set
concurrency with `maximumSessions`. For horizontally scaled apps, store sessions
in a shared store (Spring Session with Redis) so rotation and invalidation hold
across instances.

**The CWEs to know, and their fixes:**

| CWE | Weakness | Fix in this module |
|-----|----------|--------------------|
| **CWE-384** | Session Fixation | Rotate the id on login: `sessionFixation().changeSessionId()` / `request.changeSessionId()`. |
| **CWE-613** | Insufficient Session Expiration | Idle timeout (`server.servlet.session.timeout`) **and** an absolute-timeout filter; invalidate on logout. |
| **CWE-352** | Cross-Site Request Forgery | Synchronizer token (CSRF on by default) **plus** `SameSite` on the session cookie. |

Wire the checks into CI (Module 01's "shift left"): the lab's JUnit tests fail
the build if the id stops rotating, if logout stops invalidating, or if a
tokenless POST stops returning 403.

## Key takeaways

- A session id is a bearer token: strong *entropy* is given to you by the
  container; the *lifecycle* is yours to get right.
- Rotate the id at login (CWE-384), expire it with idle **and** absolute
  timeouts (CWE-613), and destroy it at logout.
- CSRF defence is a synchronizer token **plus** `SameSite` — use both, and never
  `csrf.disable()` for a browser client.
- Spring Security does all of this correctly by default; most session bugs are a
  default someone switched off. Review for those switches.
- Prove it with tests: id changes on login, logout invalidates, tokenless POST →
  403.

## Further reading

- OWASP Cheat Sheet Series: *Session Management* and *Cross-Site Request Forgery
  Prevention* (https://cheatsheetseries.owasp.org/).
- OWASP ASVS v4, chapter 3: *Session Management* verification requirements.
- CWE-384, CWE-613, CWE-352 (https://cwe.mitre.org/).
- OWASP Top 10 2021 A01:2021 *Broken Access Control* (CSRF now lives here) and
  A07:2021 *Identification and Authentication Failures*.
- Spring Security reference: *Session Management* and *CSRF*
  (https://docs.spring.io/spring-security/reference/).
- Jakarta Servlet 6.0 specification: `HttpSession`, `request.changeSessionId()`.
