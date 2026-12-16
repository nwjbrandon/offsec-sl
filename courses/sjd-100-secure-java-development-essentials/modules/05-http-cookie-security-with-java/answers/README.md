# Answers: HTTP Cookie Security with Java

Course: SJD-100, Module 05 · Level 100 (OSCC-SJD)

Worked solutions for [`../lab/README.md`](../lab/README.md). The full fixed
controller is in
[`solution/com/example/cookies/SessionController.java`](solution/com/example/cookies/SessionController.java)
— copy it over
`cookie-security-app/src/main/java/com/example/cookies/SessionController.java`
to apply the whole fix. Try each exercise before reading on.

---

## Exercise 1 — Read the insecure `Set-Cookie` headers

`curl -i -X POST http://localhost:8080/login -d username=alice` on the shipped
code returns:

```
HTTP/1.1 200
Set-Cookie: SID=sess-1f3c; Path=/
Set-Cookie: profile=email=alice@example.com;role=admin; Path=/
Content-Type: text/plain;charset=UTF-8
...
logged in as alice
```

- `SID=sess-1f3c; Path=/` — the **session cookie** has **no `HttpOnly`** (so page
  JavaScript can read it, CWE-1004), **no `Secure`** (so it rides plain HTTP,
  CWE-614), and **no `SameSite`** (so it is attached on cross-site requests —
  CSRF fuel, CWE-1275). It also has no `Max-Age` and a plain name.
- `profile=email=alice@example.com;role=admin` — the app shipped **sensitive
  data in a cookie**: identity and a role the client can simply edit to
  `role=superadmin`.

The app is doing exactly what the (insecure) code says; the lab is to change
what the code says.

## Exercise 2 — The contract the tests encode

`mvn -q test` fails all four tests in `SetCookieHeaderTest`. They require:

| Test | Requirement | Attribute / change | CWE |
|------|-------------|--------------------|-----|
| `sessionCookieIsHttpOnlySecureAndSameSite` | session cookie carries all three protections | `HttpOnly`, `Secure`, `SameSite=Lax`/`Strict` | 1004 / 614 / 1275 |
| `sessionCookieUsesHostPrefixAndCorrectScoping` | host-locked scope | name `__Host-...`, `Path=/`, no `Domain` | — |
| `sessionCookieHasBoundedLifetime` | cookie expires | `Max-Age=` | — |
| `noSensitiveDataIsSentInAnyCookie` | no identity/role in any cookie | store server-side, send opaque id only | — |

## Exercise 3 — Harden the session cookie

The Servlet `Cookie` API has no `setSameSite`, so switch to Spring's
`ResponseCookie`. The minimal hardened session cookie:

```java
ResponseCookie session = ResponseCookie.from("SID", sessionId)
        .httpOnly(true)
        .secure(true)
        .sameSite("Lax")
        .path("/")
        .build();
return ResponseEntity.ok()
        .header(HttpHeaders.SET_COOKIE, session.toString())
        .body("logged in as " + username);
```

Verify:

```
$ mvn -q -Dtest=SetCookieHeaderTest#sessionCookieIsHttpOnlySecureAndSameSite test
Tests run: 1, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

`ResponseCookie.toString()` now emits
`SID=...; Path=/; Secure; HttpOnly; SameSite=Lax`.

**Dead end worth knowing:** trying to keep the Servlet `Cookie` and "set
SameSite" on it — there is no method for it. People hack it by hand-writing the
header (`response.addHeader("Set-Cookie", "SID=...; SameSite=Lax")`), but then
you are hand-assembling every attribute and it is easy to misquote. `ResponseCookie`
builds the whole line correctly; prefer it.

## Exercise 4 — Scope with `__Host-`, `Path=/`, no `Domain`, bounded `Max-Age`

Rename to the `__Host-` prefix and add a lifetime:

```java
ResponseCookie session = ResponseCookie.from("__Host-SID", sessionId)
        .httpOnly(true)
        .secure(true)                 // required by __Host-
        .sameSite("Lax")
        .path("/")                    // required by __Host-
        // no .domain(...)            // forbidden by __Host-
        .maxAge(Duration.ofMinutes(30))
        .build();
```

Verify:

```
$ mvn -q -Dtest=SetCookieHeaderTest#sessionCookieUsesHostPrefixAndCorrectScoping+sessionCookieHasBoundedLifetime test
Tests run: 2, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

The header is now
`__Host-SID=...; Path=/; Max-Age=1800; Expires=...; Secure; HttpOnly; SameSite=Lax`.

**Dead ends worth knowing:**
- Adding `.domain("localhost")` to a `__Host-` cookie — a real browser **drops**
  the cookie entirely (the `__Host-` rules forbid `Domain`). The JUnit test also
  fails `doesNotContain("Domain=")`.
- Naming it `__Host-SID` but forgetting `.secure(true)` or `.path("/")` — same
  outcome: a browser silently refuses it. The prefix only helps if you honour its
  rules.

## Exercise 5 — Get the sensitive data out of the cookie

Delete the `profile` cookie. Store the profile server-side in the injected
`ProfileStore`, keyed by an **opaque** session id, and send only that id:

```java
byte[] raw = new byte[32];
RNG.nextBytes(raw);                                   // RNG = new SecureRandom()
String sessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);

profiles.put(sessionId, "email=" + username + "@example.com;role=admin");
// ... the __Host-SID cookie carries ONLY sessionId; no 'profile' cookie at all
```

Why opaque + server-side: the cookie value is visible and client-editable, so it
must mean nothing on its own and must not be the source of truth for identity or
role. The server looks the id up to recover the real data — which the client can
never forge.

Verify the whole suite:

```
$ mvn -q test
Tests run: 4, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

The complete fixed controller is in
[`solution/com/example/cookies/SessionController.java`](solution/com/example/cookies/SessionController.java).

**Dead end worth knowing:** "encoding" the profile (e.g. Base64) and leaving it
in the cookie — Base64 is not encryption; the client decodes and edits it
trivially. If state truly must live client-side it has to be **signed**
(tamper-evident) and encrypted if private — session tokens/JWTs, a later module,
not a plain cookie value.

## Exercise 6 — `Secure` / `__Host-` over HTTPS

Over `http://localhost:8080`, a browser will **not** store the `__Host-SID`
cookie: it is `Secure` (and `__Host-` demands HTTPS), and the request is plain
HTTP. That is the attribute doing its job, not a bug.

Serving over HTTPS (self-signed cert or `mkcert`, e.g.
`https://localhost:8443`) the browser stores the cookie and sends it only on
`https://` requests; a plain-HTTP request to the same host gets nothing.

Why the JUnit test needs no TLS: the test asserts the **presence of the `Secure`
token in the `Set-Cookie` header string**, which the server emits regardless of
transport. TLS governs whether the *browser* acts on the attribute, not whether
the server writes it. So the header assertion is a valid, fast success condition;
the HTTPS run is how you confirm end-to-end enforcement.

## Exercise 7 — SAST (SpotBugs + FindSecBugs)

On the original code:

```
$ mvn -q clean compile && mvn spotbugs:check
...
[ERROR] ... SessionController ... INSECURE_COOKIE: Cookie without the secure flag ...
[ERROR] ... SessionController ... HTTPONLY_COOKIE: Cookie without the HttpOnly flag ...
[ERROR] BUILD FAILURE
```

- **`INSECURE_COOKIE`** → **CWE-614** (missing `Secure`).
- **`HTTPONLY_COOKIE`** → **CWE-1004** (missing `HttpOnly`).

After the fix (no more `new Cookie(...)`; a `ResponseCookie` with both flags),
`mvn spotbugs:check` reports **BUILD SUCCESS** with no findings.

**What SAST did NOT catch:** the **missing `SameSite`** (CWE-1275) and the
**sensitive-data-in-cookie** problem. A missing `SameSite` is just an *absent*
attribute — there is no risky API call for the detector to key on — and
`role=admin` in a string is ordinary code. These are exactly the requirements
with no mechanical signature, caught instead by the header-inspection habit, the
JUnit assertions, and code review. SAST is necessary but not sufficient.

## Exercise 8 — Capstone: green build and the checklist

```
$ mvn -q clean test
Tests run: 4, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS

$ mvn spotbugs:check
BUILD SUCCESS   (no findings)
```

A model mapping for the final `__Host-SID` cookie:

| Attribute | Threat it defends against | Best-caught-by |
|-----------|---------------------------|----------------|
| `HttpOnly` | Session theft via XSS (JS reading the cookie) | SAST (`HTTPONLY_COOKIE`) + test |
| `Secure` | Session theft over plain HTTP | SAST (`INSECURE_COOKIE`) + test |
| `SameSite=Lax` | CSRF (cross-site request carries the cookie) | Test + review (SAST misses it) |
| `__Host-` prefix | Subdomain/plain-HTTP cookie overwrite; enforces scope | Test + review + browser behaviour |
| `Path=/`, no `Domain` | Over-broad sharing across hosts/subdomains | Test (`doesNotContain("Domain=")`) + review |
| `Max-Age=1800` | A stolen cookie living forever | Test + review |
| no sensitive data in value | Client reading/editing identity & role | Test + review (SAST misses it) |

The capstone point: different protections are caught by different layers — SAST
for the two flag-flags, the JUnit header assertions for everything, review for
the design choices — which is why a Secure SDLC runs all of them rather than
betting on one.

---

## Self-check quiz

1. What are the three cookie attributes that defend a session cookie, and which
   threat does each stop?
2. Why can you not set `SameSite` through the Jakarta Servlet `Cookie` object,
   and what should you use in Spring instead?
3. What is the difference between `SameSite=Lax` and `SameSite=Strict`, and when
   must you use `SameSite=None`?
4. What extra rule applies whenever you use `SameSite=None`?
5. What does the `__Host-` prefix require of a cookie, and what does it protect
   against that plain attributes do not?
6. Why is omitting `Domain` safer than setting `Domain=example.com`?
7. Why must identity and role never be stored in a cookie value, and what do you
   store instead?
8. Why does a `Secure` cookie "disappear" over `http://localhost`, and why does
   the JUnit test still work without HTTPS?
9. Which two FindSecBugs patterns fired on the shipped code, and which
   requirement did SAST miss entirely — and why?
10. Give the CWE number for each: no `Secure`, no `HttpOnly`, missing/improper
    `SameSite`.

### Answers

1. **`HttpOnly`** stops theft via XSS (script cannot read the cookie);
   **`Secure`** stops theft over plain HTTP (cookie sent only over HTTPS);
   **`SameSite`** stops CSRF (cookie withheld on cross-site requests).
2. The servlet `Cookie` class has no `setSameSite` method — the API predates the
   attribute. Use Spring's `ResponseCookie` (or hand-write the `Set-Cookie`
   header), which can express `SameSite`.
3. `Strict` sends the cookie only on same-site requests, so even clicking a link
   *into* your site arrives logged-out; `Lax` withholds it on cross-site
   sub-requests (forms/`fetch`/images) but sends it on user-initiated top-level
   navigations. Use `None` only when the cookie legitimately must be sent
   cross-site (e.g. an embedded widget).
4. `SameSite=None` is only valid together with `Secure`; browsers reject a
   `None` cookie that is not also `Secure`.
5. `__Host-` requires `Secure`, `Path=/`, and **no** `Domain` (so it is locked to
   the exact host). It stops a subdomain or a plain-HTTP response from
   overwriting the cookie — enforcement the browser performs, not just a promise.
6. Omitting `Domain` makes the cookie *host-only* (sent only to the exact host
   that set it). `Domain=example.com` shares it with every subdomain, so the
   weakest subdomain becomes a path to the cookie.
7. A cookie value is visible to the client and **editable** by it, so `role=admin`
   there is a privilege the user can rewrite. Store an **opaque session id** in
   the cookie and keep the real data server-side, keyed by that id.
8. `Secure` means "HTTPS only", so over plain `http://localhost` the browser will
   not store or send it — correct behaviour. The JUnit test asserts the `Secure`
   *token is present in the header string*, which the server emits regardless of
   transport; TLS only governs whether the browser acts on it.
9. **`INSECURE_COOKIE`** (missing `Secure`) and **`HTTPONLY_COOKIE`** (missing
   `HttpOnly`). SAST missed the **missing `SameSite`** (and the sensitive-data
   problem) because an absent attribute / an ordinary string has no suspicious
   API call for the detector to recognise.
10. No `Secure` = **CWE-614**; no `HttpOnly` = **CWE-1004**; missing/improper
    `SameSite` = **CWE-1275**.
