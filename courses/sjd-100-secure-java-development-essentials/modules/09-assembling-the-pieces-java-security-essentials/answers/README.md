# Answers: Assembling the Pieces — Secure Code Review Report

Course: SJD-100, Module 09 (capstone)

Worked remediation for [`../lab/`](../lab/). Try the audit yourself first. This
is written as a **secure code review report**: an executive summary, then one
finding per flaw (CWE, location, risk, proof-of-concept, fix with code, why),
then a defense-in-depth note and a self-check quiz. All fixes are in `src/main`
and `application.properties`; the tests and `probe.sh` are the specification and
stay untouched. Start the database (`docker compose up -d`) and run `mvn test`
after each fix.

---

## Executive summary

`vuln-notes-app` contained **seven** findings, one representative flaw per
earlier module, spanning all four defense-in-depth layers (code, framework
config, data store, session). Two pairs **compound**: the missing `HttpOnly`
flag (F5) turns the stored XSS (F4) into session theft, and the verbose error
(F2) accelerates the SQL injection (F8). All seven are fixable with the
canonical control taught in the owning module, with no change to legitimate
behaviour. After remediation, the six JUnit tests pass and all `probe.sh`
sections reach their secure state.

| ID | Finding | CWE | Severity | Layer | Proof after fix |
|----|---------|-----|----------|-------|-----------------|
| F8 | SQL injection (login + search) | CWE-89 | Critical | Data store | `sqlInjectionAuthBypassIsBlocked` |
| F4 | Stored XSS (note body) | CWE-79 | High | Code/output | `storedNoteBodyIsHtmlEncoded` |
| F7 | Session fixation + weak logout | CWE-384/613 | High | Session | `probe.sh` F7 sections |
| F5 | Insecure session cookie | CWE-1004/614 | High | Framework config | `sessionCookieIsHttpOnly` + probe |
| F6 | Misconfig: actuator + CORS | CWE-16/942/200 | High | Framework config | `actuatorEnvIsNotExposed` + probe |
| F2 | Verbose error + credential log | CWE-209/532 | Medium | Code | `sqlErrorIsNotLeakedToClient` + probe |
| F3 | Missing input validation | CWE-20 | Medium | Code | `oversizedNoteIsRejected` |

---

## F8 — SQL injection (CWE-89, Module 08) · Critical

**Location.** `AuthController.login`; `NoteRepository.searchByTitle`.

**Risk.** Authentication bypass and data exfiltration. `username=admin' --`
produces `... WHERE username = 'admin' --' AND password = '...'` — the `--`
comments out the password check, logging in as admin. In search,
`' UNION SELECT id, 'x','x', body FROM secret_notes --` pulls the
`LAB-MARKER-5C1D9A2E` canary out of a table the feature should never read.

**Fix — bind every value.**

```java
// AuthController.login
String sql = "SELECT username, role FROM users WHERE username = ? AND password = ?";
List<Map<String, Object>> rows = jdbc.queryForList(sql, username, password);
```

```java
// NoteRepository.searchByTitle - bind the whole LIKE pattern
public List<Note> searchByTitle(String owner, String term) {
    String sql = "SELECT id, owner, title, body FROM notes "
               + "WHERE owner = ? AND title LIKE ? ORDER BY id";
    return jdbc.query(sql,
            (rs, i) -> new Note(rs.getLong("id"), rs.getString("owner"),
                    rs.getString("title"), rs.getString("body")),
            owner, "%" + term + "%");
}
```

**Why.** A bound parameter is parsed as **data**, never re-parsed as SQL, so the
payload's quotes and `--` are just characters in a value. `O'Brien` also works
again. Had there been a dynamic *identifier* (e.g. a sort column), you would use
an **allowlist** — a bind parameter can only be a value, not a column name. The
least-privilege `notes_app` role (no `SELECT` on `secret_notes`) is the second
layer: even un-fixed, the UNION hits a permission wall.

---

## F4 — Stored XSS (CWE-79, Module 04) · High

**Location.** `src/main/resources/templates/notes.html`.

**Risk.** `th:utext` writes the note body **unescaped** into HTML, so a stored
body `<script>…</script>` runs in every viewer's browser. With F5 (no
`HttpOnly`) it can read the session cookie — session theft.

**Fix — context-aware encoding.**

```html
<!-- was: <span th:utext="${note.body}">body</span> -->
<span th:text="${note.body}">body</span>
```

**Why.** `th:text` applies Thymeleaf's default HTML escaping, so `<script>`
becomes `&lt;script&gt;` — rendered as text, never executed. The fix belongs at
the **output edge**, not in validation: you want to *store* arbitrary text and
*render* it safely. Reserve `th:utext` for values you have deliberately
sanitised with a vetted library.

---

## F7 — Session fixation + weak logout (CWE-384 / CWE-613, Module 07) · High

**Location.** `AuthController.login` and `logout`.

**Risk.** The pre-login session id is reused, so an attacker who plants a known
`JSESSIONID` in a victim's browser before they log in shares the authenticated
session afterward (fixation). Logout only removes attributes, so the session and
cookie stay valid (weak logout).

**Fix — rotate on login, invalidate on logout.**

```java
// after successful authentication, before storing attributes:
request.changeSessionId();                 // new id, old one is dead
HttpSession session = request.getSession(true);
session.setAttribute("user", rows.get(0).get("username"));
session.setAttribute("role", rows.get(0).get("role"));
```

```java
// logout
HttpSession session = request.getSession(false);
if (session != null) {
    session.invalidate();                  // kill the whole session
}
```

**Why.** `changeSessionId()` issues a fresh id on privilege change, so any
pre-login id an attacker planted is worthless. `invalidate()` destroys the
server-side session so the old cookie names nothing. **Verification is via
`probe.sh`**, not JUnit: the pre- and post-login `JSESSIONID` now differ, and the
old cookie no longer names a live session. (A full framework would use Spring
Security's `sessionFixation().changeSessionId()` and `logout().invalidateHttpSession(true)`.)

---

## F5 — Insecure session cookie (CWE-1004 / CWE-614, Module 05) · High

**Location.** `src/main/resources/application.properties`.

**Risk.** `http-only=false` lets JavaScript (via F4) read the session cookie;
`secure=false` lets it ride plaintext HTTP; `same-site=none` sends it on
cross-site requests (CSRF exposure).

**Fix.**

```properties
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.secure=true
server.servlet.session.cookie.same-site=strict
```

**Why.** `HttpOnly` removes the cookie from `document.cookie`, so even a
successful XSS cannot steal it. `Secure` keeps it off plaintext connections.
`SameSite=Strict` stops the browser attaching it to cross-site requests.
`sessionCookieIsHttpOnly` now passes. **Honesty:** `Secure` is only emitted /
enforced over HTTPS, so a plain-HTTP probe may not display it — confirm by config
review; it is not fully reproducible over local plain HTTP.

---

## F6 — Security misconfiguration (CWE-16 / CWE-942 / CWE-200, Module 06) · High

**Location.** `application.properties` (actuator); `WebConfig` (CORS).

**Risk.** `exposure.include=*` with `show-values=ALWAYS` publishes every actuator
endpoint — `/actuator/env` leaks configuration including the datasource password.
The wildcard CORS rule with `allowCredentials(true)` lets any origin make
credentialed calls, which combined with F5 means any website can drive a session.

**Fix.**

```properties
management.endpoints.web.exposure.include=health
# remove show-values lines (defaults to NEVER)
```

```java
// WebConfig: delete the global CORS mapping entirely.
// (The app serves its own server-rendered pages and needs no cross-origin access.)
@Override
public void addCorsMappings(CorsRegistry registry) {
    // intentionally empty - no cross-origin access
}
```

**Why.** Expose only what you operate (`health`); never disclose config values.
Removing the wildcard CORS rule closes the browser-side cross-origin hole.
`actuatorEnvIsNotExposed` passes (404) and the probe shows no
`Access-Control-Allow-*` for an untrusted origin. Keep secrets in the environment
(`DB_PASSWORD`), never committed.

---

## F2 — Verbose error + credential logging (CWE-209 / CWE-532, Module 02) · Medium

**Location.** `AuthController.login`.

**Risk.** The password is written to the log in cleartext (CWE-532), and the
`catch` returns the raw PostgreSQL error to the client (CWE-209) — a map of the
backend for an attacker tuning F8.

**Fix — fail securely.**

```java
log.info("login attempt username={}", username);   // never log the password
...
} catch (Exception e) {
    log.warn("login query failed for user {}", username, e);   // detail server-side
    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
            .body("login failed");                   // generic message to caller
}
```

**Why.** Logs and error responses are output edges too: strip secrets and
internals. The caller learns only that it failed; operators keep the full detail
server-side. `sqlErrorIsNotLeakedToClient` passes and the F2 probe shows no
cleartext password. (Note: once F8 is fixed, the `x'` input no longer errors — it
is just a value — so no error text is produced either way; both layers help.)

---

## F3 — Missing input validation (CWE-20, Module 03) · Medium

**Location.** `NoteForm`; `NotesController.addNote`.

**Risk.** No constraints and no `@Valid`, so empty, oversized or malformed notes
are stored — unbounded input, poor data integrity, larger attack surface.

**Fix — validate at the boundary.**

```java
// NoteForm
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class NoteForm {
    @NotBlank @Size(max = 120)  private String title;
    @NotBlank @Size(max = 5000) private String body;
    // getters / setters unchanged
}
```

```java
// NotesController.addNote
public String addNote(@Valid @ModelAttribute NoteForm form, HttpSession session) { ... }
```

**Why.** Bean Validation runs at the trust boundary and an invalid bind returns
**400** before any row is written — an **allowlist** of acceptable input.
`oversizedNoteIsRejected` passes. Validation is defense in depth for F4/F8; it is
**not** their fix (those are fixed at their output edges).

---

## Defense in depth — how the layers combine

- **Code:** parameterize (F8), encode output (F4), validate input (F3), fail
  securely (F2).
- **Framework config:** secure cookie attributes (F5), minimal actuator surface
  and no wildcard CORS (F6).
- **Session:** rotate id on login, invalidate on logout (F7).
- **Data store:** least-privilege `notes_app` role contains F8 even if a query
  slips through.

No single control is sufficient: F4+F5 compound into session theft; F2+F8
compound into an easier attack; the least-privilege role backstops F8. Fix them
all, and prove each with its test or probe.

---

## Running the proof

```
docker compose up -d && docker compose ps      # db healthy
mvn test                                        # six tests: red -> green as you fix
mvn spring-boot:run                             # then, in another shell:
./curl/probe.sh                                 # F5/F6/F7/F2 manual checks
mvn spotbugs:check                              # SAST: SQLi finding -> clean after fix
```

---

## Self-check quiz

1. In a secure code review, what are the three things you do with every entry
   point before you fix anything?
2. Why is a `PreparedStatement` the fix for the login bypass, when adding input
   validation to the username is not?
3. The XSS flaw is in a Thymeleaf template, not the controller. Why does that
   make `th:text` vs `th:utext` the right place to fix it?
4. F4 (XSS) and F5 (cookie flags) are said to "compound". Explain the combined
   attack and which single flag breaks it.
5. What does `management.endpoints.web.exposure.include=*` expose, and why is
   `/actuator/env` specifically dangerous?
6. Describe session fixation. Which one method call prevents it, and when must it
   be called?
7. Why does `logout` need `session.invalidate()` rather than
   `removeAttribute("user")`?
8. Name two things you must never write to a log, and why the login code violated
   this.
9. Which of the seven flaws does SAST (FindSecBugs) reliably catch, and which
   need DAST or human review instead?
10. The lab says the cookie `Secure` flag "cannot be asserted reliably by a
    plain-HTTP JUnit client." Why, and how do you verify it instead?

### Answers

1. **Map** the entry point (where untrusted data enters), **follow** it to its
   sink (SQL / HTML / log / cookie), and **classify** the risk with a CWE and the
   control that fixes it (then prove the fix with a test).
2. A bound parameter is parsed only as **data**, so the payload can never change
   the query's structure; validation on the username is a denylist that misses
   encodings and comment tricks and can reject legitimate names — it reduces the
   attack surface but is not the fix. The fix is parameterization (Module 08).
3. XSS is an **output-context** bug: the body is safe to store and dangerous only
   when written into HTML. The template is the output edge, so encoding there
   (`th:text`) fixes it for every render, while sanitising in the controller is
   fragile and context-blind (Module 04).
4. A stored `<script>` (F4) running in the victim's browser reads
   `document.cookie` and exfiltrates the session id; because the cookie lacks
   `HttpOnly` (F5) the script can see it. Setting `HttpOnly=true` removes the
   cookie from JavaScript, breaking the theft even if some XSS remains.
5. It publishes **every** actuator endpoint to the web. `/actuator/env` returns
   the application's configuration/environment — with `show-values=ALWAYS` it
   discloses values such as the datasource password (CWE-200). Expose only
   `health`.
6. Fixation: the attacker plants a known session id in the victim's browser
   before login; because the app keeps that id after authentication, the attacker
   shares the authenticated session. `request.changeSessionId()` issues a fresh
   id and must be called **immediately after successful authentication** (the
   privilege change).
7. `removeAttribute` empties the session but leaves it (and its cookie) alive and
   reusable; `invalidate()` destroys the server-side session so the old cookie
   names nothing — real logout (CWE-613).
8. Credentials/passwords and session ids or tokens (also PII): logs are often
   lower-trust, long-lived and widely read, so secrets in them leak (CWE-532).
   The login code logged the password at INFO.
9. SAST reliably catches the **SQL injection** (tainted string into
   `JdbcTemplate`/`Statement`) and can flag the XSS pattern. The cookie flags
   (F5), CORS/actuator misconfig (F6) and session-lifecycle logic (F7) generally
   need **DAST** (e.g. OWASP ZAP against the running app) and/or **human review**.
10. The `Secure` flag is only emitted and enforced over **HTTPS**; the lab runs on
    plain HTTP, so the attribute may be absent from the observed `Set-Cookie` even
    when configured. Verify it by **config review** (the property is set) and,
    optionally, by running the app behind a local TLS proxy.
