# Understanding Web Attacks

Course: SEC-100 (Cybersecurity Essentials) · Module 19 · Level 100 (OSCC-SEC)

**Official description:** *Discover how web applications and servers work, and how to assess and
defend them.*

Module 18 taught you to gather information about a target without touching it hard — DNS, banners,
open ports, the public footprint. This module zooms into the single most exposed part of almost every
organisation: its **web applications**. A company can hide its internal network, but the whole point of
a website or web API is that strangers can reach it, which makes the web the front door attackers knock
on first. Learning how that door is built — and the handful of ways it is commonly left unlocked — is a
core literacy skill for everyone in security, defenders included.

This is a **level-100, awareness-level** module. The goal is *literacy, not exploitation mastery*: by
the end you should recognise the common web-attack classes, explain each one in plain language, give a
simple example, state the damage it does, and name its primary fix. We will keep every example
conceptual and defensively framed. OffSec's **WEB-200 (OSWA)** and **WEB-300 (OSWE)** courses are where
you go to learn real web exploitation in depth — this module is the map that tells you what those
courses are about and why each attack matters. The lab is a gentle, fully-local hands-on against a
deliberately vulnerable app on your own machine, so you can *see* an attack happen once rather than only
read about it.

> **The one rule, again.** Everything here is practised on software you run on your own computer, or on
> systems you have explicit written authorization to test. Pointing any of these techniques at a
> website you do not own or are not authorized to test is a crime in most countries, even if "nothing
> broke." No authorization, no test.

---

## Learning objectives

By the end of this module you will be able to:

1. **Explain how a web application works** at a beginner level — the HTTP request/response cycle,
   methods, status codes, cookies and sessions, and the same-origin policy — well enough to read a
   request in your browser's developer tools.
2. **Describe the OWASP Top 10 (2021)** at an awareness level and say what each category is *for*.
3. **Recognise and explain the most common web-attack classes** — injection / SQL injection,
   cross-site scripting (XSS), broken access control and IDOR, authentication weaknesses, security
   misconfiguration, SSRF, CSRF and sensitive-data exposure — giving for each a simple example, its
   impact, and its basic fix.
4. **Observe and tamper with a web request** safely using browser developer tools and `curl` against a
   local lab, and read the server's response.
5. **Map each attack class to its primary defence** — parameterized queries, output encoding and CSP,
   access-control checks, secure session management, input validation and secure configuration — and
   explain why that defence works.

---

## Background

### How a web application actually works

A web application is a conversation. Your browser (the **client**) sends a **request** to a **server**;
the server does some work and sends back a **response**. The language of that conversation is **HTTP**
(HyperText Transfer Protocol), and almost always today it runs inside **TLS** encryption, which makes it
**HTTPS**. Understanding this one exchange is the foundation for understanding every attack in this
module, because every web attack is ultimately *a request crafted to make the server do something it
should not*.

```
   CLIENT (your browser)                           SERVER (web app)
   ---------------------                           ----------------
      |   1. HTTP request                               |
      |   GET /search?q=shoes HTTP/1.1                   |
      | ----------------------------------------------> |
      |                                                 |  2. server runs code,
      |                                                 |     maybe queries a database
      |   3. HTTP response                              |
      |   HTTP/1.1 200 OK                                |
      |   Content-Type: text/html                       |
      |   ...<html>...results...</html>                 |
      | <---------------------------------------------- |
      |                                                 |
```

**The request** has four parts worth knowing:

- A **method** (also called a verb) that says what the client wants to do.
- A **path** (and optional query string) that says which resource.
- **Headers**: metadata such as `Host`, `User-Agent`, `Cookie`, `Content-Type`, `Authorization`.
- An optional **body**: the data being sent, e.g. a login form or a JSON payload.

**HTTP methods** you will meet constantly:

| Method | Meaning | Typical use |
|--------|---------|-------------|
| `GET` | "Give me this resource." | Loading a page, a search where the query is in the URL |
| `POST` | "Here is data; process it." | Submitting a login or a form, creating a record |
| `PUT` / `PATCH` | "Update this resource." | Editing an existing record |
| `DELETE` | "Remove this resource." | Deleting a record |
| `OPTIONS` / `HEAD` | Metadata / preflight checks | CORS preflight, health checks |

A rule of thumb: `GET` should only *read*, while `POST`/`PUT`/`PATCH`/`DELETE` *change* things. When a
developer breaks that rule — e.g. a `GET` that deletes an account — it opens the door to attacks like
CSRF (below).

**Status codes** are the server's one-line summary of what happened. The first digit is the category:

| Range | Meaning | Common examples |
|-------|---------|-----------------|
| `2xx` | Success | `200 OK`, `201 Created` |
| `3xx` | Redirect | `301 Moved Permanently`, `302 Found` |
| `4xx` | Client error (your fault) | `400 Bad Request`, `401 Unauthorized`, `403 Forbidden`, `404 Not Found` |
| `5xx` | Server error (its fault) | `500 Internal Server Error`, `502 Bad Gateway` |

Status codes are a tester's first signal. A `302` after a login attempt often means success; a `500`
after you put a quote mark in a field often means you just confused a database.

### Cookies, sessions and staying logged in

HTTP is **stateless**: the server does not remember you between requests. So how does a site keep you
logged in? After you authenticate, the server issues a **session identifier** — classically in a
**cookie** (`Set-Cookie: session=abc123`), which your browser then sends back on every subsequent
request (`Cookie: session=abc123`). The server looks that identifier up and says "ah, this is Alice."

Modern APIs often use **tokens** instead — commonly a **JWT (JSON Web Token)** sent in an
`Authorization: Bearer <token>` header, or stored in `localStorage`. Either way, the principle is the
same: a secret string that *proves who you are*. If an attacker can **steal**, **guess** or **forge**
that string, they become you. That single fact is why XSS (which can read cookies/tokens), weak session
management, and insecure transport all matter so much.

Important cookie flags for defence:

- **`HttpOnly`** — JavaScript cannot read the cookie, which blunts cookie theft via XSS.
- **`Secure`** — the cookie is only sent over HTTPS, never plain HTTP.
- **`SameSite`** — controls whether the cookie is sent on cross-site requests, the main modern defence
  against CSRF.

### The same-origin policy (SOP)

A browser runs code from many sites at once (your bank tab, a news tab, an ad). The **same-origin
policy** is the browser's core safety rule that stops one site's JavaScript from reading another site's
data. An **origin** is the triple **scheme + host + port** — `https://bank.example:443`. Script from
`https://evil.example` cannot read responses from `https://bank.example`, because the origins differ.

Two things to keep straight:

- **CORS (Cross-Origin Resource Sharing)** is how a server *deliberately relaxes* SOP to allow specific
  other origins to read its responses. Misconfigured CORS (e.g. reflecting any origin and allowing
  credentials) is a real vulnerability.
- SOP governs *reading responses*; it does **not** stop the browser from *sending* a request to another
  origin. Your browser will happily send your bank cookies on a request triggered by `evil.example` —
  it just will not let `evil.example` read the reply. That gap is exactly what **CSRF** abuses.

### The OWASP Top 10 (2021) at a glance

The **Open Worldwide Application Security Project (OWASP)** publishes the **Top 10**, a periodically
updated, community-sourced list of the most critical web application risk categories. It is the single
best awareness-level vocabulary for web security, and most of this module's attack classes map onto it.
The current edition is **2021**:

| ID | Category (2021) | One-line meaning |
|----|-----------------|------------------|
| **A01** | Broken Access Control | Users can act outside their intended permissions (includes IDOR). |
| **A02** | Cryptographic Failures | Sensitive data not protected properly in transit or at rest (was "Sensitive Data Exposure"). |
| **A03** | Injection | Untrusted input is executed as code/queries — **SQL injection and XSS live here**. |
| **A04** | Insecure Design | The flaw is in the design itself, not just the implementation. |
| **A05** | Security Misconfiguration | Insecure defaults, verbose errors, open admin panels, missing headers. |
| **A06** | Vulnerable and Outdated Components | Using libraries/frameworks with known CVEs. |
| **A07** | Identification and Authentication Failures | Weak login, session and credential handling. |
| **A08** | Software and Data Integrity Failures | Trusting unverified updates, CI/CD and deserialization. |
| **A09** | Security Logging and Monitoring Failures | You cannot detect or investigate what you do not log. |
| **A10** | Server-Side Request Forgery (SSRF) | The server is tricked into making requests on the attacker's behalf. |

Two renames worth memorising because older material confuses newcomers: in 2021 **XSS was merged into
A03 Injection**, and **CSRF is no longer its own category** (it was A08 back in 2013) because framework
defences made it rarer — it is now treated under Broken Access Control. We still study both as named
attack classes below because the names are universal in the field.

---

## Technique walkthroughs

Each class below follows the same four-part shape on purpose: **what it is**, a **simple example**, the
**impact**, and the **basic fix**. Keep that shape in your head — it is exactly how you will reason
about any web finding you meet later.

### Injection — SQL injection (SQLi) · OWASP A03

**What it is.** Injection happens whenever an application takes input from a user and mixes it directly
into a command sent to another system — a database, the shell, an LDAP directory — without separating
"this is data" from "this is code." The most famous form is **SQL injection**, where user input is
concatenated into a database query.

**Simple example.** Imagine a login that builds its query by gluing strings together:

```sql
-- The developer wrote (simplified):
SELECT * FROM users WHERE email = '<INPUT>' AND password = '<INPUT>';
```

If the attacker types this into the email field:

```
' OR 1=1 --
```

the query the database actually runs becomes:

```sql
SELECT * FROM users WHERE email = '' OR 1=1 -- ' AND password = '...';
```

`OR 1=1` is always true, and `--` comments out the rest, so the database returns **every** user and the
app logs the attacker in as the first one — usually an administrator — **without a valid password**.
That is a classic **authentication bypass**. More advanced SQLi can read any table (dumping all
customer data), or in some cases write files or run commands; those are WEB-200/WEB-300 territory.

**Impact.** Full read (and sometimes write) access to the database behind the app: credentials, PII,
payment data, the lot. One of the highest-impact and most historically common web flaws.

**Basic fix.** **Parameterized queries** (also called prepared statements): the query structure and the
user data are sent to the database *separately*, so input can never be interpreted as SQL. Use the
feature your library gives you (`cursor.execute("... WHERE email = ?", (email,))`) and never build
queries by string concatenation. Add input validation and least-privilege database accounts as defence
in depth.

### Cross-site scripting (XSS) · OWASP A03

**What it is.** XSS is injection aimed at the *browser* instead of the database. If an application takes
attacker-controlled input and reflects it into a page **without encoding it**, the browser will run it
as HTML/JavaScript. The attacker's script then runs in the victim's browser *in the context of the
trusted site*.

The three common flavours:

- **Reflected XSS** — the payload is in the request (e.g. a search term) and bounced straight back into
  the response. Needs the victim to click a crafted link.
- **Stored XSS** — the payload is saved by the app (a comment, a profile name) and served to every
  visitor. The most dangerous kind, because no link is needed.
- **DOM-based XSS** — client-side JavaScript writes attacker input into the page unsafely; the server
  may never see the payload.

**Simple example.** A search page echoes your query: *"You searched for: `<INPUT>`"*. If you search for

```html
<script>alert('xss')</script>
```

and the page shows an alert box, the site is executing your script. A real attacker would not pop an
alert — they would run `document.cookie` to steal the session, or quietly make requests as the victim.

**Impact.** Session/token theft, account takeover, keylogging within the page, defacement, phishing
overlays, and using the victim's authenticated browser to perform actions. Because the script runs as
the trusted site, the same-origin policy is *on the attacker's side* here.

**Basic fix.** **Output encoding** — encode data for the exact context it lands in (HTML body,
attribute, JavaScript, URL) so `<` becomes `&lt;` and can never start a tag. Use your framework's
auto-escaping templates and avoid "raw HTML" sinks (`innerHTML`, `bypassSecurityTrustHtml`). Add a
strong **Content Security Policy (CSP)** as a second layer, and set the `HttpOnly` cookie flag so even a
successful XSS cannot read the session cookie.

### Broken access control and IDOR · OWASP A01

**What it is.** **Access control** is the check that decides *whether the logged-in user is allowed to
do or see this*. It is broken when the application authenticates you (knows who you are) but fails to
**authorize** each action (check you're allowed). The most common beginner-visible form is **IDOR —
Insecure Direct Object Reference**: the app uses a predictable identifier (like a numeric `id`) in the
request and trusts it without checking ownership.

**Simple example.** You view your own invoice at:

```
GET /api/invoices/1024
```

Out of curiosity you change the number:

```
GET /api/invoices/1025
```

…and you see **someone else's** invoice. The server returned object `1025` simply because you asked for
it, never checking that invoice `1025` belongs to you. Related forms: reaching an admin-only page by
typing its URL directly, or elevating privileges by changing a `role=user` field to `role=admin`.

**Impact.** Unauthorized reading or modifying of other users' data, privilege escalation, and in the
worst cases full administrative control — all without any "hacking tool," just by changing a value.

**Basic fix.** Enforce **authorization on the server for every request**, checking that *this user* owns
or may access *this object* — never rely on the client hiding a button or using a hard-to-guess URL.
Deny by default. Using unguessable identifiers (UUIDs) raises the bar but is **not** a substitute for a
real ownership check.

### Authentication weaknesses · OWASP A07

**What it is.** Flaws in *how the application proves who you are* and keeps you logged in: weak or
default passwords, no rate limiting (so attackers can brute-force or "credential-stuff" leaked
passwords), no multi-factor authentication, guessable or non-expiring session tokens, session IDs
exposed in URLs, and weak password-reset flows.

**Simple example.** A login form with no limit on attempts lets an attacker try thousands of passwords
per minute against `admin` until one works. Or a "reset password" link whose token is a small
sequential number an attacker can guess.

**Impact.** Account takeover — and because people reuse passwords, one weak login often unlocks many
accounts. Admin takeover can mean full compromise of the application.

**Basic fix.** **Secure session and credential management**: enforce strong password policies, check
credentials against known-breached lists, add **MFA**, **rate-limit and lock out** repeated failures,
generate long random session tokens, expire and rotate them (especially on login/logout), and mark
session cookies `HttpOnly` + `Secure` + `SameSite`.

### Security misconfiguration · OWASP A05

**What it is.** The application and its stack are insecure not because of a coding bug but because of
how they are *set up*: default admin credentials left in place, directory listing enabled, debug mode on
in production, verbose error messages that leak stack traces and queries, unnecessary services exposed,
sample/admin pages reachable, and missing security headers.

**Simple example.** Causing an error returns a full stack trace that reveals the framework version, the
file paths and the exact SQL query — a free map for the attacker. Or an admin panel sitting at
`/admin` with the vendor's default `admin/admin` still working.

**Impact.** Ranges from handing attackers reconnaissance (versions, paths, internal logic) to outright
takeover via a default credential or an exposed management interface.

**Basic fix.** **Secure configuration** and hardening: remove defaults and sample content, disable debug
and directory listing in production, return generic error pages (log the detail server-side only),
apply a repeatable hardened baseline to every environment, and add security headers
(`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, a sensible
`Referrer-Policy`). Keep components patched (that overlaps with A06).

### Server-side request forgery (SSRF) · OWASP A10

**What it is.** The application fetches a URL that the user can influence (e.g. "import an image from a
URL," a webhook, a PDF generator). An attacker supplies a URL pointing at **internal** systems the
attacker cannot reach directly, and the *server* makes the request on their behalf — from inside the
trusted network.

**Simple example.** A "fetch avatar from URL" feature is given:

```
http://169.254.169.254/latest/meta-data/
```

the cloud metadata endpoint. The server dutifully fetches it and may hand back **cloud credentials**, or
the attacker points it at `http://localhost:8080/admin` to reach services bound only to the internal
network. (Introductory only — depth is in WEB-200/WEB-300 and module 22, offensive cloud.)

**Impact.** Access to internal-only services, cloud metadata and credentials, internal port scanning,
and sometimes a pivot deeper into the network — all laundered through the trusted server.

**Basic fix.** **Validate and restrict outbound requests**: allow-list the exact hosts/schemes the
feature needs, block requests to private/link-local/loopback ranges and the cloud metadata IP, resolve
and re-check the address to defeat DNS tricks, and never reflect the raw fetched response back to the
user.

### Cross-site request forgery (CSRF) · (under A01 in 2021)

**What it is.** CSRF abuses the fact that browsers automatically attach your cookies to requests. A
malicious page you visit silently triggers a *state-changing* request to a site you are already logged
into; the site sees your valid session cookie and performs the action **as you**. Recall from the SOP
section: the browser *sends* the request even though it would not let the attacker *read* the reply —
and for an action like "transfer money," the attacker does not need to read anything.

**Simple example.** While you are logged into your bank, you visit a page that contains:

```html
<img src="https://bank.example/transfer?to=attacker&amount=1000">
```

Your browser loads the "image," sending your bank cookies with it, and the transfer goes through — if
the bank accepts a `GET` for transfers and has no CSRF defence.

**Impact.** Any state-changing action the victim can perform — transfers, password/email changes,
purchases — done without their knowledge. No data is stolen directly; the attacker *acts as* the victim.

**Basic fix.** **Anti-CSRF tokens** (a secret, per-session value the attacker's page cannot know) on
state-changing requests, plus the **`SameSite` cookie attribute** (now the default in modern browsers),
and never using `GET` for actions that change state.

### Sensitive data exposure / cryptographic failures · OWASP A02

**What it is.** Sensitive data — passwords, payment details, personal information, tokens — is not
adequately protected: sent over plain HTTP, stored in plaintext or with weak/obsolete algorithms,
passwords stored unsalted or with fast hashes, secrets committed into source code, or data leaked
through URLs, logs and error messages.

**Simple example.** A login form that posts credentials over `http://` (no TLS), so anyone on the same
Wi-Fi can read them; or a user table storing passwords as plain text, so one database leak exposes every
customer's password directly. (This connects to module 15, Cryptography Fundamentals.)

**Impact.** Mass credential and PII disclosure, regulatory and legal exposure (GDPR, PCI-DSS), and —
because of password reuse — compromise well beyond the breached site.

**Basic fix.** Encrypt data **in transit** (HTTPS/TLS everywhere, with HSTS) and **at rest**; hash
passwords with a slow, salted algorithm (**bcrypt, scrypt, Argon2** — never plain MD5/SHA-1); classify
data and only collect/keep what you need; keep secrets out of code (use a secrets manager); and make
sure sensitive values never land in URLs or logs.

---

## Tools reference

For this awareness-level module the tools are deliberately light — a browser and one command-line HTTP
client are enough to *see* every concept above. The heavy web-testing tooling (Burp Suite, ZAP,
sqlmap) belongs to WEB-200+ and is named here only so you recognise it.

| Tool | What it does | One-line example |
|------|--------------|------------------|
| **Browser DevTools** (F12) | Inspect requests/responses, headers, cookies, storage; edit and resend | Network tab → click a request → *Copy as cURL* |
| **`curl`** | Send and inspect raw HTTP requests from the shell | `curl -i http://127.0.0.1:3000/rest/products/search?q=apple` |
| **`curl -I`** | Show just the response headers (check for missing security headers) | `curl -I http://127.0.0.1:3000/` |
| **View-source / Elements** | Read the HTML the server actually sent and the rendered DOM | right-click → *View Page Source* |
| **Burp Suite / OWASP ZAP** *(awareness only)* | Intercepting proxies that pause, edit and replay requests | *not used in this lab — see WEB-200* |
| **sqlmap** *(awareness only)* | Automates SQL-injection discovery and exploitation | *not used in this lab — see WEB-200* |

Two flags to know for `curl` in this lab: **`-i`** includes the response headers in the output, and
**`-H`** adds a request header (e.g. `-H "Authorization: Bearer <token>"`).

---

## Common pitfalls

- **Confusing authentication with authorization.** Authentication is *who you are*; authorization is
  *what you may do*. IDOR and most broken-access-control bugs happen when the second check is missing
  even though the first works fine.
- **Thinking an alert box is the attack.** `alert('xss')` is just a harmless *proof* that script runs.
  The danger is what a real attacker does instead — steal the session, act as the victim. Pop the alert
  to confirm the flaw, then explain the real impact.
- **"Hard to guess" treated as "secure."** Hiding a page behind an obscure URL, or using a random-looking
  id, is not access control. If there is no server-side ownership check, it is still IDOR.
- **Client-side validation treated as a defence.** JavaScript checks in the browser are for user
  experience; an attacker bypasses them trivially with `curl`. **All** security validation must happen
  on the server.
- **Blocklists instead of allow-lists.** Trying to strip "bad" characters or keywords almost always
  misses an encoding or a variant. Prefer parameterized queries and context-aware output encoding over
  trying to filter dangerous input.
- **Assuming HTTPS fixes everything.** TLS protects data *in transit*. It does nothing against SQLi,
  XSS, IDOR or a database that stores passwords in plaintext.
- **Testing the wrong thing.** Only ever run these techniques against your own local lab or an
  explicitly authorized target. Curiosity against a live site is still an offence.

---

## Detection and mitigation

The heart of this module: every attack class maps to a **primary defence**. Memorise this table — it is
the defender's cheat sheet, and it answers "so what do we actually do about it?"

| Attack class | OWASP 2021 | Primary defence | Why it works |
|--------------|-----------|-----------------|--------------|
| SQL / command injection | A03 | **Parameterized queries / prepared statements** | Keeps user data separate from query structure, so input can never become code |
| Cross-site scripting (XSS) | A03 | **Context-aware output encoding + Content Security Policy** | Encoding makes input display as text, never execute; CSP limits what scripts can run if encoding fails |
| Broken access control / IDOR | A01 | **Server-side authorization check on every request** | The server, not the client, decides whether *this user* may touch *this object*; deny by default |
| Authentication failures | A07 | **Secure session management + MFA + rate limiting/lockout** | Strong, expiring, random tokens and throttling defeat guessing, theft and reuse |
| Security misconfiguration | A05 | **Hardened, repeatable secure configuration** | Removes defaults, debug output and exposed interfaces that attackers rely on |
| SSRF | A10 | **Allow-list + block internal/metadata ranges on server-side fetches** | The server only reaches destinations it is explicitly meant to |
| CSRF | A01 (2021) | **Anti-CSRF tokens + `SameSite` cookies** | A secret the attacker's page cannot supply must accompany every state-changing request |
| Sensitive data exposure | A02 | **Encrypt in transit and at rest; strong salted password hashing** | Data stays unreadable even if intercepted or the store is breached |

**Detection**, at awareness level, rests on three layers:

- **Logging and monitoring (A09).** You cannot respond to what you never recorded. Log authentication
  events, access-control denials, input-validation failures and server errors — then alert on patterns
  (a burst of `401`/`403`, a spike of `500`s after odd input, many failed logins). A WAF and IDS can
  flag classic injection/XSS signatures, but they are a safety net, not a substitute for secure code.
- **Secure development lifecycle.** The cheapest place to kill these bugs is before shipping: code review,
  dependency scanning for known-vulnerable components (A06), SAST/DAST in CI, and threat modelling to
  catch insecure *design* (A04) rather than only implementation bugs. SEC-100 modules 35–36 and the
  WEB-series build this out.
- **Defence in depth.** No single control is perfect, so layer them: encode output *and* set a CSP; use
  parameterized queries *and* a least-privilege DB account; check authorization *and* use unguessable
  ids. When one layer fails, the next still stands.

For **detection in practice** — turning these web-attack signatures into alerts a SOC acts on — see the
defensive block, modules 23–25.

## Key takeaways

- A web attack is, at bottom, **a request crafted to make the server do something it should not**.
  Understanding the HTTP request/response cycle, methods, status codes, cookies/sessions and the
  same-origin policy is the foundation for understanding all of them.
- The **OWASP Top 10 (2021)** is your core vocabulary. Remember the renames: **XSS lives in A03
  Injection**, **Sensitive Data Exposure is now A02 Cryptographic Failures**, and **CSRF is folded into
  A01 Broken Access Control**.
- For every attack class, reason in four parts — **what it is, a simple example, the impact, the fix** —
  and you can analyse any web finding you meet.
- The biggest single theme is **trust boundaries**: never trust input (injection, XSS), never trust the
  client to enforce permissions (broken access control, CSRF), and never trust that a URL the user
  controls is safe to fetch (SSRF).
- Each class has a **primary defence**: parameterized queries, output encoding + CSP, server-side
  authorization, secure session management + MFA, secure configuration, SSRF allow-listing, CSRF tokens
  + `SameSite`, and encryption with strong password hashing. Layer them — defence in depth.
- This is **awareness-level**. You now recognise the landscape; **WEB-200 (OSWA)** and **WEB-300 (OSWE)**
  are where you learn to find and exploit these flaws properly, always under authorization.

## Further reading

Public references only; all are free to read.

- **OWASP Top 10 (2021)** — <https://owasp.org/Top10/> — the authoritative awareness document; read each
  category's page.
- **OWASP Web Security Testing Guide (WSTG)** — <https://owasp.org/www-project-web-security-testing-guide/>
  — the methodology behind professional web assessments.
- **OWASP Cheat Sheet Series** — <https://cheatsheetseries.owasp.org/> — concise, practical defence
  guides (SQL Injection Prevention, XSS Prevention, Access Control, Session Management, CSRF Prevention,
  SSRF Prevention). The best place to turn each "basic fix" above into real code.
- **MDN Web Docs — HTTP** — <https://developer.mozilla.org/en-US/docs/Web/HTTP> — clear reference for
  methods, status codes, headers, cookies, CORS and the same-origin policy.
- **PortSwigger Web Security Academy** — <https://portswigger.net/web-security> — free, hands-on labs
  and clear write-ups for every class in this module (the natural next step after SEC-100).
- **OWASP Juice Shop** — <https://owasp.org/www-project-juice-shop/> and its companion book *Pwning
  OWASP Juice Shop* — the deliberately vulnerable app used in this module's lab.
- **MITRE** — CWE top 25 (<https://cwe.mitre.org/top25/>) and ATT&CK technique **T1190, Exploit
  Public-Facing Application** (<https://attack.mitre.org/techniques/T1190/>).
- **RFC 9110 — HTTP Semantics** — the current specification for methods, status codes and headers.
