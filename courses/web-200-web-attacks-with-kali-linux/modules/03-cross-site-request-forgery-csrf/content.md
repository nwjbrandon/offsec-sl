# Cross-Site Request Forgery (CSRF)

Course: WEB-200 (Web Attacks with Kali Linux) · Module 03 · Level 200 (OSWA)

> Official description: *Discover how attackers trick authenticated users in web applications and
> learn how you can identify and exploit CSRF vulnerabilities.*

Module 02 taught Cross-Site Scripting: making the victim's browser run **the attacker's JavaScript**
inside a trusted origin. This module is about a quieter trick that needs no injected script at all.
In **Cross-Site Request Forgery (CSRF)** the attacker never breaks into the target site; they borrow
the victim's already-authenticated browser and make it send a **state-changing request the victim did
not intend**. The browser dutifully attaches the victim's session cookie, and the server — unable to
tell an intended click from a forged one — carries out the action.

CSRF sits at the intersection of two mechanics you already partly know. Cookies are sent
**automatically** with every request to their origin, including requests triggered by *another* site.
The Same-Origin Policy (SOP) stops the attacker from *reading* the response, but it was never designed
to stop the request from being *sent*. CSRF lives entirely in that gap: you don't need to read the
reply, you just need the side effect. Where XSS (Module 02) runs code in the origin and CORS
misconfiguration (Module 04) is about *reading* cross-origin data, CSRF is about *writing* it blind.

This module is defensively framed. You will learn to find CSRF-vulnerable actions, build working
proof-of-concept (PoC) pages that forge GET and POST requests, and reason about the token and
SameSite-cookie defenses that stop them — because knowing exactly when a defense holds and when it is
bypassable is what lets you both exploit the weak case and fix the broken one.

## Learning objectives

By the end of this module you should be able to:

1. **Explain the CSRF mechanism**: automatic credential attachment, the SOP read/write asymmetry, and
   why a server that trusts the session cookie alone cannot distinguish an intended from a forged
   request.
2. **Discover CSRF-vulnerable actions**: enumerate state-changing requests, identify those lacking an
   unpredictable anti-CSRF token, and read the session cookie's `SameSite` attribute to judge whether
   the browser will even deliver the forged request.
3. **Build working PoCs** for both GET-based (auto-loading `<img>`, top-level navigation) and
   POST-based (auto-submitting HTML form) CSRF, hosted on a separate origin.
4. **Apply token-bypass methodology**: recognise and exploit missing, static, predictable, or
   not-session-bound tokens, and tokens that protect one endpoint but not another.
5. **Relate CSRF to XSS and CORS**: explain why a single XSS defeats any CSRF defense, and why a
   permissive CORS policy is a *different* (read-oriented) bug.
6. **Recommend and verify defenses**: synchroniser/double-submit tokens, `SameSite` cookies,
   Origin/Referer validation, and re-authentication for sensitive actions, and state the log
   signatures a defender would watch for.

## Background

### The request the victim never made

Think about what a browser does when it is sitting on `evil.local` and encounters this tag:

```html
<img src="http://bank.example/account/transfer?to=mallory&amount=500">
```

The browser has no idea the image is really a money transfer. It issues a `GET` to `bank.example`,
and — this is the whole point — it **attaches every cookie scoped to `bank.example`**, including the
victim's logged-in session cookie, because that is simply how cookies work. If the server treats
"valid session cookie" as "the user meant to do this", the transfer happens. The attacker never saw
the response, never needed to; the *side effect* is the exploit.

```
  attacker page (evil.local)            victim's browser                 bank.example
        |                                     |                               |
        | <img src=.../transfer?...> -------> |                               |
        |                                     | GET /transfer?to=mallory...   |
        |                                     | Cookie: session=<victim's> -->|
        |                                     |                               | "valid session -> do it"
        |                                     | <------ 302 (response ignored)|  money moved
```

The two preconditions for CSRF are therefore:

1. The action is driven by **ambient authority** the browser attaches automatically — a session
   cookie (the usual case), HTTP Basic auth, or a client certificate. If the app instead requires a
   value the attacker's page cannot read or guess (an `Authorization: Bearer` header the JS must set,
   or a per-request token), there is nothing to ride.
2. The request is **predictable**. The attacker must be able to construct it in full — URL, method,
   and body — from outside. If any field is an unguessable secret, the forgery falls apart.

### The Same-Origin Policy only blocks reads

A persistent point of confusion: "doesn't the Same-Origin Policy stop cross-site requests?" No. SOP
stops `evil.local`'s JavaScript from **reading the response** of a request to `bank.example`. It does
**not** stop the request from being **sent**, and it does not stop the cookies from being attached.
Form submissions, `<img>`, `<script>`, `<link>`, top-level navigations — all of these fire
cross-origin by design; the web would not work otherwise. CSRF needs only the *sending* and the
*side effect*, so SOP is no defense against it. (Module 04's CORS is about selectively relaxing the
*read* restriction — a different axis entirely; see below.)

### SameSite: the browser-side brake

The single biggest change to CSRF in the last several years is the `SameSite` cookie attribute, now
defaulted to `Lax` by major browsers. `SameSite` tells the browser **when to attach a cookie to a
cross-site request**:

| `SameSite` value | Cross-site request behaviour |
|------------------|------------------------------|
| `None`  | Cookie sent on **all** cross-site requests (must also be `Secure`). The classic CSRF-vulnerable posture. |
| `Lax` (modern default) | Cookie sent only on **top-level GET navigations** (clicking a link, `window.location`). **Not** sent on cross-site `POST`, nor on sub-resource GETs (`<img>`, `fetch`, `<iframe>`). |
| `Strict` | Cookie sent on **no** cross-site request at all, not even following a link. |

Read that table carefully, because it dictates which PoC works:

- A cross-site **auto-submitting POST form** needs the cookie on a cross-site POST → only works when
  the cookie is `SameSite=None`. Under the `Lax` default it is **already blocked** by the browser.
- A cross-site **`<img>` GET** is a sub-resource → needs `SameSite=None`; `Lax` blocks it.
- A cross-site **top-level GET navigation** (a link the victim clicks, or an auto-redirect) → is sent
  under `Lax`, blocked only under `Strict`.

So "is this action CSRF-able?" is now two questions: *does the server lack a token?* **and** *will the
browser even deliver the credential?* A lab subtlety worth internalising: **`SameSite` is about the
registrable site, not the origin.** `127.0.0.1:8080` and `127.0.0.1:9000` are the same site (ports and
schemes don't count); `bank.local` and `evil.local` are different sites. To test CSRF realistically you
need a genuinely different site for the attacker page — which is exactly how the lab is wired.

### Token-based defense, and how it is meant to work

The server-side defense is the **anti-CSRF token** (a.k.a. CSRF token, synchroniser token). The app
embeds an **unpredictable, per-session (ideally per-request) secret** in every state-changing form:

```html
<input type="hidden" name="csrf_token" value="e9c1...random...b7">
```

On submission the server checks the token against the one it stored for that session. The attacker's
page cannot read the victim's token (SOP blocks the read) and cannot guess it (it's random), so it
cannot populate the field — the forgery fails validation. A correct token therefore satisfies the
"request must be predictable" precondition by making one field *un*predictable. The whole of CSRF
exploitation at this level is really **testing whether that token is actually doing its job.**

### Impact

CSRF inherits the privileges of the victim. Against a normal user it changes the e-mail or password
(account takeover — change e-mail, then trigger a password reset to the attacker's address),
transfers funds, posts content, or changes privacy settings. Against an **administrator** it can
create new admin accounts, change site configuration, or add a persistent backdoor — a single
tricked click by an admin can compromise the whole application. Because the action is performed *by
the legitimate user*, server logs attribute it to them, which both raises impact and complicates
incident response.

## Technique walkthroughs

The lab target is **ACME Bank**, a small app with a DVWA-style `low | medium | high` security level.
Each walkthrough names what to do, why it works, the request, and the expected result.

### 1. Enumerate state-changing requests

**What.** Map every action that changes server state: anything that updates a profile, password,
e-mail, funds, roles, or settings. Walk the app with Burp Suite's proxy on and catalogue the requests
in HTTP history. These — not read-only pages — are the CSRF candidates.

**Why.** CSRF only matters where there is a side effect to forge. GET requests that *change* state
are doubly interesting: they are the easiest to forge (`<img>`) and are a design smell in their own
right.

**How.** With Burp proxying the browser, perform each action once and note method, URL, parameters:

```
POST /account/email        email=...                          (changes profile e-mail)
GET  /account/transfer     ?to=...&amount=...                 (moves money -- state change over GET!)
```

**Expected output.** A short inventory of state-changing endpoints, each with its method and the exact
parameters needed to reproduce it from scratch.

### 2. Check each action for an anti-CSRF token and read SameSite

**What.** For every candidate, ask: is there an unpredictable token in the request? And what is the
session cookie's `SameSite`?

**Why.** No token + a credential the browser will attach cross-site = CSRF. A token's mere *presence*
is not safety (see technique 5); its *absence* is a near-certain finding.

**How.** Inspect the request body/query for a token-looking field. Read the `Set-Cookie` header from
login:

```bash
curl -s -i -c jar -d 'username=victim&password=hunter2' http://127.0.0.1:8080/login | grep -i set-cookie
# Set-Cookie: sid=...; Secure; HttpOnly; Path=/; SameSite=None   <- None => cross-site cookie WILL be sent
```

**Expected output.** A per-endpoint verdict: *"`/account/email` has no token and the cookie is
`SameSite=None` → forgeable from another site."*

### 3. Prove the server-side flaw with a forged request (isolate the bug from the browser)

**What.** Before touching a browser, prove the *server* accepts a request it should not, by replaying
it with the victim's cookie but none of the app's own pages involved.

**Why.** This cleanly separates the two layers: *server-side* (no token check) vs *browser-side*
(`SameSite`). `curl` lets you demonstrate the server flaw deterministically, regardless of browser
cookie policy.

**How.**

```bash
# 1) obtain a victim session
curl -s -c jar -d 'username=victim&password=hunter2' http://127.0.0.1:8080/login
# 2) forge the state change -- note: no token supplied, request built entirely from outside
curl -s -b jar -d 'email=attacker@evil.local' http://127.0.0.1:8080/account/email
# 3) confirm the side effect
curl -s -b jar http://127.0.0.1:8080/account | grep -i e-mail
```

**Expected output.** The account e-mail is now `attacker@evil.local`: the server performed a
state change with no proof of intent. The vulnerability is confirmed at the server layer.

### 4. Build a POST-based PoC (auto-submitting form)

**What.** Host an HTML page on a *different site* that auto-submits a hidden form to the target.

**Why.** Browsers submit forms cross-origin freely. If the cookie is `SameSite=None`, the victim's
session rides along and the POST succeeds with no interaction beyond loading the page.

**How.** Serve this from the attacker origin (`http://evil.local:9000`):

```html
<!doctype html><html><body>
  <form id="f" action="http://127.0.0.1:8080/account/email" method="POST">
    <input type="hidden" name="email" value="attacker@evil.local">
  </form>
  <script>document.getElementById('f').submit();</script>
</body></html>
```

**Expected output.** Load it while logged into the bank in the same browser: the e-mail changes and the
bank's `/account` page reveals the e-mail-CSRF flag. (If the cookie were the `Lax` default, this POST
would be silently dropped by the browser — the defense working.)

### 5. Build a GET-based PoC (`<img>` / navigation)

**What.** Forge a GET state change with a tag the browser auto-fetches.

**Why.** A state-changing GET is the easiest possible CSRF: no form, no script even — just a URL the
browser loads automatically.

**How.**

```html
<!-- fires on page load; the "image" is really a money transfer -->
<img src="http://127.0.0.1:8080/account/transfer?to=mallory&amount=500" style="display:none">
```

**Expected output.** Balance drops by 500, `mallory` appears as a payee, and the transfer-CSRF flag
appears. (A sub-resource GET like `<img>` needs `SameSite=None`; under `Lax` you would instead need a
*top-level navigation* — a link the victim clicks or a `window.location` redirect.)

### 6. Token-bypass methodology

**What.** When a token *is* present, test whether it actually prevents forgery. Walk this checklist:

| Weakness | Test | Why it's bypassable |
|----------|------|---------------------|
| **Token not validated** | Submit with the token field removed or blanked | Server never checks it |
| **Static / global token** | Compare the token across sessions and over time | A fixed value can be hard-coded into the PoC |
| **Predictable token** | Is it `md5(username)`, a counter, a timestamp? | Attacker reproduces it from known inputs |
| **Not session-bound** | Use a token from the *attacker's own* session in the *victim's* request | Any valid token is accepted, so the attacker mints their own |
| **Token on one endpoint only** | Does the GET action / a sibling endpoint skip the check? | Devs protect the form they tested, forget the rest |
| **Token in a predictable place** | Is it also accepted from a cookie, or echoed in the page readable via XSS? | Defeats the "attacker can't read it" assumption |

**Why.** A token is only a defense if it is unpredictable, validated, and bound to the victim's
session. The medium level of the lab fails two of these: its e-mail token is `md5("salt:" + username)`
(predictable, not session-bound), and its **GET transfer endpoint has no token at all.**

**How.** Reproduce a predictable token and embed it, or simply target the unprotected endpoint:

```bash
TOKEN=$(python3 -c "import hashlib;print(hashlib.md5(b'acme-static-salt:victim').hexdigest())")
curl -s -b jar --data-urlencode "email=attacker@evil.local" --data-urlencode "user_token=$TOKEN" \
     http://127.0.0.1:8080/account/email          # medium e-mail form bypassed
curl -s -b jar "http://127.0.0.1:8080/account/transfer?to=mallory&amount=500"   # GET endpoint: no token needed
```

**Expected output.** Both state changes succeed at the medium level: a present-but-weak token is no
better than no token.

### 7. CSRF, XSS and CORS — how they relate

**What.** Place CSRF correctly next to its neighbours.

- **XSS beats every CSRF defense.** If you have XSS in the target origin (Module 02), your script runs
  *inside* `bank.example`: it can read the anti-CSRF token out of the DOM and submit a same-origin
  request that passes every check, including `SameSite=Strict`. CSRF tokens do not mitigate XSS, and
  XSS makes CSRF defenses irrelevant. This is why "we have CSRF tokens" is never an answer to an XSS
  finding.
- **CORS is the read-side mirror, not a CSRF fix.** A permissive CORS policy (Module 04) lets the
  attacker's JS *read* a cross-origin response — it does not make writes any easier, and a
  **correct** CORS config does **not** stop CSRF (the forged request is a simple form/img request that
  needs no CORS preflight and whose response the attacker never reads). Do not conflate them: CSRF =
  forged write you can't read; CORS bug = cross-origin read you shouldn't be allowed.

**Why.** Interviewers, reports and real triage all turn on these distinctions. A finding mislabelled
"CORS" when it is CSRF (or vice versa) gets the wrong fix.

## Tools reference

| Tool | Role in CSRF work | One-liner |
|------|-------------------|-----------|
| **Burp Suite** (Community) | Catalogue state-changing requests; "Engagement tools → Generate CSRF PoC" builds an auto-submit form from any request | Proxy browser → Proxy → HTTP history → right-click request |
| **Browser DevTools** | Read `Set-Cookie`/`SameSite`, watch whether the cookie is attached cross-site, inspect the network request | F12 → Application → Cookies; Network → request → Cookies |
| **`curl`** | Deterministically prove the *server* accepts a forged request, independent of browser cookie policy | `curl -b jar -d 'email=x' http://.../account/email` |
| **`python3 -m http.server`** | Host the attacker PoC page on a second origin | `python3 -m http.server 9000 --bind 127.0.0.1` |
| **`ffuf` / `gobuster`** | Discover additional state-changing endpoints you can then test for tokens | `ffuf -u http://TARGET/FUZZ -w wordlist` |

## Common pitfalls

- **Assuming SOP blocks the request.** It blocks the *read*, not the *send*. The forged request still
  happens and still carries cookies.
- **Testing two ports on one host and calling it cross-site.** `SameSite` keys on the registrable
  *site*; `127.0.0.1:8080` vs `127.0.0.1:9000` is same-site. Use a genuinely different site
  (`evil.local`) or your `SameSite=Lax`/`Strict` tests will silently pass for the wrong reason.
- **Declaring victory because a token exists.** A static, predictable, or not-session-bound token is
  no defense. Always test the token, don't just note its presence.
- **Forgetting the modern `Lax` default.** A cross-site auto-POST that "doesn't work" may be the
  browser dropping the cookie, not the server rejecting the request. Confirm with `curl` which layer
  stopped you.
- **Protecting the form but not the GET.** State-changing GET endpoints are a frequent miss; check
  every endpoint, not just the one with the obvious form.
- **Confusing CSRF with CORS.** A correct CORS policy does not stop CSRF; a CSRF token does not stop a
  CORS data leak. Different bugs, different fixes.
- **Needing to see the response.** You don't. CSRF is fire-and-forget; absence of a readable response
  is normal and does not mean the attack failed — confirm via the state change.

## Detection and mitigation

CSRF is almost entirely preventable with well-understood controls. Defence in depth means not relying
on any single one.

### Primary defenses

- **Anti-CSRF tokens (synchroniser pattern).** Embed a cryptographically random, **per-session**
  (ideally per-request) token in every state-changing form and verify it server-side with a
  constant-time compare. The token must be **bound to the user's session** and **unpredictable** — the
  two properties the lab's medium level violates. Use your framework's built-in protection (Django
  `CsrfViewMiddleware`, Rails `protect_from_forgery`, Spring Security CSRF, ASP.NET
  `AntiForgeryToken`) rather than rolling your own. For token-less APIs, the **double-submit cookie**
  pattern (send the token both as a cookie and as a header/field and require they match) works without
  server-side session storage.
- **`SameSite` cookies.** Set session cookies to `SameSite=Lax` at minimum (now the browser default),
  and `SameSite=Strict` for the most sensitive sessions where you can tolerate the UX cost (a cookie
  not sent when the user follows an external link). `Lax` alone neutralises the entire class of
  cross-site POST and sub-resource CSRF; it does **not** stop top-level-navigation GET CSRF, which is
  why state-changing GETs plus tokens still matter. Pair with `Secure` and `HttpOnly`.
- **Use safe HTTP methods correctly.** State changes must never be driven by GET (or any "safe,
  idempotent" method). Reserve GET for reads; require POST/PUT/PATCH/DELETE for writes so `SameSite=Lax`
  and the token both have something to protect. The lab's GET transfer endpoint is the anti-pattern.

### Supporting defenses

- **Origin / Referer validation.** For state-changing requests, verify the `Origin` header (fall back
  to `Referer`) matches an allow-list of your own origins; reject cross-origin writes. This is a cheap,
  effective second layer — the lab's high level uses it — but should supplement, not replace, tokens
  (some privacy configurations strip `Referer`, and `Origin` is absent on some older requests).
- **Re-authentication / step-up for sensitive actions.** Require the current password, or a second
  factor, to change e-mail/password, transfer funds, or alter security settings. A forged request
  cannot supply a secret the attacker doesn't know, so this stops even a token-bypass or an XSS-driven
  same-origin forgery from silently taking over the account.
- **Short, scoped sessions.** Shorter session lifetimes and re-prompting reduce the window in which a
  victim is "logged in and vulnerable."

### Log signatures a defender watches for

CSRF is performed by the victim's own browser, so the authenticated user ID in the logs is genuine —
you detect the *pattern around* the request, not a strange account:

- State-changing requests whose `Referer`/`Origin` is **external** or **absent** when your own app
  always sends one. A spike of writes with foreign/empty `Origin` is the clearest signal.
- A burst of identical state changes across many users in a short window (a PoC making the rounds),
  often with the same target value (e.g. the same attacker e-mail or payee).
- Sensitive actions (e-mail/password change, fund transfer) arriving with **no preceding read** of the
  corresponding form page in the same session — the browser went straight to the write.
- Requests to **state-changing GET endpoints** from `<img>`/sub-resource fetches (seen as a GET with an
  `Accept: image/*` or an off-site `Referer`).
- At the WAF: 403s from your Origin/Referer rule clustering around one source or one campaign.

Wire these into your SIEM as detections, and alert on `SameSite`/token controls being *removed* in a
config diff — a regression that silently reopens the class.

## Key takeaways

- CSRF makes the victim's authenticated browser send a **state-changing request they didn't intend**;
  the server can't tell it from a real one because it trusts the auto-attached session cookie.
- The Same-Origin Policy blocks **reading** cross-origin responses, not **sending** cross-origin
  requests. CSRF needs only the side effect, so SOP is no defense.
- Discovery = *(no unpredictable token on a state-changing action)* **and** *(a credential the browser
  will attach cross-site)*. Read the `SameSite` attribute; it decides whether a POST/`<img>` PoC can
  even fire.
- PoCs: auto-submitting form for POST, `<img>`/top-level navigation for GET. Prove the server-side flaw
  with `curl` to separate it from browser `SameSite` behaviour.
- A token is a defense only if it is **unpredictable, validated, and session-bound** — and present on
  **every** state-changing endpoint, GET included. Test the token; never assume.
- **XSS defeats all CSRF defenses** (it reads the token in-origin); **CORS is a read-side bug**, not a
  CSRF fix. Keep the three straight.
- Fix with session-bound anti-CSRF tokens + `SameSite` cookies + no state-changing GETs, backed by
  Origin/Referer checks and re-authentication for sensitive actions.

## Further reading

- OWASP, *Cross-Site Request Forgery Prevention Cheat Sheet*.
  <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html>
- OWASP, *CSRF* (attack reference). <https://owasp.org/www-community/attacks/csrf>
- OWASP Web Security Testing Guide — *Testing for CSRF* (WSTG-SESS-05).
  <https://owasp.org/www-project-web-security-testing-guide/>
- MDN, *SameSite cookies*. <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite>
- MDN, *Same-origin policy*. <https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy>
- RFC 6265bis — *Cookies: HTTP State Management Mechanism* (defines `SameSite`).
  <https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis>
- PortSwigger Web Security Academy — *CSRF* and *SameSite cookies* labs and notes.
  <https://portswigger.net/web-security/csrf>
- MITRE CWE-352: *Cross-Site Request Forgery (CSRF)*. <https://cwe.mitre.org/data/definitions/352.html>
- MITRE ATT&CK — this maps most closely to *Forge Web Credentials / Use Alternate Authentication
  Material* abuse of valid sessions; see <https://attack.mitre.org/>.
