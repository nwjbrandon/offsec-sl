# Introduction to Web Applications

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 05 · Level 200 (OSCP)

> Official description: *Learn how web applications function, what their underlying technologies are,
> and the architectural weaknesses that create common web security attack vectors.*

Modules 03 and 04 taught you to find hosts, enumerate services and triage known vulnerabilities. On a
modern engagement an enormous share of those services speak HTTP, and the OSCP exam is no different:
web applications are frequently the first foothold. Before you can attack a web app — the injection,
session and client-side flaws of Modules 06–08 — you have to be able to *read* it: know exactly what
leaves your machine in a request, what comes back, where state lives, and what the stack is built
from. This module is the map-making phase for everything web.

The discipline here is **observe before you touch**. You will spend most of your time watching
traffic through a proxy, reading responses byte for byte, and building a picture of the application's
routes, technologies and trust boundaries. We assume the prerequisites — TCP/IP, a shell, a little
scripting — and focus on *technique and method*: how the protocol actually works, how to drive an
intercepting proxy, and how to enumerate an application's surface area completely before you throw a
single payload at it. The one sentence to keep: **a web attack is only as good as your model of the
app, and that model is built from requests and responses, not guesses.**

## Learning objectives

By the end of this module you should be able to:

1. Describe the **HTTP/HTTPS request-response model** precisely — methods, status-code classes,
   request and response headers, and the start line — and construct and read a raw HTTP exchange by
   hand.
2. Explain how web applications keep **state** across stateless HTTP using **cookies and sessions**,
   and identify the security-relevant cookie attributes (`HttpOnly`, `Secure`, `SameSite`, `Path`).
3. Diagram a typical **web application architecture** (client → proxy/CDN/WAF → web server → app
   server → database/APIs) and locate the trust boundaries an attacker probes.
4. Use the **browser developer tools** and an **intercepting proxy** (Burp Suite Community or OWASP
   ZAP) to capture, inspect, **modify and replay** requests, and map an application's routes.
5. Perform **content and directory enumeration** with `gobuster`, `feroxbuster` and `ffuf`, reading
   status codes and response sizes to separate real endpoints from noise.
6. **Fingerprint a web technology stack** with `whatweb` / Wappalyzer and response headers, and turn
   the result into a prioritised list of what to attack next — plus describe how defenders detect and
   limit all of the above.

## Background

### HTTP is a stateless request-response protocol

The web runs on **HTTP** (Hypertext Transfer Protocol). A client sends a **request**; a server sends
back one **response**; the connection carries no memory of what came before. Every request is
self-contained — which is why applications must *add* state on top (cookies, below).

A raw HTTP/1.1 request has three parts: a **request line** (method, path, version), zero or more
**headers**, a blank line, then an optional **body**:

```
POST /login.php HTTP/1.1            <- request line: METHOD  PATH  VERSION
Host: portal.acme.lab               <- headers (one per line, "Name: value")
User-Agent: curl/8.5.0
Content-Type: application/x-www-form-urlencoded
Content-Length: 29
Cookie: session=dXNlcj1ndWVzdA==
                                    <- blank line separates headers from body
username=admin&password=hunter2     <- body (here, a form submission)
```

The response mirrors that shape: a **status line** (version, status code, reason), headers, a blank
line, then the body (HTML, JSON, an image, …):

```
HTTP/1.1 302 Found
Server: Apache/2.4.62 (Debian)
X-Powered-By: PHP/8.2.26
Set-Cookie: session=dXNlcj1hZG1pbg==; Path=/; HttpOnly
Location: /dashboard.php
Content-Length: 0
```

**HTTPS** is exactly this HTTP exchange wrapped in TLS. The method, path, headers and body are
identical; TLS just encrypts them in transit so a network observer sees only ciphertext. An
intercepting proxy decrypts the traffic *at your own machine* (it presents its own CA certificate
that you trust), so from your seat an HTTPS request reads the same as an HTTP one. Nothing in this
module changes between `http://` and `https://` except that you must trust the proxy's CA first.

### Methods and status codes — the two vocabularies you must know cold

**Methods** state the intent of a request:

| Method | Intent | Note for testing |
|--------|--------|------------------|
| `GET` | Retrieve a resource; parameters go in the URL query string | Cached, logged, bookmarkable — never put secrets here |
| `POST` | Submit data in the body (forms, JSON) | The workhorse for logins, actions, uploads |
| `PUT` / `DELETE` | Create/replace / remove a resource | Common in REST APIs; sometimes left enabled by mistake |
| `HEAD` | Like `GET` but headers only, no body | Fast way to check existence and headers |
| `OPTIONS` | Ask which methods a resource allows | Reveals the method set and CORS policy |
| `PATCH` | Partial update | REST APIs |
| `TRACE` | Echo the request back | Should be disabled; its presence is itself a finding |

**Status codes** classify the response. Memorise the *classes*, then the common members:

| Class | Meaning | Key members |
|-------|---------|-------------|
| `1xx` | Informational | `101 Switching Protocols` (WebSockets) |
| `2xx` | Success | `200 OK`, `201 Created`, `204 No Content` |
| `3xx` | Redirect | `301`/`302` (moved), `304 Not Modified` |
| `4xx` | Client error | `400`, `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `405 Method Not Allowed` |
| `5xx` | Server error | `500 Internal Server Error`, `502`, `503` |

The codes are an *oracle* during enumeration. In content discovery, `200` vs `301` vs `403` vs `404`
tells you a path exists, redirects, is forbidden-but-present, or is absent — and `403` on a directory
you did not know existed is often more interesting than `200`. A `500` after you tamper with a
parameter means you reached code that did not expect your input: a lead, not a dead end.

### Headers and cookies — where the interesting metadata lives

**Request headers** you will manipulate constantly: `Host` (which virtual host you want), `Cookie`
(your session), `User-Agent` (your client identity — trivially changed), `Referer`, `Authorization`
(Basic/Bearer credentials), `Content-Type` (how the server should parse your body), and
`X-Forwarded-For` (which naive apps trust for access control).

**Response headers** leak the stack and define the security posture: `Server` and `X-Powered-By`
(software and version — a fingerprint), `Set-Cookie` (issues state), `Location` (redirect target),
and the defensive set — `Content-Security-Policy`, `Strict-Transport-Security`,
`X-Frame-Options`, `X-Content-Type-Options`. **Missing** defensive headers are themselves findings.

### State: cookies and sessions on top of a stateless protocol

Because HTTP forgets, the server issues a **cookie** with `Set-Cookie` and the browser returns it on
every subsequent request. The dominant pattern is a **session cookie**: the cookie holds only an
opaque **session ID**, and the real state (who you are logged in as, your role) sits server-side in a
session store keyed by that ID.

```
  Browser                                   Server + session store
     |  POST /login (user+pass)                      |
     | --------------------------------------------> |  validate, create session
     |  200 OK  Set-Cookie: SESSION=ab12..; HttpOnly |  store[ab12] = {user:admin, role:admin}
     | <-------------------------------------------- |
     |  GET /dashboard  Cookie: SESSION=ab12..       |
     | --------------------------------------------> |  look up store[ab12] -> admin
     |  200 OK  (admin dashboard)                    |
     | <-------------------------------------------- |
```

Security-relevant cookie attributes:

- **`HttpOnly`** — JavaScript cannot read the cookie (blunts cookie theft via XSS). Its absence is a
  finding you will exploit in Module 08.
- **`Secure`** — the cookie is only sent over HTTPS.
- **`SameSite`** (`Strict`/`Lax`/`None`) — controls whether the cookie rides along on cross-site
  requests; the front line against CSRF.
- **`Path`/`Domain`** — scope the cookie. Over-broad scope widens an attacker's reach.

The anti-pattern to look for: a cookie that encodes state **on the client** instead of a random ID —
e.g. `Cookie: user=guest; role=user` (sometimes base64-encoded to look opaque). If flipping
`role=user` to `role=admin` changes what the server does, the application trusted client-side state.
You will prove exactly this in the lab.

### Web application architecture — know the layers to know the boundaries

A request rarely hits a single process. A typical path:

```
  Client (browser / curl / your proxy)
        |
   [ CDN / reverse proxy / WAF ]        <- may cache, rate-limit, or block payloads
        |
   Web server  (Apache / nginx / IIS)   <- TLS, static files, routing; sets Server header
        |
   App server  (PHP / Node / Python / Java)   <- your code runs here; business logic & auth
        |
   Data + services  (SQL/NoSQL DB, cache, internal REST/GraphQL APIs, file store)
```

- **Client side** runs in the browser: HTML, CSS and JavaScript (often a single-page app framework
  like Angular/React/Vue). You can read and modify everything here — it is attacker-controlled. Flaws
  that fire here are **client-side** (Module 08).
- **Server side** is where trust must actually be enforced. The web server terminates TLS and serves
  static content; the app server runs the logic and talks to the database and internal APIs. Flaws
  here — injection, broken access control — are **server-side** (Modules 06–07).

The attacker's job is to map these layers and find the **trust boundaries** that are enforced in the
wrong place: validation done only in client JavaScript, a "hidden" admin route reachable directly,
a WAF that can be bypassed, an internal API exposed to the internet. Everything you enumerate in this
module is in service of drawing that map.

## Technique walkthroughs

Commands below run against the lab's local targets: `pen200-m05-webapp` (a small custom PHP/Apache
portal that carries the flags) and `pen200-m05-juice` (a pinned OWASP Juice Shop, a realistic
single-page app). From the Kali attacker you reach them by container name; from a browser + proxy on
your host you reach them on loopback (`127.0.0.1:8081` and `127.0.0.1:3000`). Output is trimmed —
match its *shape*, not exact version digits.

### 1. Read a raw HTTP exchange with curl

Before any GUI, learn to see the whole exchange on the command line. `curl -v` prints the request
(`>`) and response (`<`) headers:

```bash
curl -v http://pen200-m05-webapp/ 2>&1 | head -n 30
# >  GET / HTTP/1.1                 (your request line + headers)
# >  Host: pen200-m05-webapp
# <  HTTP/1.1 200 OK               (the status line + response headers)
# <  Server: Apache/2.4.62 (Debian)
# <  X-Powered-By: PHP/8.2.26
# <  Set-Cookie: session=...; Path=/
```

Headers only (fast, no body), and just the status code:

```bash
curl -sI http://pen200-m05-webapp/                              # HEAD-style: headers only
curl -s -o /dev/null -w '%{http_code}\n' http://pen200-m05-webapp/admin   # just the code
```

Send a `POST` body exactly as a form would, and keep the cookie jar so you carry session state:

```bash
curl -s -c jar.txt -b jar.txt \
     -d 'username=admin&password=wrong' \
     http://pen200-m05-webapp/login.php -i
```

`-c`/`-b` write and read a cookie jar, so curl behaves like a browser across requests. Reading an
exchange this way is the mental model every proxy GUI is just a nicer window onto.

### 2. The browser developer tools

Open the target in a browser (`http://127.0.0.1:8081/`) and press F12. The tabs that matter for
reconnaissance:

- **Network** — every request the page made, with method, status, type, size and timing. Click one to
  see full request/response headers and the body. This is where you discover the background API calls
  a single-page app makes (`/rest/...`, `/api/...`) that never appear in the address bar.
- **Elements/Inspector** — the live DOM. Read HTML comments, hidden form fields, and disabled
  controls the developer left in.
- **Debugger/Sources** — the client-side JavaScript. Modern SPAs ship their entire route list and API
  client in JS; reading it reveals endpoints no crawler would find.
- **Application/Storage** — cookies (with their attributes), `localStorage` and `sessionStorage`.
  Confirm `HttpOnly`/`Secure`/`SameSite` here, and look for tokens an app stuffed into storage.

Dev tools are read-mostly and client-local: nothing here touches the server beyond the requests the
page already makes. They are your fastest first look at an app's shape.

### 3. Intercept, modify and replay with an intercepting proxy

An **intercepting proxy** sits between your browser and the server: your browser is configured to send
all traffic through `127.0.0.1:8080`, and the proxy lets you pause, read, edit and replay each
request. This is the single most important web-testing skill. Use **Burp Suite Community** or **OWASP
ZAP** — both free; the workflow is identical.

Setup (one time):

1. Start Burp/ZAP. It listens on `127.0.0.1:8080` by default.
2. Point your browser's proxy at `127.0.0.1:8080` (Burp ships a pre-configured Chromium; ZAP has a
   built-in browser — easiest).
3. For HTTPS targets, install the proxy's CA certificate in the browser so it can decrypt TLS. (The
   lab's custom target is plain HTTP; Juice Shop over HTTP needs no CA.)

The core loop on a login form:

- **Proxy → Intercept on.** Submit the form in the browser. The request pauses in the proxy.
- **Read it.** You see the exact `POST /login.php`, its headers, cookies and body
  (`username=...&password=...&role=user`).
- **Modify it.** Change a value in place — flip `role=user` to `role=admin`, or edit a cookie — then
  forward it. The server receives *your* version, not the browser's.
- **Replay it.** Send the request to **Repeater** (Burp) / **Requester** (ZAP) to fire it repeatedly
  with tweaks and watch how the response changes — without re-driving the browser each time.

```
  Browser  ---- request ---->  [ PROXY : intercept / edit / replay ]  ---- modified ---->  Server
           <--- response ----                                         <--- response ------
```

This is how you prove a server trusts client-supplied state: intercept the login, change the role
field, forward it, and read whether the response changes. The proxy's **Target/Sitemap** also records
every path you have visited, giving you a live map of the application.

### 4. Content and directory enumeration

Crawling finds only linked pages. Most interesting paths — `/backup/`, `/admin/`, `/.git/`,
`/api/v1/` — are not linked anywhere, so you discover them by requesting candidates from a wordlist
and reading the status codes. Three tools do the same job; know one well.

```bash
# gobuster: fast, simple directory/file brute force
gobuster dir -u http://pen200-m05-webapp/ \
  -w /usr/share/wordlists/dirb/common.txt -t 30

# feroxbuster: recursive by default (descends into directories it finds)
feroxbuster -u http://pen200-m05-webapp/ \
  -w /usr/share/wordlists/dirb/common.txt

# ffuf: the Swiss-army knife; FUZZ marks where the word goes
ffuf -u http://pen200-m05-webapp/FUZZ \
  -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403
```

Expected (trimmed) — read the code and size, not just the name:

```
/index.php            (Status: 200) [Size: 1120]
/login.php            (Status: 200) [Size: 540]
/backup               (Status: 301) [Size: 312]   <- a directory you were never shown
/robots.txt           (Status: 200) [Size: 98]
/server-status        (Status: 403) [Size: 275]   <- present but forbidden: still a finding
```

Reading the results:

- Filter by status: `-mc` (match codes) / `-fc` (filter codes) in ffuf; a wall of `404`s is noise,
  but a consistent `403` or an unexpected `200` is signal.
- Filter by **size**: an app that returns `200` for *everything* (a catch-all/SPA) defeats status
  filtering — filter on response length instead (`-fs`) to find the pages that differ.
- Add `-x php,txt,bak` (gobuster) / extensions in your pattern (ffuf) to find files, not just
  directories: `config.bak`, `backup.zip`, `.git/HEAD`.
- Always also fetch `robots.txt` and `sitemap.xml` by hand — their `Disallow` lines are a free,
  developer-written list of paths they wanted hidden.

```bash
curl -s http://pen200-m05-webapp/robots.txt       # Disallow: lines point straight at hidden paths
```

### 5. Fingerprint the technology stack

Knowing the stack tells you which exploits and techniques to reach for (Modules 06–09). Fingerprint
from response headers, body markers and tool output.

```bash
whatweb http://pen200-m05-webapp/          # one-shot stack fingerprint
whatweb -a 3 http://pen200-m05-juice:3000/ # aggression 3: more probing, more detail
```

Expected (trimmed):

```
http://pen200-m05-webapp/ [200 OK] Apache[2.4.62], PHP[8.2.26],
  HTTPServer[Debian Linux][Apache/2.4.62 (Debian)], Cookies[session], Country[RESERVED]
http://pen200-m05-juice:3000/ [200 OK] JavaScript, Script, HTML5,
  X-Powered-By[Express], Title[OWASP Juice Shop]
```

What each source tells you:

- **`Server` / `X-Powered-By` headers** — web server and language/framework plus version. Apache +
  PHP vs nginx + Express vs IIS + ASP.NET each imply a different attack surface.
- **Cookie names** — `PHPSESSID` → PHP, `JSESSIONID` → Java, `connect.sid` → Express, `laravel_session`
  → Laravel, `csrftoken`/`sessionid` → Django.
- **Body markers** — `<meta name="generator">`, framework-specific class names, `/_next/` or
  `/wp-content/` paths, JS bundle names. A single-page app's framework (Angular/React/Vue) shows in
  the HTML shell and bundle filenames.
- **Favicon and error pages** — default favicons and stock 404 pages often identify the framework.

In the browser, the **Wappalyzer** extension does the same passively while you click around — handy
for SPAs where the stack is in the JavaScript, not the headers. Cross-check tool output against the
raw headers; fingerprinting tools guess, and a spoofed `Server` header is a cheap defence.

### 6. Put it together: map an application end to end

A complete first pass on an unfamiliar app, in order:

```bash
# 1. Fingerprint
whatweb http://pen200-m05-webapp/
# 2. Read the obvious disclosures
curl -sI http://pen200-m05-webapp/           # headers, cookies
curl -s  http://pen200-m05-webapp/robots.txt # developer-listed hidden paths
curl -s  http://pen200-m05-webapp/ | grep -iE '<!--|/api|/rest|version'   # source comments + endpoints
# 3. Brute-force the unlinked surface
gobuster dir -u http://pen200-m05-webapp/ -w /usr/share/wordlists/dirb/common.txt -x php,txt,bak
# 4. Drive the app through the proxy, reading every request in Network/Sitemap,
#    then intercept and modify the interesting ones (login, role, cookies).
```

The deliverable is the same kind of **sourced map** you built for the network in Module 03 — but for
one application: its routes, methods, parameters, cookies, technologies and the trust boundaries you
suspect are enforced in the wrong place. That map is the input to every web-attack module that
follows.

## Tools reference

| Tool | Purpose | Key flags | One-line example |
|------|---------|-----------|------------------|
| `curl` | Build/read raw HTTP, headers, cookies | `-v -I -i -d -b -c -o -w` | `curl -sI http://host/` |
| `wget` | Fetch/mirror pages | `-r -np -S` | `wget -S http://host/` |
| Browser DevTools | Inspect requests, DOM, JS, storage | F12 → Network/Application | — (interactive) |
| Burp Suite Community | Intercepting proxy: edit, repeat, map | Proxy, Repeater, Target | listen `127.0.0.1:8080` |
| OWASP ZAP | Intercepting proxy (FOSS) | Break, Requester, Sites | listen `127.0.0.1:8080` |
| `gobuster` | Directory/file/vhost/DNS brute force | `dir -u -w -x -t` | `gobuster dir -u http://host/ -w list` |
| `feroxbuster` | Recursive content discovery | `-u -w -x -d` | `feroxbuster -u http://host/ -w list` |
| `ffuf` | Fast fuzzer (paths, params, vhosts) | `-u FUZZ -w -mc -fc -fs` | `ffuf -u http://host/FUZZ -w list` |
| `whatweb` | Web stack fingerprint | `-a <1-4>` | `whatweb -a 3 http://host/` |
| Wappalyzer | In-browser passive fingerprint | (extension) | — (interactive) |
| `openssl s_client` | Inspect TLS cert / handshake | `-connect host:443` | `openssl s_client -connect host:443` |

## Common pitfalls

- **Reasoning about the browser's rendered page instead of the raw HTTP.** The DOM is what JavaScript
  built; the request and response are what you control. Always confirm in the proxy or with `curl`.
- **Testing over HTTPS without trusting the proxy CA.** Forget the certificate and you get TLS errors
  and an empty sitemap. Install Burp/ZAP's CA in the browser first.
- **Filtering content discovery only by status code against an SPA.** A single-page app returns `200`
  for every path (it serves `index.html`). Filter on **response size** (`-fs`) instead, and read the
  JavaScript for the real routes.
- **Stopping at linked pages.** The foothold is usually an unlinked path — `/backup/`, `/.git/`,
  `/admin/`, an old API version. Brute-force content and read `robots.txt`; do not rely on the crawl.
- **Trusting a fingerprint blindly.** `Server`/`X-Powered-By` can be spoofed or stripped. Corroborate
  with cookie names, body markers and behaviour before you choose an exploit.
- **Ignoring `403` and `500`.** `403` means the path exists but is protected — a target. `500` after
  tampering means your input reached code: a lead for the injection modules.
- **Putting secrets or actions in `GET`.** It is a protocol habit worth internalising as a tester: a
  session token or a state-changing action in a URL is a finding (it lands in logs, history, Referer).
- **Hammering with too many threads.** High `-t` against a fragile app causes `503`s and false
  negatives, and on a real engagement looks like a denial-of-service. Tune it down.

## Detection and mitigation

Web reconnaissance is loud in the one place every web app keeps records — the access log — so
defenders see most of it clearly. That visibility is exactly why the "observe quietly" parts
(dev tools, a proxy reading traffic your browser already sends) are low-noise while the brute-forcing
parts are not.

**How defenders detect it**

- **Content/directory brute forcing** produces an unmistakable **404 storm**: hundreds or thousands of
  requests per minute from one source, mostly to non-existent paths, often with a tell-tale
  `User-Agent` (`gobuster`, `feroxbuster`, `ffuf`) and sequential wordlist ordering. Access logs, a
  WAF, and rate-limiters flag this immediately.
- **Fingerprinting and odd methods** — `whatweb`'s probes, `OPTIONS`/`TRACE` requests, and requests
  for `/.git/`, `/.env`, `/server-status` stand out in logs and WAF signatures.
- **Parameter tampering** — a request where a client-controlled field (`role`, `isAdmin`, a price)
  changed from what the app issued, or a session ID that does not match the user, is visible to
  server-side logging and to anomaly detection in a WAF.
- **Proxy traffic itself** is not directly visible (it is a normal browser from the server's side),
  but the *replayed* and *tampered* requests it produces are.

**How defenders limit it**

- **Do not trust client-side state for authorisation.** Keep roles and identity in a server-side
  session keyed by a random, opaque ID; never let a cookie or form field like `role=admin` grant
  access. Enforce access control on the server for every route, including unlinked ones.
- **Harden cookies.** Set `HttpOnly`, `Secure` and `SameSite`; scope `Path`/`Domain` tightly; rotate
  the session ID on login/privilege change; expire idle sessions.
- **Reduce disclosure.** Strip or genericise `Server`/`X-Powered-By` (`ServerTokens Prod`,
  `expose_php = Off`); remove source comments, debug endpoints, `/server-status`, directory listings,
  backup files (`*.bak`, `.zip`, `.git/`) and stale API versions from the web root; serve a generic
  error page.
- **Add the defensive headers.** `Content-Security-Policy`, `Strict-Transport-Security`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options`/frame-ancestors.
- **Rate-limit and alert.** Throttle per-source request rate and 404 ratio; deploy a WAF with brute-
  force and scanner signatures; alert on requests to canary paths that should never be hit.
- **Disable unneeded methods** (`TRACE`, `PUT`/`DELETE` where unused) and restrict `OPTIONS` exposure.

## Key takeaways

1. **HTTP is a stateless request-response protocol**; master the shape of a request and response, the
   methods, and the status-code classes — they are the vocabulary of every web attack.
2. **State is bolted on with cookies and sessions.** The secure pattern is an opaque session ID over
   server-side state; client-side state (`role=admin` in a cookie) is a trust boundary in the wrong
   place, and you prove it with a proxy.
3. **The intercepting proxy is the core skill.** Capture, read, **modify** and **replay** every
   request; the browser is just a convenient request generator.
4. **Enumerate the whole surface, not the links.** Brute-force content, read `robots.txt` and the
   client JavaScript; the foothold is usually the path nobody linked.
5. **Fingerprint before you attack**, and corroborate — headers, cookies, body markers and behaviour
   together name the stack and point at the right technique.
6. **Build a sourced map of the application** — routes, parameters, cookies, technologies, suspected
   boundaries. It is the deliverable of this module and the input to Modules 06–08.

## Further reading

Public references only.

- RFC 9110 — *HTTP Semantics* (methods, status codes, headers); RFC 9112 — *HTTP/1.1 message syntax*.
- RFC 6265 — *HTTP State Management Mechanism* (cookies, including `HttpOnly`/`Secure`/`SameSite`).
- RFC 2818 / RFC 9110 §4.2.2 — HTTP over TLS (HTTPS semantics).
- MDN Web Docs — *HTTP* reference (methods, status codes, headers, cookies): https://developer.mozilla.org/en-US/docs/Web/HTTP
- OWASP Web Security Testing Guide — *Information Gathering* (WSTG-INFO) and *Configuration/Deployment
  Management* chapters: https://owasp.org/www-project-web-security-testing-guide/
- OWASP Top Ten (for the attack surface this mapping feeds): https://owasp.org/www-project-top-ten/
- PortSwigger Web Security Academy — *Burp Suite* and HTTP basics: https://portswigger.net/web-security
- OWASP ZAP documentation: https://www.zaproxy.org/docs/
- Tool docs: whatweb (https://github.com/urbanadventurer/WhatWeb), gobuster
  (https://github.com/OJ/gobuster), feroxbuster (https://github.com/epi052/feroxbuster), ffuf
  (https://github.com/ffuf/ffuf).
- MITRE ATT&CK — Reconnaissance (TA0043): Active Scanning (T1595, incl. Wordlist Scanning T1595.003),
  Gather Victim Host Information: Software (T1592.002).
