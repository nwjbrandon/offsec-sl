# Answers: Tools for the Web Assessor

Course: WEB-200 (Web Attacks with Kali Linux) · Module 01 · Level 200 (OSWA)

Full worked solutions for the lab. Spoilers below — try each exercise before reading.

Token key (what a correct run yields):

```
TOKEN 1  BKP-7C21-OPEN                 (content discovery)
TOKEN 2  rotate:panel?debug=1          (decoding)
TOKEN 3  TMPR-9F3A-DEBUG               (parameter tamper)
TOKEN 4  403 (denied) -> 200 (allowed) (header tamper, header X-Assessor: letmein)
```

Bring the lab up first (`docker compose up -d`) and confirm both targets answer on loopback.

---

## Exercise 1 — Proxy a request and read it

With the browser pointed at `127.0.0.1:8080` and the proxy running, browse to
`http://localhost:3000/`. Juice Shop is a single-page app, so loading it fires a cascade of requests;
clicking a product triggers REST calls.

In **Burp**: *Proxy → HTTP history*. In **ZAP**: the *History* tab (and the *Sites* tree). You will
see, among others:

```
GET  http://localhost:3000/                              200
GET  http://localhost:3000/rest/admin/application-version 200   (or similar /rest/... call)
GET  http://localhost:3000/api/Quantitys/                200   (varies by what you click)
```

Click the `GET /` entry and read the request pane (method, `Host`, headers) and response pane
(`200 OK`, `Content-Type: text/html`, the SPA shell). That is the success condition — you have
captured a request/response pair and can read both halves.

**Why it works:** the browser obeys its proxy setting for every request; the proxy logs each one, in
order, with the full bytes of both directions.

**Dead end worth knowing:** if nothing appears in history, the browser is not actually using the
proxy (common with system-proxy vs. profile-proxy confusion) or Intercept is on and silently queuing
requests. Check *Proxy → Intercept is off* and confirm the browser proxy is `127.0.0.1:8080`.

---

## Exercise 2 — Content discovery on the instrumented target

Run ffuf with the shipped wordlist against the discovery target:

```bash
ffuf -w wordlist.txt -u http://localhost:8081/FUZZ -mc 200,301,302,403
```

Representative output (order varies):

```
assets                  [Status: 301, Size: 169, ...]
login                   [Status: 301, Size: 169, ...]
internal-backup         [Status: 301, Size: 169, ...]
panel                   [Status: 200, Size: 94, ...]
secure                  [Status: 403, Size: 153, ...]
```

Now reason about which hit matters. `robots.txt` discloses `/login/` and `/assets/`, and the home page
links both — those are *known*. `/panel` and `/secure` are instrumented endpoints (next exercises).
The one directory that is **unlinked and undisclosed** is `internal-backup` — the classic leftover
backup folder. The home page even hints at it in an HTML comment
(`remember to remove the old backup folder`).

Open it and read TOKEN 1:

```bash
curl -s http://localhost:8081/internal-backup/
# ... Access token for this directory: <code>BKP-7C21-OPEN</code> ...
```

**TOKEN 1 = `BKP-7C21-OPEN`.**

Equivalent discovery with the sibling tools (same result):

```bash
gobuster dir -u http://localhost:8081 -w wordlist.txt -s 200,301,302,403 -b ''
feroxbuster -u http://localhost:8081 -w wordlist.txt
```

**Dead ends worth knowing:** `ffuf` without `-mc`/`-fc` tuning hides the `301` directory redirects
behind the default matcher — add `301,302` or you will miss `internal-backup`. Trusting `robots.txt`
as a to-do list is the trap: it points at `/login/` and `/assets/` but *not* the sensitive folder,
which is exactly why discovery beats reading metafiles.

---

## Exercise 3 — Decode the hidden value

View the source of `http://localhost:8081/internal-backup/` (or read the `curl` output). The HTML
comment carries an encoded blob:

```
cm90YXRlJTNBcGFuZWwlM0ZkZWJ1ZyUzRDE=
```

The trailing `=` and the character set say **Base64**. Decode it first:

- **Burp Decoder:** paste the blob → *Decode as… Base64*.
- **ZAP:** *Encode/Decode/Hash* → *Base64 Decode*.

Result:

```
rotate%3Apanel%3Fdebug%3D1
```

That still contains `%3A`, `%3F`, `%3D` — **URL-encoding**. Decode that layer too (*Decode as… URL*):

```
rotate:panel?debug=1
```

So the two layers, outermost first, are **Base64 then URL** (you remove Base64 first, then URL).

Command-line equivalent:

```bash
echo 'cm90YXRlJTNBcGFuZWwlM0ZkZWJ1ZyUzRDE=' | base64 -d
#   -> rotate%3Apanel%3Fdebug%3D1
echo 'cm90YXRlJTNBcGFuZWwlM0ZkZWJ1ZyUzRDE=' | base64 -d \
  | python3 -c 'import sys,urllib.parse; print(urllib.parse.unquote(sys.stdin.read()))'
#   -> rotate:panel?debug=1
```

**TOKEN 2 = `rotate:panel?debug=1`.** It tells you the next target (`/panel`) and the parameter to add
(`debug=1`).

**Dead end worth knowing:** URL-decoding *first* yields `rotate:panel?debug=1`-looking garbage because
the Base64 padding and letters are not valid percent-encoding — the order matters. Burp's *Smart
decode* figures the chain out automatically if you are unsure.

---

## Exercise 4 — Parameter tampering with Repeater

Request `http://localhost:8081/panel` through the proxy. Plain response:

```
GET /panel HTTP/1.1  ->  200
<h1>panel</h1>
normal view (no build token). Server behaviour changes with request parameters.
```

Right-click it → **Send to Repeater** (Burp) / open in the Request Editor (ZAP). Apply the hint from
TOKEN 2: add the `debug=1` query parameter to the request line, then **Send**:

```
GET /panel?debug=1 HTTP/1.1
Host: localhost:8081
```

Response:

```
200 OK
<h1>panel</h1>
DEBUG MODE build token: TMPR-9F3A-DEBUG
```

**TOKEN 3 = `TMPR-9F3A-DEBUG`.** In one Repeater tab you can show both sends — the normal view and the
tampered one — which is the success condition.

**Why it works:** the server branches on the `debug` query parameter. The UI never sets it, so you can
only reach the debug branch by crafting the request yourself. This is the essence of request
tampering: the server trusts what arrives, not what the UI intended to send.

---

## Exercise 5 — Header tampering and status codes

Request `http://localhost:8081/secure` through the proxy:

```
GET /secure HTTP/1.1  ->  403 Forbidden
```

Unlike `/panel`, no query parameter changes this — the gate is a **request header**. The clue is that
`/panel` reacted to a parameter while `/secure` does not, and the app's `app.js` comment flags a
"feature flag" style toggle; the endpoint expects a custom header. Add it in Repeater and resend:

```
GET /secure HTTP/1.1
Host: localhost:8081
X-Assessor: letmein
```

Response:

```
200 OK
<h1>secure area reached</h1>
```

**TOKEN 4 = the pair `403` (no header) → `200` (with `X-Assessor: letmein`).** The exact header that
flips it is `X-Assessor: letmein`.

> This endpoint is a stand-in for a server-side access check that keys off a header. The point here is
> the *tool mechanics* of header tampering and reading status codes — the real analysis of
> authorization flaws comes in the IDOR module later in the course.

**Dead end worth knowing:** adding the header in the browser is awkward; Repeater (or curl `-H`) is the
right tool. Capitalisation of the header name does not matter (HTTP header names are case-insensitive),
but the value must be exactly `letmein`.

---

## Exercise 6 — Reproduce and compare on the command line (capstone)

**(a) Reproduce without the browser.** In DevTools → Network you would right-click the request and
*Copy as cURL*; trimmed down, the two findings reproduce as:

```bash
# TOKEN 3 (parameter tamper)
curl -s 'http://localhost:8081/panel?debug=1'
#   -> DEBUG MODE build token: TMPR-9F3A-DEBUG

# TOKEN 4 (header tamper) - show both status codes
curl -s -o /dev/null -w 'no header : %{http_code}\n' http://localhost:8081/secure
curl -s -o /dev/null -w 'w/ header : %{http_code}\n' -H 'X-Assessor: letmein' http://localhost:8081/secure
#   -> no header : 403
#   -> w/ header : 200
```

HTTPie equivalents:

```bash
http GET localhost:8081/panel debug==1
http GET localhost:8081/secure X-Assessor:letmein
```

**(b) Diff the two /secure responses.** Save both and compare. With Burp **Comparer**, right-click each
response in Repeater → *Send to Comparer*, then *Compare → Words*. The diff shows the status line
changing `403 Forbidden` → `200 OK` and the body changing from the nginx forbidden page to
`secure area reached`. On the shell:

```bash
curl -s -D - http://127.0.0.1:8081/secure                         > /tmp/denied.txt
curl -s -D - -H 'X-Assessor: letmein' http://127.0.0.1:8081/secure > /tmp/allowed.txt
diff /tmp/denied.txt /tmp/allowed.txt
```

**(c) Findings table.** A minimal, organised evidence trail:

| # | Target | Path | Method | Parameter/header changed | Status | Observation (token) |
|---|--------|------|--------|--------------------------|--------|---------------------|
| 1 | discovery:8081 | /internal-backup/ | GET | none (found by content discovery) | 301→200 | `BKP-7C21-OPEN` |
| 2 | discovery:8081 | /internal-backup/ | GET | n/a (decoded page comment) | 200 | `rotate:panel?debug=1` |
| 3 | discovery:8081 | /panel | GET | added query param `debug=1` | 200 | `TMPR-9F3A-DEBUG` |
| 4 | discovery:8081 | /secure | GET | added header `X-Assessor: letmein` | 403→200 | `secure area reached` |

Success = working browser-free repros for tokens 3 and 4, a diff that shows the `403`→`200` change, and
a findings table like the above.

---

## Self-check quiz

1. Why must you install the proxy's CA certificate in the browser before you can intercept HTTPS
   traffic, and why is plain HTTP (like this lab's targets) exempt?
2. You turned Intercept on in Burp and now every page "hangs". What happened, and what is the fix?
3. In the ffuf run, `/internal-backup` and `/login` both appeared. Why is `/internal-backup` the
   interesting finding and `/login` not, even though both returned a redirect?
4. The decoder blob was `rotate:panel?debug=1` wrapped in two encodings. Which two, and in what order
   do you remove them? What happens if you try URL first?
5. What is the difference between tampering a request in **Intercept** versus in **Repeater**, and when
   would you reach for each?
6. `/secure` returned `403` until you added a header. Name the header and value, and explain why
   changing a query parameter (like you did for `/panel`) would not have worked here.
7. Give the single `curl` flag that (a) adds a request header, (b) shows response headers, and (c)
   sends a request through an upstream proxy like Burp.
8. What does the `FUZZ` keyword do in ffuf, and name one way to suppress "soft 404" pages that return
   HTTP 200 for every path.
9. Which proxy workbench would you use to prove that two responses differ by exactly one line, and how
   did you use it in Exercise 6?
10. From a defender's point of view, what are two signals in the web server access log that content
    discovery (ffuf/gobuster) is running against the site?

### Answers

1. HTTPS interception requires the proxy to terminate TLS and present a certificate it generated for
   the target host; the browser rejects that cert as untrusted unless its issuing **CA** is in the
   trust store. Plain HTTP has no TLS to terminate, so no certificate — and no CA — is involved.
2. Intercept queues every request waiting for you to forward it, so the browser appears to hang. Turn
   *Proxy → Intercept is off* (and forward/drop any queued requests).
3. `/login` is disclosed in `robots.txt` and linked from the home page — it is already known.
   `/internal-backup` is **unlinked and undisclosed** (a leftover backup directory); content discovery
   is valuable precisely for surfacing paths that are not referenced anywhere.
4. **Base64 then URL-encoding**; remove Base64 first, then URL-decode the result. Removing URL first
   fails because the raw Base64 string is not valid percent-encoding, so you get garbage/no useful
   change.
5. **Intercept** pauses a *live, browser-driven* request once so you can edit it in flight — good for
   catching and modifying something the app is about to send. **Repeater** holds a copy you can send
   repeatedly, changing one thing per send, decoupled from the browser — good for iterating on a single
   endpoint. Use Intercept to grab, Repeater to iterate.
6. `X-Assessor: letmein`. The endpoint branches on that request header, not on any query parameter, so
   adding `?debug=1` (or any parameter) leaves the header check failing and the response stays `403`.
7. (a) `-H 'Name: value'`, (b) `-i` (include response headers) or `-D -`/`-v`, (c) `-x
   http://127.0.0.1:8080`.
8. `FUZZ` is the placeholder ffuf replaces with each wordlist entry when building the URL. Suppress
   soft-404s by filtering on response size or word count (`-fs <size>` / `-fw <words>`) rather than
   status code, or by filtering the known soft-404 size.
9. **Comparer** (Burp). In Exercise 6 you sent the `403` and `200` `/secure` responses to Comparer and
   ran a word/byte diff, which highlighted the status line and body as the only differences.
10. Any two of: a burst of requests to many distinct, mostly non-existent paths from one source in a
    short window; a high rate of `404`/`403` responses; a scanner default `User-Agent`
    (`ffuf/2.1.0`, `gobuster/3.6`, etc.); requests arriving far faster than a human could click.
