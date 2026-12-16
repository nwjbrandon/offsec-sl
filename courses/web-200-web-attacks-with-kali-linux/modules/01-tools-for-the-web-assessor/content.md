# Tools for the Web Assessor

Course: WEB-200 (Web Attacks with Kali Linux) · Module 01 · Level 200 (OSWA)

> Before you can exploit a web application you have to *see* and *shape* the traffic it sends and
> receives. This module builds the toolkit every web assessor leans on: an **intercepting proxy**
> (Burp Suite Community or OWASP ZAP), the browser configured to feed it (proxy + trusted CA),
> the proxy's core workbenches (**Intercept, Repeater, Decoder, Comparer**), the browser's own
> **DevTools Network** tab, scripted clients (**curl / HTTPie**), **content-discovery** fuzzers
> (**ffuf, gobuster, feroxbuster**) with the wordlists that drive them, and a habit for
> **organising findings**. This is a *methodology and tooling* module. The actual vulnerability
> classes — XSS, CSRF, SQLi, SSRF and the rest — are taught in the modules that follow; here we
> only learn how to drive the instruments that you will point at those bugs later. The lab runs
> entirely against targets on your own machine (`localhost`), so every step is reproducible with no
> remote systems.

## Learning objectives

By the end of this module you can:

1. Explain what an intercepting proxy is, how it sits between browser and server as a man-in-the-middle,
   and why it needs its own **CA certificate** installed in the browser to read HTTPS.
2. Configure a browser to route through a pinned proxy (Burp Suite Community or OWASP ZAP), trust the
   proxy CA, and capture a request/response pair in the proxy's **HTTP history**.
3. Use the four core proxy workbenches on demand — **Intercept** (pause and tamper a live request),
   **Repeater** (re-issue and modify a single request by hand), **Decoder** (encode/decode values),
   and **Comparer** (diff two responses) — and state when each is the right tool.
4. Read a request/response in the browser **DevTools Network** tab and reproduce it as a `curl` or
   **HTTPie** command, so a finding can be scripted and shared.
5. Run **content discovery** (directory/file brute forcing) against a local target with `ffuf`
   (and recognise the `gobuster` / `feroxbuster` equivalents), choose an appropriate wordlist, and
   filter results by status code and size.
6. Organise what you find into a repeatable evidence trail, and describe how proxy, scanning and
   content-discovery traffic appears in server logs / WAFs so you can both recognise it and defend
   against it.

## Background

### The assessor's position: a deliberate man-in-the-middle

A browser normally talks straight to a web server. A web assessment inserts a tool *between* them —
an **intercepting proxy** — so you can read, pause and edit every request before it leaves and every
response before the browser renders it:

```
   without a proxy
   [ browser ] ───────────────── HTTP(S) ───────────────── [ web server ]

   with an intercepting proxy (the assessor's position)
   [ browser ] ── HTTP(S) ──> [ proxy :8080 ] ── HTTP(S) ──> [ web server ]
        ^                       |  intercept / history        |
        |                       |  repeater / decoder         |
        +──── rendered ─────────+  comparer / match&replace   +
```

This is a man-in-the-middle by design, run against a target you are authorised to test. The browser
is pointed at the proxy's listening port (commonly `127.0.0.1:8080`); the proxy forwards traffic on
to the real server and logs both directions.

### Why HTTPS needs the proxy's CA certificate

If the site uses HTTPS, the proxy cannot simply relay the bytes — it would see only ciphertext. To
read and edit the traffic it **terminates TLS**: the proxy presents the browser a certificate it
generates on the fly for each host, and opens its own TLS connection onward to the server. The
browser will reject that generated certificate as untrusted unless you install the proxy's **CA
(Certificate Authority) certificate** into the browser (or OS) trust store first.

```
   [ browser ] ==TLS to proxy's cert== [ proxy ] ==TLS to real cert== [ server ]
         \_ trusts proxy CA you installed       \_ validates the real server cert
```

Install that CA once per browser profile. Burp serves it at `http://burp` (or `http://127.0.0.1:8080`)
while the proxy is running; ZAP exports it from *Options → Network → Server Certificates*. Plain HTTP
targets (like the Juice Shop container in this lab) need no CA, but any real HTTPS target will.

> Keep the assessment browser separate from your daily browser. A dedicated profile (or the
> proxy's built-in browser) avoids routing your personal traffic through the proxy and avoids
> leaving the proxy CA trusted in your everyday profile.

### The proxy as a workbench, not just a sniffer

Capturing traffic is only the start. A proxy is a set of **workbenches** that each take a request and
let you do one job well:

| Workbench | Burp name | ZAP equivalent | What it is for |
|-----------|-----------|----------------|----------------|
| Live interception | Proxy → Intercept | Break / Set Break | Pause one in-flight request, edit any part, then forward |
| Manual replay | Repeater | Manual Request Editor / "Open in Requester" | Send one request repeatedly, changing a parameter each time |
| Encode/decode | Decoder | Encode/Decode/Hash | Transform a value (URL, Base64, hex, HTML entities) in either direction, chained |
| Diffing | Comparer | Compare two responses (add-on) | Byte/word diff of two requests or responses to spot what changed |
| Recorded traffic | HTTP history / Target site map | History / Sites tree | The log of everything proxied, searchable and resendable |

Automated scanning (Burp's active scanner, ZAP's active scan) exists too, but at OSWA level the
emphasis is on **manual** work with these workbenches — you want to understand exactly which byte you
changed and what it did.

### Where each tool fits in a workflow

```
  recon / mapping         manipulation            scripting / evidence
  ---------------         ------------            --------------------
  browse through proxy -> send to Repeater   -> reproduce with curl/HTTPie
  content discovery    -> tamper in Intercept-> diff with Comparer
  (ffuf/gobuster/...)   -> decode with Decoder-> record in notes/report
```

Content discovery (brute-forcing paths and files) widens the map before you manipulate anything;
Repeater/Intercept/Decoder shape individual requests; curl/HTTPie turn a confirmed finding into a
one-line, shareable command; Comparer and your notes turn it into evidence.

## Technique walkthroughs

### 1. Point the browser at the proxy and capture a request

**What:** route browser traffic through the proxy and confirm it lands in HTTP history.
**Why it works:** the browser obeys its proxy setting for every request; the proxy logs each one.

Start the proxy (Burp Community *Temporary project → Use Burp defaults*, listener on
`127.0.0.1:8080`; or `zaproxy` with its default `127.0.0.1:8080`). Point the browser at it. The most
reliable approach is a dedicated Firefox profile:

```
Firefox → Settings → Network Settings → Manual proxy configuration
  HTTP Proxy: 127.0.0.1   Port: 8080
  [x] Also use this proxy for HTTPS
```

or use a profile switcher extension (FoxyProxy) with a single `127.0.0.1:8080` entry. Browse to the
target (e.g. `http://localhost:3000/`). The request/response now appears in **Proxy → HTTP history**
(Burp) or **History** (ZAP). For HTTPS targets, install the proxy CA first (see Background).

Expected: the main page request shows `GET / HTTP/1.1` with a `200 OK` response you can click and read.

### 2. Intercept and tamper a live request

**What:** pause a request mid-flight, change a value, forward it, observe the different response.
**Why it works:** the browser only sends what the UI lets it, but the server trusts whatever actually
arrives — the proxy lets you send something the UI never would.

Turn interception on (Burp: *Proxy → Intercept → Intercept is on*; ZAP: set a break point). Trigger a
request from the browser; it halts in the proxy. Edit a **parameter** (query string, body field,
cookie or header), then forward it.

```
# intercepted, before:
GET /panel HTTP/1.1
Host: localhost:8081

# edit the request line to add a parameter, then Forward:
GET /panel?debug=1 HTTP/1.1
Host: localhost:8081
```

Expected: the response changes because the server branched on the parameter you injected
(here it reveals a build token). This is **request tampering** — the core reason a proxy exists.

### 3. Re-issue and modify with Repeater

**What:** take one request out of the live stream and replay it by hand, tweaking it each time.
**Why it works:** Repeater decouples the request from the browser so you can iterate fast without
re-clicking the UI or fighting interception.

Right-click a request in HTTP history → **Send to Repeater** (ZAP: *Open/Resend with Request Editor*).
In Repeater, change one thing and click **Send**; read the response pane; change it again. Typical
iterations on an assessment: flip a parameter value, add/remove a header, change the HTTP method,
swap a cookie.

```
# Repeater tab: add a header, Send, and the 403 becomes 200
GET /secure HTTP/1.1
Host: localhost:8081
X-Assessor: letmein
```

Expected: you can show two sends side by side — one without the header (`403`) and one with it
(`200`) — all from a single tab, no browser needed.

### 4. Decode and encode values with Decoder

**What:** transform an encoded value into readable text, or encode a payload for transport.
**Why it works:** web apps move data around in layered encodings (URL-encoding, Base64, hex, HTML
entities). Decoder applies and chains these transforms so you can read what an app is actually
carrying.

Paste the value into Decoder (Burp: *Decoder* tab; ZAP: *Encode/Decode/Hash*). Apply a transform;
if the result is still encoded, apply the next one to it ("Smart decode" in Burp guesses the chain).

```
Base64 value:   cm90YXRlJTNBcGFuZWwlM0ZkZWJ1ZyUzRDE=
  Decode Base64  -> rotate%3Apanel%3Fdebug%3D1
  Decode URL     -> rotate:panel?debug=1
```

The same on the command line:

```bash
echo 'cm90YXRlJTNBcGFuZWwlM0ZkZWJ1ZyUzRDE=' | base64 -d        # -> URL-encoded string
# then URL-decode (python one-liner or CyberChef)
```

Expected: a human-readable value you could not see in the page source.

### 5. Read DevTools Network and reproduce as curl / HTTPie

**What:** use the browser's own Network tab to inspect a request, then rebuild it as a CLI command.
**Why it works:** DevTools shows the *exact* request the browser sent (method, headers, body, status,
timing). "Copy as cURL" gives you a runnable command that you can trim, script and paste into notes.

```
DevTools (F12) → Network → reload → click a request →
  Headers tab (method, status, request/response headers)
  Payload tab (query string + body)
  right-click request → Copy → Copy as cURL
```

Reproduce and iterate from the shell:

```bash
# curl: verbose shows status line and headers; -H adds a header; -d sends a body
curl -v http://localhost:8081/secure -H 'X-Assessor: letmein'

# HTTPie: friendlier output, prints headers + colourised body by default
http GET localhost:8081/panel debug==1        # ==  sets a query-string parameter
http GET localhost:8081/secure X-Assessor:letmein   # Header:value syntax
```

Expected: the CLI reproduces what the browser did, so a finding becomes a one-line, shareable repro.

### 6. Content discovery with ffuf (and the gobuster / feroxbuster family)

**What:** brute-force paths and files that are not linked anywhere, to widen the attack surface.
**Why it works:** apps leave unlinked endpoints — admin panels, backups, old pages, API routes. A
wordlist of common names plus a fast HTTP fuzzer surfaces them by status code.

`FUZZ` is the placeholder ffuf substitutes with each wordlist entry:

```bash
# brute-force directories/files; match useful codes (dirs often 301, protected often 403)
ffuf -w wordlist.txt -u http://localhost:8081/FUZZ -mc 200,301,302,403

# filter noise: -fc 404 hides not-found; -fs <n> hides a fixed response size (soft-404 pages)
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     -u http://localhost:8081/FUZZ -fc 404
```

Equivalent runs with the sibling tools:

```bash
gobuster dir -u http://localhost:8081 -w wordlist.txt -s 200,301,302,403 -b ''
feroxbuster -u http://localhost:8081 -w wordlist.txt   # recurses into found dirs by default
```

**Wordlists** are the real input quality. SecLists (`/usr/share/seclists` on Kali) is the standard
source: `Discovery/Web-Content/common.txt`, `directory-list-2.3-medium.txt`, `raft-*` lists, plus
extension lists. Add `-e .php,.bak,.txt` (ffuf) to append extensions. Match on **status code** and
**response size** — a server that returns `200` for everything needs size/word filtering (`-fs`,
`-fw`) to find the real hits.

Expected: a short list of live paths (including an unlinked one like `/internal-backup/`) with their
status codes, which you then feed back into the proxy to inspect.

### 7. Organising findings

**What:** keep a disciplined evidence trail from the first request onward.
**Why it works:** an assessment produces hundreds of requests; without structure you cannot reproduce
or report what you found.

Practical habits:

- **Scope the proxy**: set the Target scope (Burp *Target → Scope*; ZAP context) to your target host so
  history, discovery and scans stay on-scope and off-scope noise is filtered out.
- **Save the project**: Burp project files and ZAP sessions persist the full history so you can resume.
- **One note per finding**: the request (as a `curl` repro), the response evidence, where you found it,
  and how to reproduce. A simple table per target — path, method, parameter, status, observation — is
  enough at this level.
- **Name things consistently**: Repeater tabs and saved items named after the endpoint beat a wall of
  "Repeater 14".

## Tools reference

| Tool | Pinned version | Role | Key flags / actions | One-line example |
|------|----------------|------|---------------------|------------------|
| Burp Suite Community | 2024.x (installed in Kali) | Intercepting proxy + workbenches | Proxy/Intercept, Repeater (Ctrl-R to send a req there), Decoder, Comparer, Target scope | Browse via `127.0.0.1:8080`, right-click → *Send to Repeater* |
| OWASP ZAP | 2.15.0 (FOSS alternative) | Intercepting proxy + workbenches | Break points, Request Editor, Encode/Decode/Hash, History | `zaproxy` then set browser proxy to `127.0.0.1:8080` |
| Browser DevTools | Firefox/Chromium built-in | Inspect real requests client-side | Network tab, Copy as cURL, Payload/Headers | F12 → Network → right-click → *Copy as cURL* |
| curl | 8.x | Scripted HTTP client | `-v` verbose, `-H` header, `-d` body, `-b` cookie, `-x` proxy, `-k` skip TLS check | `curl -v -H 'X-Assessor: letmein' http://localhost:8081/secure` |
| HTTPie | 3.2.x | Human-friendly HTTP client | `name==val` query, `Header:val`, `field=val` JSON body | `http GET localhost:8081/panel debug==1` |
| ffuf | 2.1.0 | Content/parameter fuzzer | `-w` wordlist, `-u …/FUZZ`, `-mc`/`-fc` status, `-fs`/`-fw` size/words, `-e` extensions | `ffuf -w wordlist.txt -u http://localhost:8081/FUZZ -mc 200,301,302,403` |
| gobuster | 3.6 | Directory/DNS/vhost brute forcer | `dir`, `-w`, `-s` status, `-x` extensions, `-b` blacklist codes | `gobuster dir -u http://localhost:8081 -w wordlist.txt` |
| feroxbuster | 2.10.x | Recursive content discovery | `-u`, `-w`, `-x` extensions, `-d` depth, auto-recursion | `feroxbuster -u http://localhost:8081 -w wordlist.txt` |
| SecLists | packaged (Kali `seclists`) | Wordlist collection | `Discovery/Web-Content/*` for paths/files | `-w /usr/share/seclists/Discovery/Web-Content/common.txt` |

> Versions above reflect current Kali packaging at the time of writing; the exact build matters less
> than pinning *something* and recording it in your notes so a run is reproducible.

## Common pitfalls

- **HTTPS fails until you install the proxy CA.** "Secure connection failed" / `SEC_ERROR_UNKNOWN_ISSUER`
  means the browser does not trust the proxy's generated certificate. Install the proxy CA, do not just
  click through, and never do this in your personal browser profile.
- **Proxy still set after you finish.** Leaving the browser pointed at a stopped proxy breaks all
  browsing. Use a dedicated profile or a switcher so you can toggle it off.
- **Interception left on.** Burp quietly queues every request when Intercept is on and the browser
  appears to hang. Turn it off when you only want passive history.
- **Content discovery against soft-404s.** Servers that return `200` with a custom "not found" page
  defeat `-mc 200`. Filter by size/words (`-fs`, `-fw`) or match on what a real hit looks like.
- **Wordlist mismatch.** A tiny or wrong-language wordlist finds nothing; a huge one is slow and noisy.
  Start small/common, escalate to `directory-list-2.3-medium` only when needed, and add relevant
  extensions.
- **Confusing Repeater with the browser.** Repeater does not run JavaScript or follow redirects
  automatically, and it uses the cookies in the request as typed — not the browser's live session.
- **Trusting the UI.** Client-side validation (greyed-out fields, maxlength, hidden inputs) is only a
  suggestion. The server sees whatever the proxy forwards; always test at the request level.
- **Scope creep.** Running discovery or scans before setting Target scope sprays requests at every host
  the browser touched. Set scope first.

## Detection and mitigation

Everything in this module leaves a trace. Knowing the trace is how you both recognise it on an
engagement and defend an application you own.

**What the traffic looks like on the server:**

- **Content discovery** is the loudest signal: a burst of requests for unlinked paths, most returning
  `404` (or `403`), from a single source in a short window, often with a scanner's default `User-Agent`
  (`ffuf/2.1.0`, `gobuster/3.6`, `feroxbuster/...`). In an access log it is a wall of lines like
  `GET /admin 404`, `GET /backup 404`, `GET /config 404` seconds apart.
- **Proxy and Repeater traffic** looks like ordinary requests but with tell-tales: edited or missing
  `Referer`/`Origin`, hand-built header orders, repeated near-identical requests to one endpoint with a
  single value changing, and methods or parameters the UI never issues.
- **Intercept/tamper** shows up as requests that violate the app's own client-side constraints —
  values longer than `maxlength`, fields the form never exposes, parameters the JS never sends.

**Detection controls (blue-team view):**

- **Rate limiting / throttling** per IP and per endpoint blunts brute-force discovery; return `429 Too
  Many Requests` and log it.
- **WAFs** (ModSecurity + OWASP CRS, cloud WAFs) flag scanner User-Agents, high `404` rates, and known
  fuzzing signatures; CRS has rules for automated/scanner traffic.
- **Log monitoring / SIEM** alerts on `404` spikes, many distinct paths from one source, and unusual
  methods. A simple detection is "> N distinct 404 paths from one IP in M seconds".
- **Honeytokens / canary paths** — an unlinked path that no legitimate user should ever hit — fire an
  alert the moment a discovery tool stumbles onto it.

**Mitigations for the app owner:**

- Don't rely on obscurity: an unlinked `/internal-backup/` is found in seconds, so remove backups,
  dev endpoints and secrets from the webroot entirely and enforce authorization on everything.
- Enforce all validation **server-side**; treat every request as hostile regardless of what the client
  "should" send.
- Generic error handling and consistent response sizes make content discovery and diffing (Comparer)
  harder, though they are no substitute for real access control.
- Strip verbose headers (`Server`, `X-Powered-By`) and debug parameters from production.

As an assessor, assume you are generating exactly this telemetry. Keep activity in scope, record when
you ran noisy tools, and prefer targeted manual requests over broad scans when stealth or log hygiene
matters to the engagement.

## Key takeaways

- An intercepting proxy puts you in a deliberate MITM position between browser and server; HTTPS
  interception requires installing the proxy's CA certificate in the browser's trust store.
- The proxy is a set of workbenches: **Intercept** (tamper live), **Repeater** (replay by hand),
  **Decoder** (layered encode/decode), **Comparer** (diff), plus searchable HTTP history. Learn which
  job each one does.
- The server only sees what actually arrives, not what the UI intended — request tampering at the
  proxy level is the central skill; client-side validation is never a control.
- DevTools → "Copy as cURL" turns any browser request into a scriptable, shareable `curl`/HTTPie
  command for reproduction and evidence.
- Content discovery (ffuf/gobuster/feroxbuster) plus a good wordlist widens the map; filter by status
  code and response size, and keep it in scope.
- All of this is noisy: it shows up as 404 bursts, scanner User-Agents and UI-violating requests —
  which is both how defenders catch it and how you reason about rate limiting, WAFs and log alerting.

## Further reading

- PortSwigger Web Security Academy — *Burp Suite* documentation and the proxy/Repeater/Decoder/Comparer
  tool guides: https://portswigger.net/burp/documentation
- OWASP ZAP Desktop User Guide: https://www.zaproxy.org/docs/desktop/
- OWASP Web Security Testing Guide (WSTG) — *Information Gathering* and *Configuration Management*
  (content discovery, metafiles): https://owasp.org/www-project-web-security-testing-guide/
- ffuf documentation / wiki: https://github.com/ffuf/ffuf and https://codingo.io/tools/ffuf/
- SecLists wordlist collection: https://github.com/danielmiessler/SecLists
- curl manual: https://curl.se/docs/manpage.html · HTTPie docs: https://httpie.io/docs/cli
- MDN — Firefox/Chromium DevTools Network monitor: https://developer.mozilla.org/en-US/docs/Tools/Network_Monitor
- MITRE ATT&CK — T1595.003 *Active Scanning: Wordlist Scanning*: https://attack.mitre.org/techniques/T1595/003/
