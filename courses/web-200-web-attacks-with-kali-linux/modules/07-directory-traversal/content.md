# Directory Traversal

Course: WEB-200 (Web Attacks with Kali Linux) · Module 07 · Level 200 (OSWA)

> **Directory traversal** (also called **path traversal** or "dot-dot-slash") is the class of web
> bug where an application takes attacker-influenced input and uses it to build a **filesystem
> path** without first forcing that path to stay inside the folder it was supposed to. The attacker
> supplies traversal sequences like `../` (or encoded, nested, or absolute variants) and walks the
> path *up and out* of the intended directory, so the application reads — and serves back — files
> it never meant to expose: `/etc/passwd`, application source, configuration files, private keys,
> session stores. The hallmark of **pure directory traversal is arbitrary file *read*** (and, in
> some write-side variants, arbitrary file *write*). That is different from **Local/Remote File
> Inclusion (LFI/RFI)**, where the attacker-controlled path is *included and executed* by the
> server — a distinction this module keeps sharp: we focus on reading arbitrary files, and only
> describe the LFI-to-RCE chain conceptually at the end. The lab runs one tiny, pinned,
> intentionally vulnerable Flask "document portal" in Docker, bound to `localhost`, with a planted
> secret outside the web root and a readable source file, so every technique is demonstrated on a
> target you own. Everything offensive is paired with the defence that stops it.

## Learning objectives

By the end of this module you can:

1. Explain **why** directory traversal happens — untrusted input concatenated into a filesystem
   path with no **canonicalisation** or allowlist — and distinguish traversal (file **read/write**)
   from **LFI/RFI** (file **include/execute**).
2. **Discover** candidate sinks: identify parameters and routes that drive file access (names like
   `file`, `doc`, `path`, `page`, `template`, `download`, `lang`), and confirm a traversal with a
   minimal probe.
3. Build traversal payloads for the target OS, reasoning about **path resolution** rather than
   guessing: relative `../`, **absolute** paths, and Linux-vs-Windows separator and target
   differences.
4. **Bypass naive filters methodically** — single-pass `../` stripping (defeated by `....//`),
   URL and **double-URL** encoding, overlong UTF-8, and the historical **null-byte** extension cut —
   by reasoning about *where decoding and filtering happen in the pipeline*.
5. Turn a read primitive into **impact**: disclose application source and secrets, read config to
   find the *next* file, and explain conceptually how traversal/LFI escalates to **RCE** (e.g. log
   poisoning, `php://filter`, session/upload tricks).
6. Specify the **defences** that actually stop it — canonicalise-then-verify, indirect file IDs /
   allowlists, chroot/sandboxing, least privilege — and recognise traversal in **logs and WAF**
   signatures.

## Background

### What the application is trying to do

Plenty of legitimate features map a request parameter to a file on disk: a document viewer
(`/view?doc=report.pdf`), a download endpoint (`/download?file=invoice-903.pdf`), a theme or
language loader (`?template=dark.html`, `?lang=en`), an avatar server, a "export" button. Under the
hood the code almost always does something like:

```python
path = os.path.join(BASE_DIR, user_supplied_name)   # or BASE_DIR + "/" + name
return open(path).read()
```

The developer's mental model is "the user picks *one of my files*". But `user_supplied_name` is just
a string, and the filesystem is happy to interpret `../` in it. Nothing in `os.path.join`,
`File()`, `fopen()`, `fs.readFile()` or `include` *requires* the result to stay under `BASE_DIR`.
The bug is the **missing constraint**, not the file API.

### Path resolution: why `../` escapes

A path is resolved component by component. `.` means "this directory", `..` means "the parent".
Feed enough `..` segments and you climb to the filesystem root, then descend wherever you like:

```
BASE_DIR = /app/documents          request: doc=../../etc/passwd

/app/documents/../../etc/passwd
            └─ ..  -> /app
                 └─ ..  -> /
                      └─ etc/passwd  -> /etc/passwd          # served!
```

Two more facts make this worse than it looks:

- **Absolute paths often win.** In many languages, joining an absolute path onto a base *discards
  the base*. `os.path.join("/app/documents", "/etc/passwd")` is `/etc/passwd` — no `../` needed at
  all. Java's `new File(base, "/etc/passwd")`, PHP string concatenation, and others behave similarly
  or close to it. Always try a bare absolute path.
- **You don't need to count exactly.** Climbing *past* the root is harmless — `/` has no parent, so
  extra `../` are ignored. `../../../../../../etc/passwd` works from almost any depth, which is why
  attackers pad with a generous stack of `../`.

### What you read, and why it matters (Linux vs Windows)

Directory traversal's impact is "read any file the web-server process can read". What is worth
reading depends on the OS and the stack:

| Goal | Linux-ish targets | Windows-ish targets |
|------|-------------------|---------------------|
| Prove the bug / enumerate users | `/etc/passwd`, `/etc/hostname`, `/etc/issue` | `C:\Windows\win.ini`, `C:\boot.ini` (legacy), `\Windows\System32\drivers\etc\hosts` |
| App source & secrets | the app's own `.py`/`.php`/`.js`, `config.ini`, `.env`, `settings.py`, `wp-config.php` | `web.config`, `appsettings.json`, source under `C:\inetpub\wwwroot\` |
| Service / infra config | `/etc/nginx/nginx.conf`, `/etc/apache2/*`, SSH keys in `/home/<u>/.ssh/id_rsa`, `/proc/self/environ`, `/proc/self/cmdline` | IIS logs, `C:\inetpub\logs\...`, registry hives if readable |
| Runtime intel (Linux) | `/proc/self/cwd/<app files>`, `/proc/self/maps`, mounted secrets | — |

Two OS gotchas: **Windows accepts both `/` and `\`** as separators (so `..%5c` / `..\` are worth
trying, and some filters only block one), and paths are **case-insensitive** on Windows but
**case-sensitive** on Linux. Knowing the stack narrows the target list fast — a `.php` response and
`Server: Apache` points you at `wp-config.php` and `/etc/apache2/`; an `X-Powered-By: ASP.NET`
header points at `web.config`.

### Traversal vs LFI vs RFI (keep these separate)

```
Directory/Path Traversal : path used to READ (or write) a file        -> file DISCLOSURE
Local File Inclusion (LFI): path used to INCLUDE/EXECUTE a local file  -> often CODE EXECUTION
Remote File Inclusion(RFI): path used to INCLUDE a REMOTE URL          -> direct CODE EXECUTION
```

They share a root cause (attacker controls a path) and much of the same discovery and bypass
toolkit, so they're easy to conflate. The difference is the **sink**: `open()`/`readFile()`/
`send_file()` *read* bytes (traversal — this module), whereas PHP `include`/`require`, template
engines, or a classloader *evaluate* them (LFI/RFI — a server-side execution bug). Our lab app only
*reads* files, so it is a clean traversal target. We cover the LFI-to-RCE bridge conceptually in
§5 so you recognise when a read primitive is sitting next to an execution primitive.

## Technique walkthroughs

The lab app (`lab/`) is "Acme Document Portal": `GET /` lists documents, `GET /view?doc=<name>`
returns a file inline, `GET /download?file=<name>` returns it as an attachment through a naive
filter. Document root is `/app/documents`. Commands below assume it on `http://127.0.0.1:8080`.

### 1. Discovery — find the parameter that touches the filesystem

You are hunting for inputs whose value *looks like it becomes a filename*. Signals:

- **Parameter names:** `file`, `filename`, `doc`, `document`, `path`, `page`, `template`, `tpl`,
  `view`, `download`, `dir`, `folder`, `lang`, `locale`, `img`, `avatar`, `include`, `load`.
- **Values that are filenames or paths:** `?doc=report-q1.txt`, `?page=about.html`, `?img=logo.png`.
- **Responses that echo file *content*** (not just the name) — the giveaway that the server read a
  file for you.

Map every input first with a proxy and a crawler (from Module 01): browse the app through Burp /
ZAP, and run a content/parameter discovery pass:

```bash
# enumerate endpoints and the file-ish parameters
gobuster dir -u http://127.0.0.1:8080 -w /usr/share/wordlists/dirb/common.txt -q
hakrawler -u http://127.0.0.1:8080 2>/dev/null        # or: katana -u ...
# fuzz a parameter name list against a route that returns file content
ffuf -u 'http://127.0.0.1:8080/view?FUZZ=welcome.txt' -w params.txt -mc 200 -fs 0
```

For the portal, the `doc` and `file` parameters return the *contents* of the named document — the
clearest possible sink.

### 2. Confirm the traversal with a minimal probe

Don't jump straight to the secret. Prove the primitive first with a stable, boring file:

```bash
# relative traversal
curl -s 'http://127.0.0.1:8080/view?doc=../../etc/passwd' | head
# absolute path (no ../ needed — many joins discard the base)
curl -s 'http://127.0.0.1:8080/view?doc=/etc/passwd' | head
```

Expected output — the smoking gun:

```
root:x:0:0:root:/root:/bin/sh
bin:x:1:1:bin:/bin:/sbin/nologin
...
```

`/etc/passwd` is the canonical probe because it is world-readable, always present on Linux, and its
`root:x:0:0:` first line is unmistakable in a response. On Windows, probe
`..\..\..\..\Windows\win.ini` (or `/`-separated). A changing response size as you add/remove `../`
is itself a signal even when the body is suppressed.

### 3. Read a file outside the web root

Once the primitive is confirmed, point it at what matters. Secrets rarely live in the document
folder — they live *beside* or *above* it, exactly where a traversal reaches:

```bash
curl -s 'http://127.0.0.1:8080/view?doc=/opt/portal-secrets/vault.txt'
# or relatively:
curl -s 'http://127.0.0.1:8080/view?doc=../../opt/portal-secrets/vault.txt'
```

The portal's planted secret sits at `/opt/portal-secrets/vault.txt`, which the app never links to.
Retrieving it is the proof that you escaped the intended directory — the difference between "read a
public document" and a reportable finding.

### 4. Encoding and filter bypasses — reason about the pipeline

When a naive defence blocks `../`, you don't throw random payloads; you ask **where in the request
pipeline the filter runs relative to where decoding happens**, and you slip between the two.

**(a) Nested traversal `....//` — defeats single-pass stripping.** A very common "fix" removes the
substring `../`:

```python
cleaned = raw.replace("../", "")        # applied once, not recursively
```

Feed it `....//`. The filter finds the inner `../` and deletes it, and what is *left over* re-forms
a `../`:

```
....//        ->  (strip the ../ in the middle)  ->  ../       # survives!
....//....//....//etc/passwd  ->  ../../../etc/passwd
```

Against the portal's `/download` (which strips `../` and `..\`), a plain
`../../../etc/passwd` collapses to `etc/passwd` and 404s, but `....//....//....//etc/passwd`
collapses *back* to a working traversal:

```bash
curl -s 'http://127.0.0.1:8080/download?file=....//....//....//etc/passwd' | head
```

The lesson: a blocklist that rewrites the string is almost always bypassable because the rewrite
itself can be exploited.

**(b) URL encoding `%2e%2e%2f`.** If the filter inspects the *raw* string but the framework decodes
percent-encoding *before* building the path, encode the dots and slash:

```
../   ==  %2e%2e%2f      (also %2e%2e/ , ..%2f , ..%5c for Windows backslash)
```

```bash
curl -s 'http://127.0.0.1:8080/view?doc=%2e%2e%2f%2e%2e%2fetc/passwd' | head
```

Web servers and frameworks decode query strings once, so single URL-encoding is transparent to the
app here — useful mainly to get traversal metacharacters past an in-front filter, proxy rule, or
router that matches on the literal.

**(c) Double-URL encoding `%252e%252e%252f`.** When a front device decodes once and the back-end
app decodes *again* (classic with some proxy + app-server pairs, and historically IIS), double-encode
so the first decode yields `%2e%2e%2f` — which the filter doesn't recognise — and the second decode
yields `../`:

```
%252e%252e%252f  --decode-->  %2e%2e%2f  --decode again-->  ../
```

**(d) Overlong UTF-8.** Some decoders accept non-canonical multi-byte encodings of `.` and `/`
(e.g. `%c0%ae` for `.`, `%c0%af` or `%e0%80%af` for `/`). A strict UTF-8 decoder rejects these, but
permissive ones (notably older IIS, "Unicode"/double-decode bugs) turned them back into the ASCII
character *after* the filter had already passed the request. Worth trying against legacy stacks.

**(e) Historical null byte `%00`.** When the app appended a fixed extension —
`open(base + name + ".pdf")` — a C-string-backed API would stop at a NUL. `secret.txt%00`
truncated to `secret.txt`, cutting off `.pdf`:

```
?doc=/etc/passwd%00.pdf   ->   opened "/etc/passwd"   (pre-2012-ish PHP/C paths)
```

Patched in modern PHP (5.3.4+) and not applicable to most managed-string runtimes (Python, Java,
Node), so treat it as a legacy/CTF technique — but recognise the forced-extension pattern, because
it's the *reason* to try `....//` and encoding against those endpoints.

**(f) Absolute paths and separator swaps.** Already covered — always try `/etc/passwd` directly,
and on Windows try `\`, `/`, `..%5c`, and mixed separators, since many filters block only one form.

**Decision order in practice:** bare absolute path → plain `../../../` → `....//` → single
URL-encode → double URL-encode → overlong UTF-8 → extension/null tricks. Each step targets a
specific assumption in the defence.

### 5. Chaining — from file read to real impact

A read primitive is more than `/etc/passwd`. Methodical escalation:

1. **Disclose the application's own source.** You usually know (or can guess) the app's path —
   `/proc/self/cwd/app.py`, or relative from the document root. Reading source turns a black-box
   test white-box: it reveals other routes, the exact filter you're bypassing, and often hardcoded
   secrets.

   ```bash
   curl -s 'http://127.0.0.1:8080/view?doc=../app.py'        # portal source + BUILD_TOKEN
   ```

2. **Read config to find the *next* file.** Config files list database creds, API keys, and the
   paths of *other* sensitive files. The portal's `config.ini` (one level above the doc root)
   records a `backup_keystore` path — read the config, then read what it points to. This "read a
   file that tells you the next file to read" loop is the core of a traversal engagement.

   ```bash
   curl -s 'http://127.0.0.1:8080/download?file=....//config.ini'                 # creds + next path
   curl -s 'http://127.0.0.1:8080/view?doc=/var/backups/portal/keystore.txt'      # the pointed-to secret
   ```

3. **Harvest credentials/keys for lateral movement.** `~/.ssh/id_rsa`, `.env`, cloud credential
   files, `web.config` connection strings, session files under `/var/lib/php/sessions/` or
   `/proc/self/environ` (which can leak env-var secrets) — any of these can promote file read into
   authenticated access elsewhere.

4. **LFI-to-RCE (conceptual bridge — not this lab).** *If* the vulnerable sink **includes/executes**
   rather than merely reads (i.e. it's LFI, usually PHP `include`), the same path control becomes
   code execution:
   - **Log poisoning:** inject PHP into a value the server logs (e.g. a crafted `User-Agent`), then
     `include` the log file (`/var/log/apache2/access.log`) so the engine executes your injected
     code.
   - **`php://filter`** to base64-exfiltrate source, or `php://input`/`data://`/`expect://` wrappers
     and RFI (`allow_url_include=On`) to feed code directly.
   - **Session / upload / `/proc/self/environ`** poisoning as alternative "write a file the engine
     will later include" tricks.

   Our Flask portal `open()`s and returns bytes — it never executes them — so it stops at
   disclosure. Recognising whether the sink *reads* or *includes* tells you whether you're holding a
   disclosure bug or an RCE bug.

## Tools reference

| Tool | Role in traversal testing | One-liner |
|------|---------------------------|-----------|
| **curl** | Fire precise probes, keep metacharacters raw | `curl -s 'http://127.0.0.1:8080/view?doc=../../etc/passwd'` |
| **Burp Suite / ZAP** | Intercept, edit paths in Repeater, auto-encode in Decoder/Inspector | Send request to Repeater, toggle URL-encode on selection |
| **ffuf / wfuzz** | Fuzz the parameter *and* a traversal wordlist; filter by size/code | `ffuf -u 'http://127.0.0.1:8080/view?doc=FUZZ' -w traversals.txt -mc 200` |
| **gobuster / feroxbuster** | Find file-serving routes and hidden files | `gobuster dir -u http://127.0.0.1:8080 -w common.txt` |
| **hakrawler / katana** | Crawl to surface parameters that take filenames | `hakrawler -u http://127.0.0.1:8080` |
| **dotdotpwn** | Automated traversal fuzzer (many encodings/depths) | `dotdotpwn -m http -h 127.0.0.1 -x 8080 -f /etc/passwd` |
| **SecLists** | Ready-made traversal payload lists (`LFI/`, `Fuzzing/`) | `-w /usr/share/seclists/Fuzzing/LFI/LFI-Jhaddix.txt` |

Keep payloads **raw** — if you let `curl` or the browser URL-encode automatically when you meant to
send literal `../`, you change the test. Use `--data-urlencode`/encoding deliberately, not by
accident.

## Common pitfalls

- **Letting the client encode for you.** A browser or shell may silently normalise `../` or encode
  it. Verify the exact bytes on the wire in your proxy; traversal is byte-sensitive.
- **Counting `../` precisely.** You don't have to — overshoot. `/` has no parent, so extra segments
  are ignored. Not overshooting is a common reason a working bug "doesn't work".
- **Forgetting the absolute path.** Many joins discard the base on an absolute input; `/etc/passwd`
  with zero `../` is the fastest test and people skip it.
- **Assuming the sink executes.** Reading a `.php` file as *text* (you see the source) means
  disclosure, not RCE. Don't report code execution you didn't get — and conversely, notice when the
  sink is an `include`.
- **Testing the wrong OS's targets.** `/etc/passwd` on a Windows host just 404s. Read the `Server`/
  `X-Powered-By` headers and error messages first.
- **Over-trusting a WAF 200/403.** A 403 might be the WAF, not the app; a 200 with an empty body
  might be the app refusing. Watch response *sizes* and error text, not just status codes.
- **Blurring traversal and LFI in the report.** They have different root causes and different fixes;
  name the sink precisely.

## Detection and mitigation

Directory traversal is a solved problem *if* you stop trying to sanitise the input string and
instead constrain the **resolved** path. Defences, strongest first:

### Design the risk away — don't take a path from the user at all

- **Indirect references / allowlist by ID.** Map an opaque identifier to a server-side path:
  `?doc=7` → look up `7` in a table/whitelist → serve the known file. The user never supplies a
  path, so there is nothing to traverse. This is the single most effective fix (and ties into
  Module 12, IDOR — the lookup must also be *authorised*).
- **Strict allowlist of names.** If names must be user-facing, accept only values matching a tight
  pattern (`^[a-zA-Z0-9_-]+\.(txt|pdf)$`), reject anything containing `/`, `\`, `..`, NUL, or
  encoded equivalents, and reject absolute paths.

### If you must build a path from input — canonicalise, then verify containment

Resolve the full absolute path and confirm it is still **inside** the intended base *before*
opening. Canonicalisation must happen first, because `../` and symlinks only reveal the true target
after resolution.

```python
import os
base = os.path.realpath(DOCS_DIR)
target = os.path.realpath(os.path.join(base, user_input))
# containment check (note the trailing separator to avoid /appXYZ matching /app)
if not (target == base or target.startswith(base + os.sep)):
    abort(403)
```

Equivalents: Java `getCanonicalPath().startsWith(baseCanonical)`; .NET `Path.GetFullPath` +
`StartsWith`; Node `path.resolve` + prefix check (or `fs` with a vetted root). Use the framework's
safe helper where one exists (Flask/Werkzeug `safe_join`, `secure_filename`; Django static
handlers). **Decode fully and once to a canonical form before filtering** — never run a blocklist on
a half-decoded string, and never a single non-recursive `replace` (that's the `....//` hole).

### Contain the blast radius

- **chroot / jail / container / sandbox.** Run the file-serving component in a chroot or a minimal
  container whose filesystem contains *only* the servable documents, so even a successful traversal
  reaches nothing sensitive.
- **Least privilege.** The web process should run as an unprivileged user that cannot read
  `/etc/shadow`, other users' home dirs, private keys, or app secrets. Store secrets outside any
  web-reachable tree and readable only by the service that needs them (not the file server).
- **Separate static assets** onto a hardened server/CDN with its own locked-down root.

### Detect it

- **Log patterns / WAF signatures.** Alert on `..`, `../`, `..\`, and their encodings in request
  paths and parameters: `%2e%2e%2f`, `%2e%2e/`, `..%2f`, `..%5c`, double-encoded `%252e%252e%252f`,
  overlong `%c0%ae`/`%c0%af`, and nested `....//`/`....\/`. A WAF (ModSecurity CRS rules in the
  `930xxx` LFI/traversal family) catches the common cases — treat it as detection and
  defence-in-depth, **not** the primary control, since encoding/normalisation gaps bypass
  signatures.
- **Requests for known-sensitive filenames:** `/etc/passwd`, `win.ini`, `web.config`, `wp-config.php`,
  `id_rsa`, `.env`, `/proc/self/*` appearing in URLs are almost never legitimate traffic.
- **Application-level signals:** spikes of `404`/`403` from a single source hammering a file
  parameter; a file parameter resolving outside its base (log the *resolved* path in the containment
  check and alert when it fails); abnormal response-size variance on a download endpoint.
- **File integrity / access monitoring** (auditd, EDR) on secret paths catches the *successful* read
  that logs may miss.

## Key takeaways

- Directory traversal = untrusted input concatenated into a filesystem path with **no
  canonicalisation and no allowlist**; the result walks *out* of the intended folder and the app
  reads whatever the process can read.
- It is **file disclosure** (read), distinct from **LFI/RFI** (include/execute). Same path-control
  root cause, different sink, different impact — name it precisely.
- Discover it by finding inputs that become filenames (`file`, `doc`, `path`, `page`, `template`…)
  and whose response returns file *content*; confirm with a boring probe (`/etc/passwd`, `win.ini`).
- Payloads follow from **path resolution**, not luck: bare **absolute** path, plenty of `../`,
  then bypasses — `....//` (defeats single-pass stripping), URL and **double-URL** encoding,
  overlong UTF-8, and the historical **null-byte** extension cut — each aimed at a specific
  assumption in the filter/decoder pipeline.
- Impact comes from **chaining**: disclose source → read config → read the files config points to →
  harvest creds/keys; and conceptually, if the sink *includes* rather than *reads*, log poisoning /
  `php://filter` / wrappers turn it into **RCE**.
- Fix it by **not taking a path from the user** (indirect IDs / allowlists); failing that,
  **canonicalise then verify containment** before opening. Contain with chroot/sandbox and least
  privilege. Detect with log/WAF signatures for traversal tokens and requests for sensitive
  filenames — as defence-in-depth, not the fix.

## Further reading

- OWASP — *Path Traversal* — https://owasp.org/www-community/attacks/Path_Traversal
- OWASP Cheat Sheet Series — *File Upload* and *Input Validation* (allowlist guidance) —
  https://cheatsheetseries.owasp.org/
- OWASP WSTG — *Testing Directory Traversal / File Include* (WSTG-ATHZ-01) —
  https://owasp.org/www-project-web-security-testing-guide/
- PortSwigger Web Security Academy — *Directory traversal* —
  https://portswigger.net/web-security/file-path-traversal
- MITRE — CWE-22 (Improper Limitation of a Pathname to a Restricted Directory), CWE-23 (Relative
  Path Traversal), CWE-36 (Absolute Path Traversal), CWE-98 (PHP File Inclusion), CWE-434;
  CAPEC-126 (Path Traversal).
- MDN Web Docs — *Percent-encoding* and URL parsing.
- OWASP ModSecurity Core Rule Set — LFI/traversal rules (`REQUEST-930-APPLICATION-ATTACK-LFI`).
- Werkzeug docs — `safe_join`, `secure_filename` (why framework helpers exist).
