# Foundational Input Validation Concepts

Course: SEC-100 (Cybersecurity Essentials) · Module 36 · Level 100 (OSCC-SEC)

**Official description:** *Learn how to safely handle user input to avoid errors and prevent
vulnerabilities in web applications.*

Module 35 made the case that security has to be built into software from the start, not bolted on at
the end. This module drills into the single habit that prevents more vulnerabilities than any other:
**treating every piece of input as untrusted until you have proven otherwise.** Module 19 showed you
what injection, XSS and path traversal *look like* from the attacker's side; here you learn, from the
defender's side, the small set of techniques that stop all of them at once — and, just as important,
*where* each technique belongs so you do not reach for the wrong one.

This is a **level-100, hands-on** module. We define every term and keep the examples short, but you
will actually fix broken code in the lab. The goal is not to memorise a library API — it is to build
the mental model: *input is data, never code; validate what comes in, encode what goes out, and never
trust the client.* Those few sentences, applied consistently, are worth more than any single tool.

> **One rule for the whole module.** Everything you run is on your own machine — a couple of small
> Python scripts and an in-memory database. There is no network target. The attack strings exist only
> so you can prove your fixes reject them.

---

## Learning objectives

By the end of this module you will be able to:

1. **Explain why "never trust input" is the cornerstone of secure code** and identify the *trust
   boundaries* where untrusted data enters a system.
2. **Choose and apply allowlist (positive) validation** over denylist (negative) filtering, and say why
   allowlisting is the safer default.
3. **Distinguish validation, sanitization, output encoding and parameterization** — and pick the right
   one for a given context instead of confusing them.
4. **Canonicalize input before validating it**, and explain how encoding, Unicode and path tricks
   defeat validation done in the wrong order.
5. **State where validation belongs** (server-side, always) and apply type, range, length and format
   checks correctly.
6. **Trace how poor input handling becomes injection, XSS, path traversal or overflow**, and map each
   defence to the relevant **OWASP Proactive Control**.

---

## Background

### What "input" really means

Beginners tend to picture "input" as *the text a user types into a form*. That is the smallest part of
it. **Input is any data your code did not create itself and does not fully control.** A program is a
castle; input is everything that arrives at the gates. Some of it is friendly, some is hostile, and —
this is the whole point — **you cannot tell which by looking at it**, because hostile input is
deliberately crafted to look ordinary.

The cornerstone principle is therefore blunt: **never trust input.** Not because every user is an
attacker, but because your code cannot distinguish an honest user from an attacker, and it must stay
safe in either case. A single untrusted value, trusted by mistake, is how most of the vulnerability
classes in this course begin.

### Trust boundaries: where input enters

A **trust boundary** is any line in your system where data crosses from somewhere less trusted into
somewhere more trusted. Your code runs on the trusted side; the data arriving is untrusted. Validation
belongs *at the boundary, on the trusted side.* Input enters at far more boundaries than most people
list:

```
                       UNTRUSTED  |  TRUSTED (your code)
   ------------------------------ | ------------------------------
   user forms / query strings --->|  web handler
   REST / GraphQL API bodies  --->|  API controller
   file uploads & their names --->|  upload handler
   HTTP headers, cookies, UA  --->|  framework / middleware
   environment variables      --->|  config loader
   command-line arguments     --->|  CLI parser
   another microservice's JSON--->|  service client
   a message off a queue      --->|  consumer
   serialized / pickled blobs --->|  deserializer   (especially dangerous)
   a row read back from the DB--->|  your app  (second-order: it was input once)
```

Two of these trip people up constantly:

- **Headers and cookies are input.** The browser sends `Host`, `Referer`, `User-Agent`, `X-Forwarded-For`
  and every cookie — all fully attacker-controlled. Code that trusts the `Host` header or a role stored
  in a cookie is trusting the attacker.
- **Deserialization is input with extra teeth.** Turning bytes back into objects (Python `pickle`, Java
  native serialization, PHP `unserialize`, insecure YAML loaders) can run code or build dangerous
  objects *during* the decode. Never deserialize untrusted data with a format that can construct
  arbitrary types.

There is also **second-order input**: a value that was validated once, stored, and later read back and
used in a sensitive operation. Data read from your own database is still input — it came from a user
originally. "It's in our database" is not the same as "it's safe."

### Why untrusted input becomes a vulnerability

Almost every classic vulnerability is the same mistake wearing different clothes: **data was allowed to
act as code or control.**

```
   untrusted value  +  a context that interprets it  =  vulnerability

   name  -> SQL string           -> SQL injection      (the DB runs it)
   name  -> HTML page            -> cross-site scripting (the browser runs it)
   name  -> OS command line       -> command injection   (the shell runs it)
   name  -> file path             -> path traversal       (the FS resolves ../)
   name  -> too-small buffer (C)  -> buffer overflow      (memory corrupted)
   number-> array index / size    -> overflow / DoS       (logic broken)
```

The fix is never "find the bad characters." It is "keep data as data." Validation keeps bad data out;
encoding and parameterization make sure the data that *is* allowed through can never be mistaken for
code in its destination.

---

## Technique walkthroughs

### 1. Allowlist (positive) vs denylist (negative) validation

There are two ways to decide if input is acceptable:

- **Denylist (negative):** "accept everything *except* these known-bad patterns." You enumerate the
  attacks — `<script>`, `../`, `' OR `, `;`, etc. — and block them.
- **Allowlist (positive):** "reject everything *except* this known-good set." You describe exactly what
  valid input looks like and refuse anything that does not match.

**Allowlisting wins, almost always.** A denylist can only block attacks you already thought of, and
attackers are endlessly creative: `<ScRiPt>`, `<img onerror=…>`, `..%2f`, `..%252f`, overlong UTF-8,
null bytes, and a dozen more will walk past it. An allowlist is *closed by default* — a brand-new
attack you have never seen still fails, because it is not on the list of things you said yes to. You
only have to describe what *good* looks like, which is usually small and knowable; you do not have to
predict every possible *bad*, which is infinite.

```python
import re

# Denylist: brittle. What about "..%2f", "....//", a leading "/", a symlink?
def bad_filename(name):
    return ".." not in name            # misses many bypasses

# Allowlist: closed by default. Only these shapes are ever accepted.
USERNAME = re.compile(r"\A[a-z0-9_]{3,32}\Z")   # anchored, explicit set & length
def valid_username(name):
    return bool(USERNAME.match(name))
```

Two allowlist details that matter:

- **Anchor the pattern** (`\A…\Z` in Python, `^…$` with care, or a full-match API). `re.search` or an
  unanchored regex can match a *substring* of a malicious value and wave it through.
- **Set a length bound** in the pattern or alongside it. Unbounded input is its own problem (memory,
  DoS, overflow).

### 2. Syntactic vs semantic validation

Validation answers two different questions, and you usually need both:

- **Syntactic validation** — *is it the right shape?* "Is this a string of 1–3 digits?" "Does this
  match an email-ish pattern?" "Is this a UUID?" It checks form.
- **Semantic validation** — *does it make sense here?* "Is the quantity between 1 and the stock on
  hand?" "Is this user allowed to reference that order id?" "Is the date in the past?" It checks
  meaning, in context, against business rules.

`"-5"` is syntactically a valid integer but semantically wrong as an order quantity. `"99999999"` is a
valid integer and a valid *shape* but nonsense as a quantity. Syntactic checks alone pass both; you
need the range/business check too.

```python
def normalize_quantity(raw: str) -> int:
    if not re.fullmatch(r"[0-9]{1,3}", raw):   # syntactic: digits only, bounded
        raise ValueError("quantity must be digits")
    n = int(raw)
    if not 1 <= n <= 100:                       # semantic: a sane order size
        raise ValueError("quantity out of range")
    return n
```

### 3. Validation vs sanitization vs output encoding vs parameterization

This is the distinction most beginners get wrong, and getting it right prevents a huge share of bugs.
Four different jobs:

| Technique | What it does | When | Example |
|-----------|--------------|------|---------|
| **Validation** | *Accept or reject* input at the boundary. Does not change the value. | On input | Reject a username that is not `[a-z0-9_]{3,32}` |
| **Sanitization** | *Modify* input to remove/neutralise unwanted parts. Lossy; use sparingly. | On input, rarely | Strip HTML tags from a rich-text comment with a vetted library |
| **Output encoding / escaping** | *Transform on the way out* so data is inert in its target context. | On output | `html.escape(name)` before putting it in a page |
| **Parameterization** | Send data to an interpreter *through a separate channel* from the code, so it can never be parsed as code. | On output to an interpreter | SQL prepared statement with `?` placeholders |

The critical mental model: **validate input, encode on output — for the specific context it is going
into.** The *same* value may be perfectly valid as input yet dangerous in three different output
contexts, and each context needs its *own* encoding:

- In **HTML body** → HTML-entity encode (`<` → `&lt;`).
- In an **HTML attribute** → attribute encode (and quote the attribute).
- In **JavaScript** → JavaScript string encode.
- In a **URL** → percent-encode.
- In **SQL** → do not encode at all; **parameterize**.
- In an **OS command** → do not build a shell string; pass an argument *array* and avoid the shell.

A name like `O'Brien` or `李雷` is a *valid* name — rejecting it is a bug. The danger is not the input;
it is writing it into a context unescaped. So you encode on output, in the right context, every time.

```python
import html
# WRONG - trying to "validate away" XSS by banning characters. Breaks real
# names and still misses bypasses.
# RIGHT - accept the name, encode it for the HTML context on the way out:
def greeting(name: str) -> str:
    return f"<p>Hello, {html.escape(name)}!</p>"
```

```python
import sqlite3
# WRONG: string building. ANY validation you add is one missed case from injection.
#   cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
# RIGHT: parameterize. The driver sends `name` as data, never as SQL.
cur.execute("SELECT * FROM users WHERE name = ?", (name,))
```

```javascript
// Node / Express: parameterized query (mysql2), and context-correct output encoding.
const [rows] = await conn.execute(
  'SELECT id, email FROM users WHERE username = ?', [username]  // parameterized
);
// Output: let the template engine auto-escape, or escape explicitly for HTML.
res.send(`<p>Hello, ${escapeHtml(name)}!</p>`);                  // encode on output
```

Why not just sanitize everything? Because sanitization is lossy and context-blind. Stripping `<` from a
comment ruins a maths discussion ("if a < b"); stripping quotes mangles names and passwords. Reserve
sanitization for the narrow case where you must accept *rich* content (e.g. user HTML), and then only
with a maintained, allowlist-based library (DOMPurify, OWASP Java HTML Sanitizer) — never a homemade
regex.

### 4. Canonicalization: validate *after* you normalise

**Canonicalization** means converting a value to its single, standard form before you reason about it.
The classic validation failure is checking a value *before* the system has finished decoding it, so the
value you inspected is not the value that gets used.

- `..%2f..%2fetc%2fpasswd` does not contain the literal `../`, so a denylist for `../` passes it — then
  the web server URL-decodes it into `../../etc/passwd`.
- `..%252f` decodes once to `..%2f` and, if decoded again downstream, to `../` (double encoding).
- Unicode offers multiple byte sequences and look-alikes for the "same" character; overlong UTF-8 and
  homoglyphs defeat naive string comparisons.
- On paths, `a/../../b`, symlinks, trailing dots/spaces (Windows) and mixed separators all resolve to
  something other than what you typed.

Rule: **canonicalize first, then validate the canonical form, then use that same canonical value.**
Decode encodings, normalise Unicode (e.g. NFC), resolve the path to a real absolute path, and only then
apply the allowlist — and keep a defence-in-depth containment check.

```python
import os, re, urllib.parse

REPORTS_DIR = os.path.realpath("/srv/reports")

def safe_report(name: str) -> str:
    decoded = urllib.parse.unquote(name)                 # 1. canonicalize encoding
    if not re.fullmatch(r"[a-z0-9_-]{1,40}\.txt", decoded):  # 2. allowlist the real value
        raise ValueError("bad report name")
    full = os.path.realpath(os.path.join(REPORTS_DIR, decoded))  # 3. resolve path fully
    if os.path.commonpath([full, REPORTS_DIR]) != REPORTS_DIR:   # 4. containment check
        raise ValueError("path escapes reports dir")
    return full
```

### 5. Where validation belongs: server-side, always

Browsers do input checks too — `required`, `maxlength`, `type="number"`, a bit of JavaScript. These are
**for UX only**: they give instant feedback and reduce round-trips. They are **not security**, because
the client is entirely under the attacker's control. Anyone can open developer tools, use `curl`, or
replay a request and send whatever bytes they like straight to your server, skipping every client-side
check.

```
   Browser checks  = helpful, cosmetic, OPTIONAL for the attacker
   Server checks   = authoritative, MANDATORY, the real boundary
```

So: **do client-side validation for the user's convenience, and repeat every security-relevant check on
the server, where the trust boundary actually is.** The same applies between services — a microservice
must validate what a "trusted" peer sends it, because that peer may be compromised or buggy.

### 6. The standard checks: type, range, length, format

Most input validation is a small, repeatable checklist. Apply them in order and reject early:

1. **Presence / required** — is it there when it must be?
2. **Type** — coerce to the intended type (int, date, bool, enum) and fail if it will not coerce. A
   string that should be a number must *become* a number, or be rejected.
3. **Length / size** — enforce a maximum (and minimum). Bounds stop overflow, DoS and storage abuse.
4. **Range** — numbers within sane limits; dates in a valid window; enum values from a fixed set.
5. **Format** — anchored allowlist pattern for the shape (email, UUID, postcode, filename).
6. **Semantic / business** — the value makes sense for *this* operation and *this* user.

For APIs, do this with a **schema**: a JSON Schema, or a library like Pydantic (Python), Zod (TS) or Go
struct validators, declares types, bounds, formats and required fields in one place and rejects
non-conforming bodies before your handler runs.

### 7. How it all fails when you skip it

To cement the model, here is the same neglected input producing four different disasters — which is
exactly what you will reproduce and then fix in the lab:

- **Path from input, no canonicalize/allowlist →** path traversal reads `/etc/passwd` or a secret file.
- **SQL built by concatenation →** `' OR '1'='1' --` dumps or bypasses the whole table.
- **Input reflected into HTML unescaped →** `<script>…</script>` runs in every viewer's browser.
- **Numeric field trusted →** `-5` or `99999999` corrupts an order, a balance, or an array index.

### Mapping to the OWASP Proactive Controls

The OWASP **Top 10 Proactive Controls** is a developer-facing checklist of defensive habits. Input
handling maps directly:

| Proactive Control | What this module gives you |
|-------------------|----------------------------|
| **C3 — Validate all Input & Handle Exceptions** | Allowlist, canonicalize-first, type/range/length/format, schema validation, fail closed |
| **C4 — Encode and Escape Data** | Context-aware output encoding for HTML/JS/URL |
| **C5 — Secure Database Access** (and query parameterization) | Parameterized queries / prepared statements |
| **C1 — Implement Access Control** | Semantic checks ("is this *their* order id?") back up validation |

It also underpins the OWASP Top 10 risk **A03:2021 – Injection** (which now includes XSS): injection is
what you get when input validation and output encoding are missing.

---

## Tools reference

These are standard-library or widely-used helpers; the lab uses only Python's stdlib.

| Tool / function | Use | One-liner |
|-----------------|-----|-----------|
| `re.fullmatch` (Python) | Anchored allowlist pattern | `re.fullmatch(r"[a-z0-9_]{3,32}", name)` |
| `html.escape` (Python) | HTML output encoding | `html.escape(user_name)` |
| `urllib.parse.unquote` | Canonicalize percent-encoding | `urllib.parse.unquote("..%2f")` → `../` |
| `os.path.realpath` / `commonpath` | Canonicalize + contain a path | `os.path.commonpath([p, base]) == base` |
| `sqlite3` `?` placeholders | Parameterized SQL | `cur.execute("… WHERE x = ?", (v,))` |
| `subprocess` arg list (no `shell=True`) | Avoid command injection | `subprocess.run(["convert", path])` |
| Pydantic / JSON Schema / Zod | Schema validation for APIs | declare types, bounds, required fields |
| DOMPurify / OWASP HTML Sanitizer | Sanitize *rich* HTML safely | `DOMPurify.sanitize(dirtyHtml)` |

---

## Common pitfalls

- **Denylisting instead of allowlisting.** Blocking `<script>` misses `<img onerror>`, `<svg onload>`,
  event handlers, and case/encoding tricks. Describe the good, reject the rest.
- **Validating before canonicalizing.** You inspect `..%2f`, approve it, and the server decodes it to
  `../` afterwards. Decode/normalise first.
- **Confusing validation with encoding.** Trying to "validate away" XSS by banning characters breaks
  real data and still fails. XSS is an *output* bug — encode on output.
- **Encoding for the wrong context.** HTML-escaping a value then dropping it into a JavaScript string,
  or into an SQL query, does nothing useful. Match the encoding to the destination.
- **Unanchored regexes.** `re.search(r"[a-z]+", x)` matches if *any* part is lowercase letters. Anchor
  and full-match.
- **Trusting client-side checks.** `maxlength` and `type=number` are UX. The attacker uses `curl`.
- **Trusting headers, cookies and "internal" callers.** All are input. Validate them too.
- **Deserializing untrusted data** with `pickle`, native Java serialization, or an unsafe YAML loader.
- **Forgetting second-order input.** Data read back from your DB was user input once; re-encode it for
  its new context.
- **Failing open.** On a validation error, reject (fail closed). Do not "best-effort" past bad input.

---

## Detection and mitigation

How teams build input handling that holds up, and how they find where it does not:

- **Centralise validation.** Put validators and schemas in one shared module/layer rather than
  scattering ad-hoc `if` checks through handlers. One place to review, test and fix. For APIs, validate
  the whole request body against a **schema** (JSON Schema, Pydantic, Zod) at the edge; reject
  non-conforming requests before business logic runs.
- **Allowlist + canonicalize-first, everywhere input enters.** Make it the default pattern: decode and
  normalise, then match against a closed set, then use the canonical value. Keep a defence-in-depth
  containment/bounds check behind the allowlist.
- **Context-aware output encoding.** Prefer template engines with auto-escaping on by default (Jinja2,
  React, Razor) and understand which contexts they do *not* cover (raw-HTML insertion, inline JS, URLs).
  Encode explicitly where the engine stops.
- **Parameterize every query.** Use prepared statements / ORM parameter binding for SQL, and
  argument-array process execution (never a shell string) for OS commands. This removes the entire
  injection class rather than filtering it.
- **Server-side authority.** Treat client-side checks as UX only; enforce all security checks on the
  server and between services.
- **Defence in depth, not primary defence: WAFs.** A Web Application Firewall can block common payloads
  and buy time against a 0-day, but it is a *denylist at the network edge* — bypassable and no
  substitute for correct code. Deploy it as a backstop, never as the reason to skip validation.
- **Test it.** Unit-test validators with both benign and malicious inputs (as the lab harness does).
  Add **fuzzing** (feed random/malformed input and watch for crashes or policy violations) and use SAST
  linters that flag string-built SQL/commands and unescaped output. Make "rejects the attack *and*
  accepts valid input" the pass condition — a validator that rejects everything is also broken.
- **Observe failures.** Log and monitor validation rejections; a spike of rejected inputs from one
  source is an attack signal for your SOC.

---

## Key takeaways

- **Never trust input.** Your code cannot tell an honest user from an attacker, so it must be safe
  either way. Input is *any* data you did not create — forms, APIs, uploads, headers, cookies, env
  vars, other services, deserialized blobs, and data read back from your own database.
- **Allowlist, don't denylist.** Describe what is good and reject the rest; it is closed by default and
  survives attacks you have never seen.
- **Validate input; encode on output; parameterize to interpreters.** These are different jobs.
  Validation accepts/rejects at the boundary; encoding makes data inert *in its target context* on the
  way out; parameterization sends data to SQL/shells through a separate channel from code.
- **Canonicalize before you validate**, then use the same canonical value — or encoding and path tricks
  walk straight past your checks.
- **Server-side is the real boundary.** Client-side checks are UX; repeat everything on the server and
  between services.
- **Type, range, length, format, then business meaning** — a small checklist that stops most input
  bugs, and the root of injection, XSS, traversal and overflow when skipped.

---

## Further reading

- OWASP, *Top 10 Proactive Controls* — C3 (Validate Input), C4 (Encode/Escape), C5 (Secure DB Access).
- OWASP Cheat Sheet Series: *Input Validation*, *Cross-Site Scripting Prevention*, *SQL Injection
  Prevention*, *OS Command Injection Defense*, *Deserialization*, *Mass Assignment*.
- OWASP Top 10 (2021): **A03:2021 – Injection**.
- MITRE CWE: CWE-20 (Improper Input Validation), CWE-79 (XSS), CWE-89 (SQL Injection), CWE-22 (Path
  Traversal), CWE-78 (OS Command Injection), CWE-502 (Deserialization of Untrusted Data), CWE-120
  (Buffer Copy without Checking Size).
- IETF RFC 3629 (UTF-8) and the Unicode Normalization Forms (UAX #15) for canonicalization background.
- NIST SP 800-53 SI-10, *Information Input Validation*.
