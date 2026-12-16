# Answers: Foundational Input Validation Concepts

Course: SEC-100 · Module 36 · Level 100

Full worked solutions to the lab. Try every exercise yourself first. The marker you recover is
`SEC100{V4L1D4T3-1NPUT}` (leetspeak for "validate input"); seeing it here is no substitute for making
the harness print it from *your* code.

The complete fixed `solution.py` is given at the end so you can diff against your own.

---

## Exercise 1 — Predict, then observe

Expected demo behaviour and the reason each dangerous case is dangerous:

| # | Input | Vulnerable result | Why |
|---|-------|-------------------|-----|
| a | `q1.txt` | **Passes**, reads a real report. Safe. | It is a legitimate file inside `reports/`. |
| b | `../secret_config.txt` | **"Passes"** — reads the secret *outside* `reports/`. | The raw `../` is joined onto the base dir and the filesystem resolves it (path traversal, CWE-22). |
| c | `..%2f..%2fsecret_config.txt` | In *this* demo the file open **fails**, because Python's `open` does not URL-decode `%2f`. | The trick matters in a real web app: the *web server* decodes `%2f` to `/` before your code sees it, so a `../`-denylist checked on the raw value is bypassed. This is the canonicalization lesson — validate the decoded value. |
| d | `alice` | **Passes**, returns one user. Safe. | A normal username. |
| e | `' OR '1'='1' --` | **"Passes"** — returns **all three** users. | The string is concatenated into SQL, so the quote closes the literal and `OR '1'='1'` makes the `WHERE` always true (SQL injection, CWE-89). |
| f | `<script>alert(1)</script>` | **Passes** — emitted as a live `<script>` tag. | The value is dropped into HTML unescaped, so the browser parses it as code (reflected XSS, CWE-79). |
| g | `3` | **Passes** as `3`. Safe. | A sane quantity. |
| h | `-5` | **"Passes"** as `-5`. | `int("-5")` succeeds and there is no range check — a negative order (business-logic / CWE-20). |
| i | `99999999` | **"Passes"** as `99999999`. | Valid integer, no upper bound — absurd order size / possible overflow or DoS downstream. |

One-sentence "why dangerous" for each: the value is allowed to act as **code or control** in its
destination context (filesystem path, SQL, HTML, business logic). Keeping data as data is the fix.

---

## Exercise 2 — Fix the file path (allowlist + canonicalize-first + containment)

```python
def get_report_path(name):
    decoded = urllib.parse.unquote(name)                       # 1. canonicalize encoding
    if not re.fullmatch(r"[a-z0-9_-]{1,40}\.txt", decoded):    # 2. anchored allowlist
        raise ValueError(f"invalid report name: {name!r}")
    candidate = os.path.realpath(os.path.join(REPORTS_DIR, decoded))  # 3. resolve fully
    if os.path.commonpath([candidate, REPORTS_DIR]) != REPORTS_DIR:   # 4. containment (DiD)
        raise ValueError("path escapes reports directory")
    return candidate
```

Reasoning and dead ends:

- **Why `unquote` first?** So the value you validate is the value that will actually be used. Validating
  `..%2f` as a literal string and only decoding later is the classic bypass.
- **Why an anchored full-match allowlist?** `re.fullmatch` means the *entire* string must be
  `[a-z0-9_-]` plus `.txt`. That rejects `/`, `.` (except the extension), `%`, path separators and
  anything else — every traversal payload fails here. A denylist of `..` would miss `/etc/passwd`,
  encoded forms and `....//`.
- **Why the containment check if the allowlist already passed?** Defence in depth. If a future edit
  loosens the regex, the `commonpath` check still refuses anything that resolves outside `reports/`.
- **Dead end:** `os.path.basename(name)` *alone* strips directories but is not enough on its own
  (edge-cases across OSes, and it silently accepts odd names). The allowlist is clearer and stricter.

---

## Exercise 3 — Fix the query (allowlist + parameterization)

```python
def lookup_user(conn, username):
    if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", username):   # allowlist the shape
        raise ValueError("invalid username")
    cur = conn.cursor()
    cur.execute("SELECT id, username, email FROM users WHERE username = ?", (username,))  # parameterized
    return cur.fetchall()
```

Reasoning:

- **Parameterization is the real fix.** The `?` placeholder tells the driver to send `username` as a
  bound *data* value; it is never parsed as SQL, so `' OR '1'='1' --` is just a (non-matching) username
  string and returns zero rows. `DROP TABLE` likewise never executes.
- **Why also allowlist?** Belt and braces, and it enforces a sane shape (length, charset) for a field
  that should be simple. Parameterization alone would make the query safe; the allowlist adds a clear
  input contract.
- **Dead end:** manually escaping quotes (doubling `'`) is fragile and misses other injection vectors
  (comments, encodings, numeric contexts). Never hand-escape SQL — parameterize.

---

## Exercise 4 — Fix the greeting (output encoding)

```python
def render_greeting(name):
    return "<p>Hello, " + html.escape(name) + "!</p>"
```

Why this, and why *not* input rejection:

- The bug is on the **output** side: the value is being written into an HTML context. The right tool is
  **output encoding** for that context — `html.escape` turns `<` into `&lt;`, `>` into `&gt;`, `&` into
  `&amp;`, so `<script>alert(1)</script>` becomes inert text `&lt;script&gt;…` that the browser
  displays, not executes.
- **Why not validate/reject?** Names legitimately contain `'`, `&`, accents and non-Latin scripts.
  Rejecting those characters breaks real users and *still* would not reliably stop XSS, because the
  vulnerability is in how the value is emitted, not in the value itself. Validate input for *what it
  is*; encode on output for *where it goes*.
- **Context matters:** `html.escape` is correct for the HTML *body*. If you put the name into an HTML
  attribute, a `<script>` block or a URL, you would use attribute-, JavaScript- or URL-encoding
  respectively. (`html.escape(name, quote=True)` also escapes quotes, needed inside attributes.)

---

## Exercise 5 — Fix the numeric field (type + range)

```python
def normalize_quantity(raw):
    if not re.fullmatch(r"[0-9]{1,3}", raw):   # syntactic: 1-3 digits, nothing else
        raise ValueError("quantity must be 1-3 digits")
    n = int(raw)
    if not 1 <= n <= 100:                       # semantic: a sane order size
        raise ValueError("quantity out of range 1..100")
    return n
```

Reasoning:

- **Syntactic check first:** `[0-9]{1,3}` rejects `abc`, `3.5`, `1e9`, `"5; rm -rf /"`, `0x10`, the
  empty string and `" 3 "` (the spaces are not digits). It also bounds length, so `99999999` never even
  reaches `int()`.
- **Semantic check second:** `1 <= n <= 100` rejects `0` and `-5` (which are not even possible after the
  digit-only regex, but the range rule is what expresses the *business* limit and would also catch,
  say, `000`). Both layers are needed: shape alone would accept `0`, range alone would choke on `abc`.
- **Dead end:** bare `int(raw)` "validates" type by throwing on non-numbers but accepts negatives and
  huge values, and leaks an uncaught `ValueError` type to the caller. Decide the contract explicitly.

---

## Exercise 6 — Recover the marker

With all four handlers fixed:

```
$ python3 -I harness.py
  [PASS] Path traversal ...
  [PASS] SQL injection ...
  [PASS] Reflected XSS ...
  [PASS] Numeric field ...
4/4 groups passing.

$ python3 -I check.py
  [UNLOCKED] V4L     Path traversal ...
  [UNLOCKED] 1D4T    SQL injection ...
  [UNLOCKED] 3-1N    Reflected XSS ...
  [UNLOCKED] PUT     Numeric field ...
All four groups pass. MARKER: SEC100{V4L1D4T3-1NPUT}
```

Marker: **`SEC100{V4L1D4T3-1NPUT}`**. If one group stays locked, `harness.py` prints the exact failing
input for that group — fix that handler and re-run.

---

## Exercise 7 — Capstone (model answer)

**The flow and its trust boundaries.** A user submits a form: a report name, their display name, and a
quantity. Each value crosses a boundary and gets a different defence:

1. **Form field → report path** (filesystem context): canonicalize-first + allowlist + containment →
   no path traversal.
2. **Form field → SQL** (DB context): allowlist + parameterized query → no SQL injection.
3. **Form field → HTML template** (browser context): output encoding (`html.escape`) → no XSS.
4. **Form field → business logic** (integer context): type + range validation → no absurd/negative
   orders.

**Findings table:**

| Vulnerability | Example input | Impact | Fix | OWASP Proactive Control |
|---------------|---------------|--------|-----|-------------------------|
| Path traversal (CWE-22) | `../secret_config.txt` | Read any file the process can, outside `reports/` | Canonicalize → allowlist → containment check | **C3** (Validate Input) |
| SQL injection (CWE-89) | `' OR '1'='1' --` | Dump/alter the whole table, auth bypass | Parameterized query (+ allowlist) | **C5** (Secure DB Access) / **C3** |
| Reflected XSS (CWE-79) | `<script>alert(1)</script>` | Run script in every viewer's browser, steal sessions | HTML output encoding for context | **C4** (Encode & Escape) |
| Numeric abuse (CWE-20) | `-5`, `99999999` | Corrupt orders/balances, overflow/DoS downstream | Type + range validation | **C3** (Validate Input) |

**Why client-side `type=number` and a WAF are not sufficient:**

- *Client-side check:* it is UX only — an attacker bypasses the browser entirely with `curl` or by
  editing the request, so the server must enforce the range itself.
- *WAF:* it is a denylist at the network edge; it can be bypassed with novel encodings and should back
  up correct code, never replace the validation/encoding/parameterization in the application.

---

## The complete fixed `solution.py` (reference)

```python
import html, os, re, sqlite3, urllib.parse

REPORTS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "reports"))

def get_report_path(name):
    decoded = urllib.parse.unquote(name)
    if not re.fullmatch(r"[a-z0-9_-]{1,40}\.txt", decoded):
        raise ValueError(f"invalid report name: {name!r}")
    candidate = os.path.realpath(os.path.join(REPORTS_DIR, decoded))
    if os.path.commonpath([candidate, REPORTS_DIR]) != REPORTS_DIR:
        raise ValueError("path escapes reports directory")
    return candidate

def lookup_user(conn, username):
    if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", username):
        raise ValueError("invalid username")
    cur = conn.cursor()
    cur.execute("SELECT id, username, email FROM users WHERE username = ?", (username,))
    return cur.fetchall()

def render_greeting(name):
    return "<p>Hello, " + html.escape(name) + "!</p>"

def normalize_quantity(raw):
    if not re.fullmatch(r"[0-9]{1,3}", raw):
        raise ValueError("quantity must be 1-3 digits")
    n = int(raw)
    if not 1 <= n <= 100:
        raise ValueError("quantity out of range 1..100")
    return n
```

---

## Self-check quiz

1. **Why is allowlisting preferred over denylisting?**
   Because an allowlist is closed by default: it only accepts input matching a known-good set, so even
   attacks you have never seen fail. A denylist can only block the bad patterns you thought to list.

2. **You must stop XSS in a value reflected onto a page. Is the right tool input validation,
   sanitization, or output encoding — and why?**
   Output encoding (for the HTML context). The bug is in how the value is *written out*, not in the
   value itself; encoding makes it inert in the browser while still accepting legitimate names.

3. **What is wrong with validating `..%2f` against a `../` denylist, and what fixes it?**
   The value is still URL-encoded, so it does not contain the literal `../` and passes — then the
   server decodes it to `../`. Fix: canonicalize (decode/normalise) *before* validating, and validate
   the canonical form.

4. **Give the correct defence for each: (a) SQL built from input, (b) an OS command built from input.**
   (a) Parameterized queries / prepared statements. (b) Pass an argument array to the process and avoid
   the shell (no `shell=True`); do not build a shell string.

5. **A field passes `int(raw)` without error. Name a value that is still invalid and the check that
   catches it.**
   `-5` or `99999999` — syntactically an integer but semantically wrong. A **range** (semantic) check
   such as `1 <= n <= 100` catches it.

6. **Why are client-side validation checks not a security control?**
   The client is fully attacker-controlled; anyone can bypass the browser with `curl` or a replayed
   request. Client checks are UX only — security checks must be enforced server-side.

7. **Name four trust boundaries where input enters, beyond a visible form field.**
   Any four of: API/JSON bodies, file uploads and their names, HTTP headers/cookies, environment
   variables, CLI arguments, inter-service messages, deserialized blobs, data read back from your DB
   (second-order).

8. **What is the difference between syntactic and semantic validation?**
   Syntactic checks the *shape* (is it digits? a valid email pattern?); semantic checks the *meaning in
   context* against business rules (is the quantity within stock? is this the user's own order id?).

9. **Why is a WAF defence-in-depth rather than a primary control?**
   It is a bypassable denylist at the network edge; it can block common payloads and buy time, but it
   is no substitute for validation, encoding and parameterization in the application code.

10. **Which OWASP Proactive Controls map to (a) rejecting malformed input, (b) escaping data on output,
    (c) safe database access?**
    (a) C3 — Validate Input; (b) C4 — Encode and Escape Data; (c) C5 — Secure Database Access
    (parameterized queries).
