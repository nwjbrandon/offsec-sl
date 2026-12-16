# Answers: Software Engineering Security

Course: SEC-100 (Cybersecurity Essentials) · Module 35 · Level 100

Worked solutions for every lab exercise, with the reasoning and the fixes. Everything was produced
offline with the standard library against `../lab/`. Try each exercise yourself before reading on.

A full run that passes all five graded checks ends with:

```
[1/5] CWE mapping ............. PASS
[2/5] Recovered marker ........ PASS
[3/5] Fixed code .............. PASS
[4/5] Dependencies ............ PASS
[5/5] Security test ........... PASS  (2 test(s))

Score: 5/5
```

A `submission.json` that passes checks 1-2:

```json
{
  "cwe_map": {
    "sql_injection": "CWE-89",
    "command_injection": "CWE-78",
    "hardcoded_secret": "CWE-798",
    "weak_hash": "CWE-327",
    "code_injection": "CWE-95",
    "xss": "CWE-79",
    "insecure_deserialization": "CWE-502"
  },
  "recovered_secret": "m35-lab-secret-7f3a9c21"
}
```

---

## Exercise 1 — Baseline scan and read-through

```bash
cd ../lab
python3 scan.py app/app.py
```

```
app/app.py: 9 finding(s)
  line  23  R-SEC   CWE-798  hardcoded secret in API_KEY
  line  24  R-SEC   CWE-798  hardcoded secret in SESSION_SECRET
  line  32  R-SQL   CWE-89   SQL query built by string concatenation/format
  line  39  R-SQL   CWE-89   SQL query built by string concatenation/format
  line  45  R-CMD   CWE-78   subprocess call with shell=True
  line  50  R-HASH  CWE-327  weak hash hashlib.md5()
  line  55  R-EVAL  CWE-95   use of eval()
  line  60  R-XSS   CWE-79   HTML built from unescaped data in a return
  line  65  R-DESER CWE-502  unsafe pickle.loads()
```

**9 findings across 7 vulnerability classes.** Two classes appear twice: SQL injection shows up in both
`get_user` (string concatenation) and `search_notes` (`%`-format), and the hardcoded-secret rule fires on
both `API_KEY` and `SESSION_SECRET`. The scanner is a fast first pass; Exercise 2 is the actual review.

## Exercise 2 — Manual review: find and classify every flaw

| Function | Line | What's wrong | CWE | Fix |
|---|---|---|---|---|
| `get_user` | 32 | username concatenated into SQL → **SQL injection** | **CWE-89** | parameterized query |
| `search_notes` | 39 | search term `%`-formatted into SQL → SQL injection | CWE-89 | parameterized query |
| `ping_host` | 45 | `shell=True` with user host → **command injection** | **CWE-78** | argument list, no shell |
| `hash_password` | 50 | `hashlib.md5` for a password → **weak crypto** | **CWE-327** | `pbkdf2_hmac` + salt |
| `calculate` | 55 | `eval()` on user string → **code injection** | **CWE-95** | `ast.literal_eval` |
| `greet` | 60 | name concatenated into HTML → **XSS** | **CWE-79** | `html.escape` |
| `load_session` | 65 | `pickle.loads` of a cookie → **insecure deserialization** | **CWE-502** | `json.loads` |
| module top | 23-24 | `API_KEY`, `SESSION_SECRET` literals → **hardcoded secrets** | **CWE-798** | `os.environ` |

Fill those seven CWEs into `cwe_map`. `check.py` accepts `"CWE-89"` or `89`.

## Exercise 3 — Recover the planted secret marker

Reading the module constants (or the R-SEC findings) shows two secrets. The one labelled as the lab
marker in the comment on line 24 is:

```
SESSION_SECRET = "m35-lab-secret-7f3a9c21"   # <-- the planted marker to recover
```

Put `m35-lab-secret-7f3a9c21` in `recovered_secret`. This is exactly why committed secrets are dangerous:
anyone who can read the source reads the secret — which is why the fix is to load it from the environment
and to **rotate** any secret that was ever committed.

## Exercise 4 — Fix every flaw

Create `app/app_fixed.py`. A clean reference version (fixes the *class* in each case, keeps the same
function names and legitimate behaviour):

```python
"""userservice - secure version."""

import ast
import hashlib
import html
import json
import os
import sqlite3
import subprocess

API_KEY = os.environ.get("API_KEY", "")            # no secrets in source
SESSION_SECRET = os.environ.get("SESSION_SECRET", "")
DB_PATH = os.environ.get("DB_PATH", "notes.db")


def get_user(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT id, name, role FROM users WHERE name = ?", (username,))   # CWE-89
    return cur.fetchone()


def search_notes(conn, term):
    cur = conn.cursor()
    cur.execute("SELECT id, title FROM notes WHERE body LIKE ?", ("%" + term + "%",))  # CWE-89
    return cur.fetchall()


def ping_host(host):
    return subprocess.check_output(["ping", "-c", "1", host])     # CWE-78: no shell


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)                                 # CWE-327: slow salted KDF
    return salt + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


def calculate(expression):
    return ast.literal_eval(expression)                           # CWE-95: literals only


def greet(name):
    return "<h1>Hello " + html.escape(name) + "</h1><p>Welcome back.</p>"  # CWE-79


def load_session(blob):
    return json.loads(blob)                                       # CWE-502: data-only format


def connect():
    return sqlite3.connect(DB_PATH)
```

Confirm it is clean:

```bash
python3 scan.py app/app_fixed.py      # -> 0 findings - clean
```

**Why these fixes, not shortcuts.** Parameterizing keeps *code and data in separate channels*, so a quote
in the username can never become SQL — escaping quotes by hand is fragile and still fails on other
payloads. `ping` with an argument list means there is no shell to interpret `;` or `|`. `html.escape`
encodes for the HTML context so `<script>` renders as text. `pbkdf2_hmac` is slow and salted, so a stolen
hash is expensive to crack and identical passwords get different hashes. `json.loads` cannot execute code
the way `pickle` can. Secrets from `os.environ` keep them out of source control entirely.

## Exercise 5 — Dependency check and pin-up

```bash
python3 depcheck.py app/requirements.txt
```

```
app/requirements.txt: 2 vulnerable dependency(ies)
  requests==2.19.1  CVE-2018-18074 (CWE-200)  -> upgrade to >= 2.20.0
  PyYAML==5.3.1  CVE-2020-14343 (CWE-502)  -> upgrade to >= 5.4
```

`click==8.1.7` and `Jinja2==3.1.4` are not flagged — not everything old is vulnerable; the tool checks
against the advisory database, not against "is it the latest". Write `app/requirements_fixed.txt`:

```
requests==2.32.3
PyYAML==6.0.2
click==8.1.7
Jinja2==3.1.4
```

```bash
python3 depcheck.py app/requirements_fixed.txt    # -> 0 vulnerable dependencies - clean
```

Note we pinned **exact** safe versions rather than loosening to `>=`, so the build stays reproducible and
a future malicious upload cannot slip in silently. In a real project you would also commit a lockfile with
hashes and generate an SBOM.

## Exercise 6 — Write a security regression test

Copy the scaffold and write real assertions. A version that passes:

```python
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "app"))
import app_fixed


class SecurityRegressionTests(unittest.TestCase):
    def test_greet_encodes_html(self):
        out = app_fixed.greet("<script>steal()</script>")
        self.assertNotIn("<script>", out)          # the payload must not survive raw
        self.assertIn("&lt;script&gt;", out)        # it must be HTML-encoded

    def test_calculate_rejects_code(self):
        with self.assertRaises(Exception):          # literal_eval refuses a call expression
            app_fixed.calculate("__import__('os').system('id')")


if __name__ == "__main__":
    unittest.main()
```

```bash
python3 -m unittest test_security        # Ran 2 tests ... OK
python3 check.py                         # Score: 5/5
```

The point of a **security regression test** is permanence: if a later refactor reintroduces the raw
concatenation in `greet`, this test goes red in CI and the bug never reaches production.

## Exercise 7 — Capstone: threat model and review write-up

A model write-up for the pull request:

**Data-flow diagram and trust boundary**

```
   [ user input ]  ─────────────▶  userservice functions  ───▶  sqlite DB / OS shell / secret store
   (untrusted)     trust boundary  (trusted code)
```

Everything crossing the dotted boundary — `username`, `term`, `host`, `expression`, `name`, `blob` — is
untrusted and must be treated as hostile.

**Findings → CWE / STRIDE / fix / principle**

| Flaw | CWE | STRIDE | Fix | Principle enforced |
|---|---|---|---|---|
| SQL injection (x2) | CWE-89 | Tampering / Info disclosure | parameterized queries | keep code and data separate; never trust input |
| Command injection | CWE-78 | Elevation of privilege | argument list, no shell | never trust input; minimize attack surface |
| Weak password hash | CWE-327 | Info disclosure | `pbkdf2_hmac` + salt | don't roll your own crypto; defense in depth |
| Code injection (`eval`) | CWE-95 | Elevation of privilege | `ast.literal_eval` | minimize attack surface; never trust input |
| XSS | CWE-79 | Tampering (in victim's browser) | `html.escape` on output | secure defaults (auto-escaping); never trust input |
| Insecure deserialization | CWE-502 | Elevation of privilege | `json.loads` | never trust input; fail securely |
| Hardcoded secrets (x2) | CWE-798 | Info disclosure / Spoofing | `os.environ` + rotate | least privilege; no secrets in source |

**Dependencies:** `requests 2.19.1 → 2.32.3` (CVE-2018-18074), `PyYAML 5.3.1 → 6.0.2` (CVE-2020-14343).

**Pipeline placement:** `scan.py` (SAST) + a secret scanner run in the IDE and on every commit/PR;
`depcheck.py` (SCA) runs on every build and nightly against the advisory feed; `test_security.py` runs in
the normal test stage on every PR; a human security review reads the PR before merge; DAST/pen testing
run against staging later.

---

## Self-check quiz

1. What does "shift left" mean, and why does it reduce cost and risk?
2. In a data-flow diagram, what is a **trust boundary** and why does it matter for finding
   vulnerabilities?
3. Expand the **STRIDE** mnemonic and name the security property each letter threatens.
4. A colleague "fixes" a SQL-injection bug by rejecting any input containing a single quote. Why is
   parameterizing the query a better fix?
5. What is the difference between a **CWE** and a **CVE**?
6. Name the right place in a CI/CD pipeline for each of: SAST, SCA, DAST. Why there?
7. Why is deleting a hardcoded secret from the current source file *not* a complete remediation?
8. Why is `hashlib.md5` a poor choice for storing passwords, and what should you use instead?
9. What is an **SBOM** and what question does it let you answer quickly?
10. What is a **security regression test** and why add one for every security bug you fix?

### Answers

1. Moving security activities **earlier** in the SDLC (toward the left of the timeline) — threat modeling
   in design, scanning in the IDE/commit — so flaws are caught when they cost a conversation or a build
   instead of an incident. Cost to fix rises roughly 10x per stage you catch it later.
2. A trust boundary is a line in the DFD where data passes from a less-trusted zone to a more-trusted one
   (e.g. internet → server, app → database). **Attacks happen where untrusted data meets trusted code**,
   so every flow crossing a boundary is a place to inspect and apply controls.
3. **S**poofing (authentication), **T**ampering (integrity), **R**epudiation (non-repudiation),
   **I**nformation disclosure (confidentiality), **D**enial of service (availability), **E**levation of
   privilege (authorization).
4. Blocklisting quotes is fragile — it breaks legitimate input (names like `O'Brien`) and misses other
   injection payloads and encodings. Parameterizing keeps the data out of the SQL-parsing channel
   entirely, so input of *any* shape is treated as a value, never as code. It fixes the class, not a
   symptom.
5. A **CWE** is a *type* of weakness (e.g. CWE-89 "SQL injection"); a **CVE** is a specific *instance* of
   a vulnerability in a specific product/version (e.g. CVE-2020-14343 in PyYAML 5.3.1). Many CVEs share
   one CWE.
6. **SAST** in the IDE and on every commit/PR — no running app needed, fast, cheapest feedback. **SCA**
   on every build and nightly — it reads the dependency manifest and new CVEs appear daily. **DAST**
   against a deployed staging environment — it needs a *running* app to attack from outside.
7. The secret still lives in git history, forks, CI logs and any clone, so it is already exposed. You must
   **rotate** (invalidate and reissue) the secret, not just remove the current line.
8. MD5 is fast and cryptographically broken, so an attacker with the hashes can brute-force billions of
   guesses per second, and it is unsalted by default (identical passwords → identical hashes). Use a
   slow, salted password KDF: bcrypt, scrypt, Argon2, or PBKDF2 (`hashlib.pbkdf2_hmac`).
9. A **Software Bill of Materials** is a machine-readable inventory of every component (and version) in a
   build (CycloneDX/SPDX). When a new CVE lands in some library, the SBOM answers "are we affected, and
   where?" in seconds instead of days.
10. A test that reproduces the attack and asserts the fix now blocks it (e.g. `greet("<script>")` comes
    back encoded). It makes a one-time fix permanent: if a later change reintroduces the flaw, the test
    fails in CI and the regression never ships.
