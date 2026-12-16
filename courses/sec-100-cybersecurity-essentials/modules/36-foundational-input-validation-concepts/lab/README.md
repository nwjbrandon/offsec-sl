# Lab: Foundational Input Validation Concepts

Course: SEC-100 · Module 36 · Level 100

A fully-local, hands-on exercise in handling untrusted input correctly. You are given a tiny program
whose four input handlers are written the *wrong* way: one builds a file path, one builds a SQL query,
one reflects input into HTML, and one trusts a numeric field. You will first *watch* each one get
exploited, predict which inputs are dangerous, then **rewrite each handler** to use allowlist
validation, canonicalize-first path handling, parameterized queries and output encoding — and prove
your fixes with a provided test harness that recovers a completion marker.

> **Local only.** Everything runs on your machine against local files and an in-memory SQLite database.
> There is no network service and nothing leaves your computer. The attack strings exist purely so your
> fixes have something to reject.

## Goal

- Observe path traversal, SQL injection, reflected XSS and numeric-field abuse happening in real code.
- Correctly predict, for a given set of benign and malicious inputs, which pass and what damage results.
- Rewrite the four handlers so valid input is **accepted** and malicious input is **rejected or
  neutralised**.
- Pass all four groups in the harness and recover the marker.

## Requirements

- `python3` (3.8+). **No third-party packages, no Docker, no network.** Standard library only.
- A text editor.
- About 10 MB of disk and a few minutes.

Check your Python: `python3 --version`.

## Files in this lab

| File | Purpose | Edit it? |
|------|---------|----------|
| `vulnerable_app.py` | Frozen insecure demo — run it to watch the four attacks land | No (read-only) |
| `solution.py` | The four handlers you must fix (currently insecure, with `# TODO` markers) | **Yes — this is your work** |
| `harness.py` | Feeds benign + malicious inputs to `solution.py` and reports pass/fail per group | No |
| `check.py` | Runs the harness and assembles the marker once all four groups pass | No |
| `reports/q1.txt`, `reports/q2.txt` | Legitimate report files (valid input targets) | No |
| `secret_config.txt` | A fake "secret" sitting *outside* `reports/`, to demonstrate traversal damage | No |

## Setup

```bash
# From this lab directory:
python3 --version            # confirm Python is present

# 1. Watch the insecure code get exploited:
python3 -I vulnerable_app.py

# 2. See the starting score (all four groups should FAIL):
python3 -I harness.py
```

`-I` runs Python in isolated mode; the scripts add their own directory to the path so imports still
work. Use it to match the rest of this repo's labs.

## "Network" diagram

```
   Your machine only -- no sockets, no containers, no network
   ----------------------------------------------------------
     harness.py / check.py
            |  import
            v
       solution.py  ---- reads --->  reports/*.txt   (valid targets)
            ^                         secret_config.txt (traversal canary)
            |
       sqlite3 ":memory:"  (seeded users table, destroyed on exit)
```

## How success is measured

- Each of the four groups in `harness.py` must go **PASS**: valid input is accepted *and* every
  malicious input is rejected or neutralised. A handler that rejects everything fails too.
- When all four pass, `python3 -I check.py` assembles and prints the completion **MARKER** in the form
  `SEC100{...}`. Recovering the full marker is your proof of completion.
- Exercises 1 and 7 are checked by *you* against `content.md`, not by the harness.

## Exercises

Do them in order. Only edit the function bodies marked `# --- TODO ---` in `solution.py`; do not change
function names or signatures. Use only what `content.md` teaches. **No solutions here** — those are in
`answers/`.

### Exercise 1 — Predict, then observe (easy)

Before running anything, look at the four insecure functions in `vulnerable_app.py` and fill in a
prediction table for these inputs. For each, predict **pass/fail in the vulnerable app** and **what
damage results**:

| # | Function | Input | Your prediction (passes? damage?) |
|---|----------|-------|-----------------------------------|
| a | report path | `q1.txt` | |
| b | report path | `../secret_config.txt` | |
| c | report path | `..%2f..%2fsecret_config.txt` | |
| d | user lookup | `alice` | |
| e | user lookup | `' OR '1'='1' --` | |
| f | greeting | `<script>alert(1)</script>` | |
| g | quantity | `3` | |
| h | quantity | `-5` | |
| i | quantity | `99999999` | |

Now run `python3 -I vulnerable_app.py` and compare. 

**Success condition:** your predictions for a, b, d, e, f, g, h, i match the demo output, and you can
explain in one sentence each *why* the dangerous ones are dangerous (which context interprets the data
as code). Row **c** is a deliberate trick — note what the demo does with it and hold that thought for
Exercise 2.

### Exercise 2 — Fix the file path: allowlist + canonicalize-first (medium)

Rewrite `get_report_path(name)` in `solution.py`. It must:

- return the absolute path of a real file inside `reports/` for valid names like `q1.txt`, and
- reject every traversal attempt (`../secret_config.txt`, `..%2f..%2fsecret_config.txt`,
  `%2e%2e%2fsecret_config.txt`, `/etc/passwd`, `q1.txt/../../secret_config.txt`, `....//secret_config.txt`).

Think about the order of operations: canonicalize the encoding **before** you validate, apply an
anchored allowlist, and add a containment check as defence in depth.

**Success condition:** the **Path traversal** group shows `PASS` in `python3 -I harness.py`.

### Exercise 3 — Fix the query: allowlist + parameterization (medium)

Rewrite `lookup_user(conn, username)`. A benign username (`alice`) must return exactly that one user;
injection payloads (`' OR '1'='1' --`, `admin'--`, a `UNION SELECT`, a `DROP TABLE` attempt) must
return no spurious rows and must not alter the database. Do **not** fix this by escaping characters —
use the technique `content.md` says removes the whole class.

**Success condition:** the **SQL injection** group shows `PASS`.

### Exercise 4 — Fix the greeting: output encoding (medium)

Rewrite `render_greeting(name)`. A plain name (`Ada`) must still appear in the output. Markup like
`<script>alert(1)</script>` and `"><img src=x onerror=alert(1)>` must come out inert — no live
`<script>` or `<img>` tag in the HTML.

Before you code, answer this in your notes: *why is rejecting characters the wrong fix here, and what
is the right one?* (Hint: where does the bug actually live — on the way in, or on the way out?)

**Success condition:** the **Reflected XSS** group shows `PASS`.

### Exercise 5 — Fix the numeric field: type + range (easy-medium)

Rewrite `normalize_quantity(raw)`. Accept `1`..`100` as integers; reject `-5`, `0`, `99999999`, `abc`,
`3.5`, `1e9`, `"5; rm -rf /"`, `" 3 "`, the empty string and `0x10`. Note that you need **both** a
syntactic check (is it digits?) and a semantic check (is it in range?).

**Success condition:** the **Numeric field** group shows `PASS`.

### Exercise 6 — Recover the marker (easy)

With all four handlers fixed, run:

```bash
python3 -I harness.py        # expect 4/4 groups passing
python3 -I check.py          # assembles and prints the marker
```

**Success condition:** `check.py` prints a marker of the form `SEC100{...}`. Record it.

### Exercise 7 — Capstone: one safe flow + OWASP mapping (harder)

No new code. In a short write-up:

1. Describe the end-to-end flow of a user downloading report `q2.txt` while greeted by name, with a
   chosen quantity — and point out **every trust boundary** the data crosses (form field, path,
   template, DB) and which defence you applied at each.
2. Produce a findings table for the four original vulnerabilities: for each, give *what it was / an
   example input / the impact / the fix you wrote*, and map the fix to its **OWASP Proactive Control**
   (C3/C4/C5) using the table in `content.md`.
3. State, in one sentence each, why a client-side `type=number` check and a WAF would **not** have been
   sufficient fixes.

**Success condition:** a one-page write-up with all four findings correctly mapped to a Proactive
Control and a defence, checked by you against `content.md`.

## Scoreboard

| # | Exercise | Measurable success | Tracked by harness/check? |
|---|----------|--------------------|---------------------------|
| 1 | Predict + observe | Predictions match demo output | No (self-checked) |
| 2 | Fix path traversal | "Path traversal" group PASS | Yes |
| 3 | Fix SQL injection | "SQL injection" group PASS | Yes |
| 4 | Fix reflected XSS | "Reflected XSS" group PASS | Yes |
| 5 | Fix numeric field | "Numeric field" group PASS | Yes |
| 6 | Recover the marker | `check.py` prints `SEC100{...}` | Yes |
| 7 | Capstone write-up | 4 findings mapped to OWASP PC | No (self-checked) |

## Teardown / reset

This lab writes nothing permanent — the database is in memory and no files are created at runtime.

```bash
# Remove Python's bytecode cache (the only thing generated):
rm -rf __pycache__

# To start the coding exercise over, discard your edits to solution.py:
git checkout -- solution.py        # if the repo is version-controlled
```

If `solution.py` is untracked in your copy, keep your own backup before editing so you can revert.
Nothing else needs cleaning up — no containers, services or network state were ever created.
