# Lab: Software Engineering Security

Course: SEC-100 (Cybersecurity Essentials) · Module 35 · Level 100

## Goal

Do a real **secure code review** the way a developer does it, end to end, on a small deliberately
insecure Python module. You will: run a static scanner to get a baseline, **review the code by hand** to
find every planted vulnerability and map each to its **CWE**, **recover a planted secret marker**,
**fix** every flaw into a secure version that scans clean, run an **offline dependency check (SCA)** and
pin the vulnerable libraries up, and add a **security regression test** that proves one fix holds.

Everything runs **offline with the Python standard library** — nothing to `pip install`, no network, no
Docker. The target module is `app/app.py`; it is **never executed** (it is only parsed), so the planted
bugs cannot hurt your machine.

The scenario: you are the developer reviewing `userservice` for the fictional **Northwind Notes** app
before it ships. The pull request must be clean before it merges.

## Requirements

- **Python 3** (3.8+), standard library only.
- A terminal and a text editor.
- (Optional, awareness only) a virtualenv if you want to try the real `semgrep` against `rules/`.

You do **not** need the `answers/` directory to solve this — `content.md`, this README, and the two
tools (`scan.py`, `depcheck.py`) are enough.

## Files in this lab

| File | What it is |
|---|---|
| `app/app.py` | The intentionally **vulnerable** module you review (7 planted flaw types, 9 findings) |
| `app/requirements.txt` | Pinned dependencies — two have known CVEs |
| `scan.py` | Offline **SAST + secret scanner** (stdlib AST) — stands in for semgrep/bandit |
| `depcheck.py` | Offline **SCA** checker (stdlib) — stands in for pip-audit/Dependency-Check |
| `advisories.json` | Frozen advisory database `depcheck.py` consults |
| `rules/python-security.yml` | Awareness-only: the same checks written as real **semgrep** rules |
| `check.py` | Offline grader for all five objectives |
| `submission.template.json` | Copy to `submission.json`, fill in the CWE map + recovered marker |
| `test_security.template.py` | Scaffold — copy to `test_security.py` and write a real test |

### What the scanner flags (so you know the target for your fix)

`scan.py` applies these rules; your fixed file must trip **none** of them while keeping the same
function names and behaviour. Each is explained with its fix in `content.md` §Technique walkthroughs.

| Rule | CWE | Trips on | The fix that passes |
|---|---|---|---|
| R-SQL | CWE-89 | `execute()` with a query built by `+`, `%`, `.format()`, or an f-string | constant query + parameter tuple: `execute("... ?", (x,))` |
| R-CMD | CWE-78 | any call with `shell=True` | drop the shell, pass an argument list |
| R-EVAL | CWE-95 | `eval()` / `exec()` | remove it; use `ast.literal_eval` or a safe parser |
| R-HASH | CWE-327 | `hashlib.md5()` / `hashlib.sha1()` | a password KDF: `hashlib.pbkdf2_hmac(...)` |
| R-DESER | CWE-502 | `pickle.loads/load`, or `yaml.load` with no `Loader` | a data-only format: `json.loads(...)` |
| R-XSS | CWE-79 | a `return` building HTML with `<` and no `escape()` | wrap untrusted parts in `html.escape(...)` |
| R-SEC | CWE-798 | a string literal assigned to a secret-named variable | read from `os.environ` / a secrets manager |

## Setup

From this directory:

```bash
python3 scan.py app/app.py          # baseline: should report 9 findings
python3 depcheck.py app/requirements.txt   # baseline: should report 2 vulnerable pins
cp submission.template.json submission.json
```

Open `app/app.py` and read it slowly before you touch a tool.

## Exercises

Work in order. Record the CWE map and the recovered marker in `submission.json`; produce
`app/app_fixed.py`, `app/requirements_fixed.txt`, and `test_security.py`; then run `python3 check.py`.

### Exercise 1 — Baseline scan and read-through (easy)

Before fixing anything, know what you are dealing with.

- **Task:** run `python3 scan.py app/app.py` and read the findings. Then read `app/app.py` top to bottom
  yourself and confirm, for each finding, that you understand *why* the scanner flagged that line.
- **Success:** the scanner reports **9 findings** across **7 distinct vulnerability classes**, and you
  can point at the line and explain each in your own words. (Two classes appear twice.)

### Exercise 2 — Manual review: find and classify every flaw (medium)

A scanner is a starting point, not the review. Do the review.

- **Task:** for each planted vulnerability class, write down the function it lives in, the one-line
  reason it is a bug, and its **CWE**. Fill in `cwe_map` in `submission.json` for all seven keys
  (`sql_injection`, `command_injection`, `hardcoded_secret`, `weak_hash`, `code_injection`, `xss`,
  `insecure_deserialization`).
- **Hint:** `content.md` §Technique walkthroughs lists each class with its CWE. "Code injection" here is
  the `eval()` one (CWE-95).
- **Success:** `check.py` reports `[1/5] CWE mapping ... PASS`.

### Exercise 3 — Recover the planted secret marker (easy)

Hardcoded secrets are a vulnerability *and* a treasure for an attacker reading your repo.

- **Task:** find the planted secret marker in `app/app.py` and put its exact value in
  `recovered_secret` in `submission.json`. (It is a short lab marker, not a real key.)
- **Hint:** one of the module-level constants is labelled as the marker. The secret scanner (R-SEC)
  flags both secret assignments; the marker is the lab-specific one.
- **Success:** `check.py` reports `[2/5] Recovered marker ... PASS`.

### Exercise 4 — Fix every flaw (hard)

Now remediate. This is the heart of the lab.

- **Task:** create `app/app_fixed.py` — a secure version of the module that (a) scans clean
  (`python3 scan.py app/app_fixed.py` → 0 findings) and (b) keeps **all seven functions**
  (`get_user`, `search_notes`, `ping_host`, `hash_password`, `calculate`, `greet`, `load_session`) with
  the same behaviour for legitimate input. Apply the fix from the table above / `content.md` to each.
- **Hint:** fix the *class*, not the symptom — parameterize both SQL queries, don't just escape quotes;
  encode output in `greet`, don't just strip `<`. Secrets should come from `os.environ`.
- **Success:** `check.py` reports `[3/5] Fixed code ... PASS` (scanner clean + all functions present).

### Exercise 5 — Dependency check and pin-up (medium)

Most of your code is other people's code. Check it.

- **Task:** run `python3 depcheck.py app/requirements.txt` and read the two findings. Create
  `app/requirements_fixed.txt` that bumps each flagged package to **at least** its fixed version (leave
  the already-safe pins alone), then run `python3 depcheck.py app/requirements_fixed.txt` and confirm it
  is clean.
- **Hint:** the tool tells you the minimum fixed version for each. Pin an exact safe version
  (e.g. `requests==2.32.3`) rather than loosening to a range.
- **Success:** `check.py` reports `[4/5] Dependencies ... PASS`.

### Exercise 6 — Write a security regression test (medium)

A fix you cannot prove, and that nothing stops from silently regressing, is not finished.

- **Task:** copy `test_security.template.py` to `test_security.py` and write at least one real test that
  reproduces an attack and asserts your fix stops it — e.g. `greet("<script>...")` comes back
  HTML-encoded, or `calculate("__import__('os')...")` raises instead of running. Run it with
  `python3 -m unittest test_security`.
- **Hint:** the `greet` test needs no database — start there. The scaffold already wires up the import
  path to `app/app_fixed.py`.
- **Success:** `check.py` reports `[5/5] Security test ... PASS`, and `python3 check.py` shows **5/5**.

### Exercise 7 — Capstone: threat model and review write-up (hard)

Pull it together into something you could attach to the pull request.

- **Task:** in a scratch file, write a short review write-up (half a page) that:
  1. draws a two-line **data-flow diagram** for `userservice` (user → functions → database / shell /
     secret store) and marks the **trust boundary**;
  2. names, for each planted flaw, its **CWE**, which **STRIDE** category it falls under, and the one-line
     fix you applied;
  3. lists the two dependency CVEs and the versions you pinned to;
  4. states which **secure-coding principle** each fix enforces (e.g. parameterization = *keep code and
     data separate*; env secrets = *least privilege / no secrets in source*);
  5. names **where in a CI pipeline** each of your three tools (SAST, SCA, the unit test) would run.
- **Hint:** reuse your `cwe_map`, the STRIDE table and principles from `content.md`, and the pipeline
  diagram in §9. A model write-up is in `answers/`.
- **Success:** your write-up has a DFD with a trust boundary, maps every flaw to CWE + STRIDE + fix +
  principle, pins both CVEs, and places each tool in the pipeline.

## Teardown

The lab writes only files you create plus `__pycache__/`. Reset with:

```bash
rm -f submission.json app/app_fixed.py app/requirements_fixed.txt test_security.py
rm -rf __pycache__ app/__pycache__
```

Nothing is installed, no services run, and `app/app.py` is never executed, so your machine is unchanged.

## Reminder

`app/app.py` is intentionally vulnerable teaching code. Never run it, never copy its patterns into real
software, and never point the scanners at code you are not authorised to review. Everything here stays on
a machine you own.
