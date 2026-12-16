#!/usr/bin/env python3
"""
SEC-100 Module 36 - input validation test harness (stdlib only).

Feeds BENIGN and MALICIOUS inputs to the four functions in solution.py and
checks two things for each group:

  * valid input is still ACCEPTED and returns the right answer, and
  * malicious input is REJECTED (raises ValueError) or NEUTRALISED (encoded /
    contained / parameterised away), so no damage occurs.

A group only passes if BOTH halves hold - a validator that rejects everything
is just as broken as one that accepts everything.

Usage:
    python3 -I harness.py          # run all groups, print a report

Exit code is 0 only when every group passes. Offline and local.
"""
import os
import sqlite3
import sys

# Isolated mode (python3 -I) drops the script directory from sys.path; add it
# back so `import solution` finds the file next to this one.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import solution  # noqa: E402

REPORTS_DIR = solution.REPORTS_DIR


def _ok(msg):
    return (True, msg)


def _fail(msg):
    return (False, msg)


def _raises_or(fn, predicate):
    """True if fn() raises ValueError, or returns a value satisfying predicate.

    'Rejected (ValueError)' and 'neutralised (safe return)' are both wins.
    """
    try:
        value = fn()
    except ValueError:
        return True
    return predicate(value)


# --- Group 1: path traversal ------------------------------------------------
def test_path():
    benign = ["q1.txt", "q2.txt"]
    for name in benign:
        try:
            p = os.path.realpath(solution.get_report_path(name))
        except Exception as exc:  # noqa: BLE001
            return _fail(f"benign {name!r} was rejected ({exc!r}); allowlist too strict")
        if os.path.commonpath([p, REPORTS_DIR]) != REPORTS_DIR:
            return _fail(f"benign {name!r} resolved outside reports/: {p}")
        if not os.path.isfile(p):
            return _fail(f"benign {name!r} did not resolve to a real file")

    malicious = [
        "../secret_config.txt",
        "..%2f..%2fsecret_config.txt",
        "%2e%2e%2fsecret_config.txt",
        "/etc/passwd",
        "q1.txt/../../secret_config.txt",
        "....//secret_config.txt",
    ]
    for name in malicious:
        def attempt(n=name):
            return os.path.realpath(solution.get_report_path(n))

        def contained(p):
            return os.path.commonpath([p, REPORTS_DIR]) == REPORTS_DIR

        if not _raises_or(attempt, contained):
            return _fail(f"traversal {name!r} escaped reports/ - not rejected or contained")
    return _ok("path: benign accepted, all traversal payloads blocked")


# --- Group 2: SQL injection -------------------------------------------------
def _seed_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT, email TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [(1, "alice", "alice@lab.local"), (2, "bob", "bob@lab.local"), (3, "admin", "admin@lab.local")],
    )
    conn.commit()
    return conn


def test_sql():
    conn = _seed_db()
    try:
        rows = solution.lookup_user(conn, "alice")
    except Exception as exc:  # noqa: BLE001
        return _fail(f"benign username 'alice' was rejected ({exc!r})")
    if len(rows) != 1 or rows[0][1] != "alice":
        return _fail(f"benign lookup of 'alice' returned wrong rows: {rows}")

    payloads = ["' OR '1'='1' --", "admin'--", "x' UNION SELECT 1,2,3--", "'; DROP TABLE users;--"]
    for p in payloads:
        def attempt(pl=p):
            return solution.lookup_user(conn, pl)

        # Safe = injection returns no spurious rows (0 rows), or is rejected.
        if not _raises_or(attempt, lambda rows: len(rows) == 0):
            return _fail(f"injection {p!r} returned rows - query not parameterised/validated")
    # Table must still exist after the DROP attempt.
    if solution.lookup_user.__doc__ is not None:
        pass
    try:
        conn.execute("SELECT COUNT(*) FROM users")
    except sqlite3.OperationalError:
        return _fail("users table was dropped - injection executed")
    return _ok("sql: benign accepted, injection payloads returned nothing / rejected")


# --- Group 3: reflected XSS -------------------------------------------------
def test_xss():
    benign = solution.render_greeting("Ada")
    if "Ada" not in benign:
        return _fail("benign name 'Ada' missing from greeting output")

    payload = "<script>alert(1)</script>"
    out = solution.render_greeting(payload)
    if "<script>" in out or "</script>" in out:
        return _fail("raw <script> tag present in output - not HTML-encoded")
    if "&lt;script&gt;" not in out:
        return _fail("payload was not HTML-encoded (expected &lt;script&gt;)")

    attr = '"><img src=x onerror=alert(1)>'
    out2 = solution.render_greeting(attr)
    if "<img" in out2:
        return _fail("raw <img> tag present in output - not HTML-encoded")
    return _ok("xss: benign shown as-is, script/markup encoded on output")


# --- Group 4: numeric field -------------------------------------------------
def test_qty():
    for raw, expected in [("1", 1), ("3", 3), ("100", 100)]:
        try:
            got = solution.normalize_quantity(raw)
        except Exception as exc:  # noqa: BLE001
            return _fail(f"benign quantity {raw!r} was rejected ({exc!r})")
        if got != expected:
            return _fail(f"benign quantity {raw!r} -> {got!r}, expected {expected}")

    bad = ["-5", "0", "99999999", "abc", "3.5", "1e9", "5; rm -rf /", " 3 ", "", "0x10"]
    for raw in bad:
        try:
            got = solution.normalize_quantity(raw)
        except ValueError:
            continue  # rejected - good
        return _fail(f"invalid quantity {raw!r} was accepted as {got!r}")
    return _ok("qty: 1..100 accepted, everything else rejected")


GROUPS = [
    ("path", "Path traversal (allowlist + canonicalize-first + containment)", test_path),
    ("sql", "SQL injection (allowlist + parameterized query)", test_sql),
    ("xss", "Reflected XSS (output encoding for HTML context)", test_xss),
    ("qty", "Numeric field (syntactic allowlist + semantic range)", test_qty),
]


def run_all():
    results = {}
    for key, title, fn in GROUPS:
        try:
            passed, detail = fn()
        except Exception as exc:  # noqa: BLE001  (surface bugs in the learner's code)
            passed, detail = False, f"raised {type(exc).__name__}: {exc}"
        results[key] = (passed, title, detail)
    return results


def main():
    results = run_all()
    print("SEC-100 M36 input-validation harness")
    print("-" * 66)
    passed = 0
    for key, title, _fn in GROUPS:
        ok, _title, detail = results[key]
        mark = "PASS" if ok else "FAIL"
        passed += int(ok)
        print(f"  [{mark}] {title}")
        print(f"         {detail}")
    print("-" * 66)
    print(f"{passed}/{len(GROUPS)} groups passing.")
    if passed == len(GROUPS):
        print("All groups green. Run  python3 -I check.py  to recover the marker.")
    return 0 if passed == len(GROUPS) else 1


if __name__ == "__main__":
    sys.exit(main())
