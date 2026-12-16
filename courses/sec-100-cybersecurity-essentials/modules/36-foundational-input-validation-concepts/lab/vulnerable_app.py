#!/usr/bin/env python3
"""
SEC-100 Module 36 - Input validation lab: THE INSECURE DEMO (read-only).

This is a frozen, deliberately broken copy of the four handlers. Do NOT edit
it and do NOT fix it here - it exists so you can WATCH the damage happen before
you repair the real functions in solution.py.

Run it to see each attack land:

    python3 -I vulnerable_app.py

Everything runs locally against files and an in-memory database on your own
machine. Nothing is sent anywhere.
"""
import os
import sqlite3

REPORTS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "reports"))


def vuln_get_report_path(name):
    # No canonicalization, no allowlist, no containment check.
    return os.path.join(REPORTS_DIR, name)


def vuln_lookup_user(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT id, username, email FROM users WHERE username = '" + username + "'")
    return cur.fetchall()


def vuln_render_greeting(name):
    return "<p>Hello, " + name + "!</p>"


def vuln_normalize_quantity(raw):
    return int(raw)


def _seed_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT, email TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [
            (1, "alice", "alice@lab.local"),
            (2, "bob", "bob@lab.local"),
            (3, "admin", "admin@lab.local"),
        ],
    )
    conn.commit()
    return conn


def main():
    print("=" * 66)
    print("INSECURE DEMO - watch untrusted input cause damage")
    print("=" * 66)

    print("\n[1] Path traversal")
    bad = "../secret_config.txt"
    p = vuln_get_report_path(bad)
    print(f"    input {bad!r} resolves to:\n      {os.path.realpath(p)}")
    try:
        with open(p) as fh:
            first = fh.readline().strip()
        print(f"    FILE OUTSIDE reports/ WAS READ. First line: {first!r}")
    except OSError as exc:
        print(f"    (open failed: {exc})")

    print("\n[2] SQL injection")
    conn = _seed_db()
    payload = "' OR '1'='1' --"
    rows = vuln_lookup_user(conn, payload)
    print(f"    input {payload!r} returned {len(rows)} rows (expected at most 1):")
    for r in rows:
        print(f"      {r}")

    print("\n[3] Reflected XSS")
    payload = "<script>alert(document.cookie)</script>"
    out = vuln_render_greeting(payload)
    print(f"    input {payload!r} produced raw HTML:")
    print(f"      {out}")
    print("    -> the <script> tag is live; a browser would execute it.")

    print("\n[4] Trusting a numeric field")
    for raw in ["-5", "0", "99999999"]:
        try:
            print(f"    quantity {raw!r} accepted as {vuln_normalize_quantity(raw)}")
        except ValueError as exc:
            print(f"    quantity {raw!r} crashed: {exc}")

    print("\nNow go fix the same four functions in solution.py.")


if __name__ == "__main__":
    main()
