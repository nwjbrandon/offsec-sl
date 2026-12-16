#!/usr/bin/env python3
"""
SEC-100 Module 36 - Input validation lab: THE FILE YOU EDIT.

This module ships containing four functions that handle untrusted input the
WRONG way. Your job is to rewrite each one so it:

  * canonicalizes first, then validates with an ALLOWLIST (positive rules),
  * does SEMANTIC checks (range / existence), not just syntax,
  * uses PARAMETERIZATION for the database query, and
  * uses OUTPUT ENCODING for the HTML, instead of trying to "clean" input.

Only edit the bodies marked `# --- TODO ---`. Do not change the function
names or their call signatures: harness.py and check.py import them by name.

Run `python3 -I harness.py` to see which groups pass, and `python3 -I check.py`
to recover the marker once all four pass. Everything is offline and local.
"""
import html
import os
import re
import sqlite3
import urllib.parse

# Directory that report files legitimately live in. Anything resolving outside
# this directory is a path-traversal attempt.
REPORTS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "reports"))


# ---------------------------------------------------------------------------
# 1. FILE PATH FROM INPUT  (trust boundary: user picks a report to download)
# ---------------------------------------------------------------------------
def get_report_path(name):
    """Return the absolute path of the report file the user asked for.

    VULNERABLE: joins the raw input straight onto the reports directory, so
    `../secret_config.txt` escapes the directory (path traversal). It also
    never decodes percent-encoding, so a canonicalization trick slips through.
    """
    # --- TODO ---
    # Replace this body. Correct approach:
    #   1. CANONICALIZE: urllib.parse.unquote(name) so %2e%2e etc. is decoded
    #      BEFORE you validate (validate the real value, not the disguise).
    #   2. ALLOWLIST the decoded name with a strict regex, e.g. only
    #      lowercase letters, digits, _ and - followed by ".txt".
    #   3. DEFENCE IN DEPTH: realpath the join and confirm it is still inside
    #      REPORTS_DIR with os.path.commonpath; raise ValueError otherwise.
    return os.path.join(REPORTS_DIR, name)


# ---------------------------------------------------------------------------
# 2. SQL QUERY FROM INPUT  (trust boundary: username in a lookup form)
# ---------------------------------------------------------------------------
def lookup_user(conn, username):
    """Return rows (list of tuples) for the given username.

    VULNERABLE: builds the SQL by string concatenation, so
    `' OR '1'='1' --` turns a one-row lookup into "return every user"
    (SQL injection / authentication-bypass shape).
    """
    cur = conn.cursor()
    # --- TODO ---
    # Replace the two lines below. Correct approach:
    #   1. ALLOWLIST the username (letters, digits, underscore; 1-32 chars).
    #   2. PARAMETERIZE: cur.execute("SELECT ... WHERE username = ?", (username,))
    #      Never build SQL with f-strings or + concatenation.
    cur.execute("SELECT id, username, email FROM users WHERE username = '" + username + "'")
    return cur.fetchall()


# ---------------------------------------------------------------------------
# 3. INPUT REFLECTED INTO HTML  (trust boundary: name shown back on a page)
# ---------------------------------------------------------------------------
def render_greeting(name):
    """Return an HTML snippet that greets the user by name.

    VULNERABLE: drops the raw name into HTML, so
    `<script>alert(1)</script>` executes in the victim's browser (reflected
    XSS). The real fix here is NOT to reject the input - people have all kinds
    of names - it is to ENCODE it for the HTML output context.
    """
    # --- TODO ---
    # Replace this body. Correct approach:
    #   OUTPUT ENCODE for the HTML context with html.escape(name). Validation
    #   alone cannot fix this: the bug is in how the value is WRITTEN OUT, so
    #   you encode on output, per target context.
    return "<p>Hello, " + name + "!</p>"


# ---------------------------------------------------------------------------
# 4. TRUSTING A NUMERIC FIELD  (trust boundary: quantity in an order form)
# ---------------------------------------------------------------------------
def normalize_quantity(raw):
    """Return the order quantity as an int in the allowed range 1..100.

    VULNERABLE: calls int(raw) with no range or format check, so "-5",
    "0" and "99999999" sail through and corrupt the order (business-logic /
    integer-range abuse). Non-numbers crash with an uncaught ValueError type.
    """
    # --- TODO ---
    # Replace this body. Correct approach:
    #   1. SYNTACTIC allowlist: raw must match ^[0-9]{1,3}$ (digits only).
    #   2. SEMANTIC check: int value must satisfy 1 <= n <= 100.
    #   Raise ValueError for anything else.
    return int(raw)


if __name__ == "__main__":
    # Quick manual smoke test of your edits.
    print("report path for q1.txt ->", get_report_path("q1.txt"))
    print("greeting             ->", render_greeting("<b>Ada</b>"))
    print("quantity '3'         ->", normalize_quantity("3"))
