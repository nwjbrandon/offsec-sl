"""app.py -- toy web handlers for the triage exercise (Exercise 3 target source).

Reference material only; not meant to run. The scanners in scan_results.json looked
at this code (SAST) and at a running copy of it (DAST). Decide what is real.
"""
import hashlib
import html
import os
import subprocess

from db import find_user, get_connection


# Read at startup from the environment. A SAST tool flagged the NAME of this
# variable as a "hardcoded password".
DB_PASSWORD = os.environ["DB_PASSWORD"]


def handle_search(request):
    # q is echoed back into an HTML page WITHOUT escaping -> reflected XSS.
    q = request.params.get("q", "")
    return "<html><body>You searched for: " + q + "</body></html>"


def handle_user_lookup(request):
    # Uses find_user(), which builds SQL by string concatenation (see db.py).
    name = request.params.get("name", "")
    conn = get_connection()
    return find_user(conn, name)


def handle_ping(request):
    # 'host' is passed to the shell -> OS command injection.
    host = request.params.get("host", "127.0.0.1")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


def handle_status(request):
    # 'id' is NEVER used in a query; it is only echoed. The 500s a scanner saw
    # here came from a downstream timeout, not from SQL.
    _ignored = request.params.get("id", "")
    return {"status": "ok"}


def etag_for(body: bytes) -> str:
    # MD5 used purely as a fast content checksum for HTTP caching (ETag).
    # Not a password hash and not a security control.
    return hashlib.md5(body).hexdigest()


# debug=True leaks full stack traces (including file paths and code) to clients.
DEBUG = True
