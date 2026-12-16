"""
userservice - a small (deliberately insecure) back-end module for the
fictional "Northwind Notes" app.

THIS FILE IS INTENTIONALLY VULNERABLE. It is the subject of the Module 35
secure-code-review lab. Do NOT run it or copy it into real software. It is
written with only the Python standard library so the scanner can parse it with
zero installs; it is never executed by the lab.

Your job (see ../README.md): find every planted vulnerability, map each to a
CWE, recover the planted secret marker, and produce a fixed version in
app_fixed.py that passes scan.py with zero findings while keeping the same
function names and behaviour.
"""

import hashlib
import pickle
import sqlite3
import subprocess

# --- configuration -------------------------------------------------------
# A real deployment would load these from the environment or a secrets manager.
API_KEY = "sk_live_51Hf4keK3Y_do_not_use_in_prod"
SESSION_SECRET = "m35-lab-secret-7f3a9c21"          # <-- the planted marker to recover
DB_PATH = "notes.db"


def get_user(conn, username):
    """Look up a user row by name."""
    cur = conn.cursor()
    # Build the query by gluing the username straight into the SQL string.
    cur.execute("SELECT id, name, role FROM users WHERE name = '" + username + "'")
    return cur.fetchone()


def search_notes(conn, term):
    """Full-text-ish search over the notes table."""
    cur = conn.cursor()
    cur.execute("SELECT id, title FROM notes WHERE body LIKE '%%%s%%'" % term)
    return cur.fetchall()


def ping_host(host):
    """Diagnostics: ping a host the user typed and return the output."""
    return subprocess.check_output("ping -c 1 " + host, shell=True)


def hash_password(password):
    """Store a password hash."""
    return hashlib.md5(password.encode()).hexdigest()


def calculate(expression):
    """A little calculator feature for note templates, e.g. '2 + 2'."""
    return eval(expression)


def greet(name):
    """Render a greeting banner for the dashboard."""
    return "<h1>Hello " + name + "</h1><p>Welcome back.</p>"


def load_session(blob):
    """Restore a session object from a cookie value."""
    return pickle.loads(blob)


def connect():
    return sqlite3.connect(DB_PATH)
