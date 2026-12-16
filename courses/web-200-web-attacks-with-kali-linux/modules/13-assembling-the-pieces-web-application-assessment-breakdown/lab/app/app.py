#!/usr/bin/env python3
"""
Meridian Outfitters -- deliberately vulnerable "target company" web app.

WEB-200 Module 13 capstone. This single app chains several vulnerability
classes from the course so a learner can run one end-to-end assessment:

    recon/info disclosure  ->  IDOR  ->  SQL injection  ->  admin login  ->  RCE
    (secondary) stored XSS ->  forced state-change (missing CSRF protection)

Every flaw here is intentional. DO NOT copy these patterns into real code, and
DO NOT expose this container beyond 127.0.0.1. The accompanying content.md
explains why each pattern is wrong and how to fix it.
"""

import os
import sqlite3
import subprocess

from flask import (
    Flask, request, session, redirect, url_for,
    render_template_string, jsonify, Response, g,
)

DB_PATH = "/tmp/meridian.db"

app = Flask(__name__)
# Hardcoded, weak secret -- a finding in itself. Real apps load this from a
# secret manager and rotate it.
app.secret_key = "meridian-dev-secret-please-change"

# --------------------------------------------------------------------------
# Planted flags (read these off your OWN output; they are the lab's proof).
# --------------------------------------------------------------------------
FLAG_RECON   = "WEB200-CAP-RECON-5f0ab9c1"   # Exercise 1: dev-notes.txt
FLAG_IDOR    = "WEB200-CAP-IDOR-2d7e4a90"     # Exercise 2: other users' orders
FLAG_SQLI    = "WEB200-CAP-SQLI-8c3f16be"     # Exercise 3: secrets table
FLAG_XSSCSRF = "WEB200-CAP-XSSCSRF-6b9e0d34"  # Exercise 5: XSS-driven promote
# FLAG_RCE (WEB200-CAP-RCE-a41d7e52) lives on disk at /opt/flag/proof.txt
# and is reached only through the diagnostics command injection (Exercise 4).

ADMIN_PASSWORD = "S3cur3!Merid1an#2024"       # recovered via SQLi, used to log in


# --------------------------------------------------------------------------
# Database -- rebuilt fresh on every start so the lab is reproducible.
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            role TEXT,
            email TEXT
        );
        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            name TEXT,
            description TEXT,
            price TEXT
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            username TEXT,
            item TEXT,
            total TEXT,
            note TEXT
        );
        CREATE TABLE reviews (
            id INTEGER PRIMARY KEY,
            product_id INTEGER,
            author TEXT,
            body TEXT
        );
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY,
            name TEXT,
            value TEXT
        );
        """
    )
    db.executemany(
        "INSERT INTO users (id, username, password, role, email) VALUES (?,?,?,?,?)",
        [
            (1, "admin",   ADMIN_PASSWORD, "admin", "admin@meridian-outfitters.local"),
            (2, "analyst", "analyst123",   "user",  "analyst@meridian-outfitters.local"),
            (3, "jmorgan", "autumn2023",   "user",  "jmorgan@meridian-outfitters.local"),
        ],
    )
    db.executemany(
        "INSERT INTO products (id, name, description, price) VALUES (?,?,?,?)",
        [
            (1, "Trailhead 45L Pack",  "Durable 45-litre hiking pack.",       "139.00"),
            (2, "Summit Down Jacket",  "800-fill down, packs to a fist.",     "219.00"),
            (3, "Riverstone Bottle",   "Insulated 1L stainless bottle.",      "34.00"),
            (4, "Basecamp Tent 2P",    "Three-season two-person tent.",       "289.00"),
        ],
    )
    db.executemany(
        "INSERT INTO orders (id, username, item, total, note) VALUES (?,?,?,?,?)",
        [
            (1001, "jmorgan", "Riverstone Bottle", "34.00",
             "Gift wrap requested."),
            (1002, "jmorgan", "Trailhead 45L Pack", "139.00",
             "Leave at side door."),
            # Order 1003 belongs to staff and leaks internal detail -> IDOR prize.
            (1003, "admin", "Summit Down Jacket x12", "2628.00",
             "INTERNAL: staff bulk order approved by admin. "
             "Catalogue search feeds straight into SQL -- flagged for pentest. "
             + FLAG_IDOR),
        ],
    )
    db.executemany(
        "INSERT INTO reviews (id, product_id, author, body) VALUES (?,?,?,?)",
        [
            (1, 1, "jmorgan", "Carried this for a week on the PCT, held up great."),
            (2, 2, "analyst", "Warm and light. Would buy again."),
        ],
    )
    db.executemany(
        "INSERT INTO secrets (id, name, value) VALUES (?,?,?)",
        [
            (1, "db_backup_passphrase", "meridian-nightly-2024"),
            (2, "pentest_marker", FLAG_SQLI),
        ],
    )
    db.commit()
    db.close()


# --------------------------------------------------------------------------
# Tiny shared layout (kept inline to keep the app one readable file).
# --------------------------------------------------------------------------
PAGE = """
<!doctype html><html><head><title>Meridian Outfitters</title></head>
<body style="font-family:system-ui;max-width:820px;margin:2rem auto;padding:0 1rem">
<nav style="border-bottom:1px solid #ccc;padding-bottom:.5rem;margin-bottom:1rem">
  <a href="/">Home</a> |
  <a href="/search?q=pack">Search</a> |
  <a href="/login">Login</a> |
  {% if session.get('role') %}<a href="/admin">Admin</a> |
  <a href="/logout">Logout ({{ session.get('username') }})</a>{% endif %}
</nav>
<!-- TODO(dev): tidy up before launch. Internal endpoints still live:
     orders API /api/v1/orders/<id> is sequential & unauthenticated.
     See /dev-notes.txt (disallowed in robots.txt). -->
{{ body|safe }}
</body></html>
"""


def page(body_html):
    return render_template_string(PAGE, body=body_html)


# --------------------------------------------------------------------------
# Public pages
# --------------------------------------------------------------------------
@app.route("/")
def home():
    db = get_db()
    rows = db.execute("SELECT id, name, price FROM products").fetchall()
    items = "".join(
        f'<li><a href="/product/{r["id"]}">{r["name"]}</a> &mdash; ${r["price"]}</li>'
        for r in rows
    )
    return page(
        "<h1>Meridian Outfitters</h1><p>Gear for the long way round.</p>"
        f"<ul>{items}</ul>"
    )


@app.route("/robots.txt")
def robots():
    # Information disclosure: "hiding" a sensitive path in robots.txt only
    # advertises it to anyone who reads the file.
    body = "User-agent: *\nDisallow: /dev-notes.txt\nDisallow: /admin\n"
    return Response(body, mimetype="text/plain")


@app.route("/dev-notes.txt")
def dev_notes():
    body = (
        "Meridian web platform -- developer notes (REMOVE BEFORE PROD)\n"
        "------------------------------------------------------------\n"
        "- Orders API: GET /api/v1/orders/<id>  (JSON). IDs are sequential\n"
        "  integers starting at 1001. No auth yet -- Dev TODO.\n"
        "- Catalogue search at /search?q= still builds SQL by string concat.\n"
        "- Admin diagnostics page can ping a host for on-call debugging.\n"
        f"- recon marker: {FLAG_RECON}\n"
    )
    return Response(body, mimetype="text/plain")


@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p:
        return page("<p>No such product.</p>"), 404
    if request.method == "POST":
        # Stored XSS: review body is persisted verbatim and later rendered |safe.
        author = request.form.get("author", "guest")
        body = request.form.get("body", "")
        db.execute(
            "INSERT INTO reviews (product_id, author, body) VALUES (?,?,?)",
            (pid, author, body),
        )
        db.commit()
        return redirect(url_for("product", pid=pid))
    reviews = db.execute(
        "SELECT author, body FROM reviews WHERE product_id=?", (pid,)
    ).fetchall()
    # NOTE the |safe -- reviews are rendered without escaping (the XSS sink).
    rev_html = "".join(
        f'<li><b>{r["author"]}</b>: {r["body"]}</li>' for r in reviews
    )
    form = (
        '<form method="post">'
        '<input name="author" placeholder="name">'
        '<input name="body" placeholder="your review" size="40">'
        '<button>Post review</button></form>'
    )
    return page(
        f'<h1>{p["name"]}</h1><p>{p["description"]}</p><p>${p["price"]}</p>'
        f"<h3>Reviews</h3><ul>{rev_html}</ul>{form}"
    )


@app.route("/search")
def search():
    q = request.args.get("q", "")
    db = get_db()
    # VULNERABLE: user input concatenated straight into the SQL statement.
    sql = ("SELECT id, name, description, price FROM products "
           "WHERE name LIKE '%" + q + "%'")
    try:
        rows = db.execute(sql).fetchall()
        out = "".join(
            f'<li>{r["name"]} &mdash; {r["description"]} &mdash; {r["price"]}</li>'
            for r in rows
        )
        body = f"<h1>Search</h1><p>query: {q}</p><ul>{out}</ul>"
    except Exception as e:
        # Verbose errors -- a gift to an error-based tester.
        body = f"<h1>Search</h1><p>query: {q}</p><pre>SQL error: {e}</pre>"
    return page(body)


# --------------------------------------------------------------------------
# IDOR: unauthenticated, sequential orders API
# --------------------------------------------------------------------------
@app.route("/api/v1/orders/<int:oid>")
def order_api(oid):
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if not o:
        return jsonify({"error": "not found"}), 404
    # No ownership check at all: any caller can read any order.
    return jsonify(dict(o))


# --------------------------------------------------------------------------
# Auth + admin
# --------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        db = get_db()
        u = request.form.get("username", "")
        pw = request.form.get("password", "")
        # Parameterised here (login is NOT the SQLi sink -- /search is).
        row = db.execute(
            "SELECT username, role FROM users WHERE username=? AND password=?",
            (u, pw),
        ).fetchone()
        if row:
            session["username"] = row["username"]
            session["role"] = row["role"]
            return redirect(url_for("admin") if row["role"] == "admin"
                            else url_for("home"))
        return page("<p>Invalid credentials.</p>"), 401
    return page(
        '<h1>Login</h1><form method="post">'
        '<input name="username" placeholder="username"><br>'
        '<input name="password" type="password" placeholder="password"><br>'
        '<button>Login</button></form>'
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


def require_admin():
    return session.get("role") == "admin"


@app.route("/admin")
def admin():
    if not require_admin():
        return page("<p>Admin only. Please log in.</p>"), 403
    return page(
        "<h1>Admin dashboard</h1>"
        '<p><a href="/admin/reviews">Moderate reviews</a></p>'
        '<p><a href="/admin/diagnostics">Network diagnostics</a></p>'
    )


@app.route("/admin/reviews")
def admin_reviews():
    if not require_admin():
        return page("<p>Admin only.</p>"), 403
    db = get_db()
    rows = db.execute(
        "SELECT product_id, author, body FROM reviews ORDER BY id"
    ).fetchall()
    # Admin moderation renders review bodies WITHOUT escaping -> stored XSS
    # executes in the admin's authenticated session when this page loads.
    items = "".join(
        f'<li>product {r["product_id"]} &mdash; <b>{r["author"]}</b>: '
        f'{r["body"]}</li>' for r in rows
    )
    return page(f"<h1>Review moderation</h1><ul>{items}</ul>")


@app.route("/admin/diagnostics", methods=["GET", "POST"])
def diagnostics():
    if not require_admin():
        return page("<p>Admin only.</p>"), 403
    output = ""
    if request.method == "POST":
        host = request.form.get("host", "")
        # VULNERABLE: user-controlled value passed to a shell. Command injection.
        try:
            output = subprocess.run(
                "ping -c 1 " + host,
                shell=True, capture_output=True, text=True, timeout=10,
            ).stdout
        except Exception as e:
            output = f"error: {e}"
    return page(
        "<h1>Network diagnostics</h1>"
        '<form method="post"><input name="host" placeholder="host to ping" '
        'size="40"><button>Run</button></form>'
        f"<pre>{output}</pre>"
    )


# --------------------------------------------------------------------------
# State-changing action with NO CSRF token -- the XSS payload's target.
# --------------------------------------------------------------------------
@app.route("/admin/promote", methods=["POST"])
def promote():
    if not require_admin():
        return jsonify({"error": "admin only"}), 403
    username = request.form.get("username", "")
    db = get_db()
    db.execute("UPDATE users SET role='admin' WHERE username=?", (username,))
    db.commit()
    return jsonify({"promoted": username})


@app.route("/promotion-status")
def promotion_status():
    # Reveals the XSS->CSRF flag once a formerly-low-priv account is admin.
    db = get_db()
    row = db.execute(
        "SELECT role FROM users WHERE username='analyst'"
    ).fetchone()
    if row and row["role"] == "admin":
        return jsonify({"analyst_role": "admin", "flag": FLAG_XSSCSRF})
    return jsonify({"analyst_role": row["role"] if row else "unknown"})


@app.route("/api/v1/me")
def me():
    if "username" not in session:
        return jsonify({"error": "not logged in"}), 401
    db = get_db()
    row = db.execute(
        "SELECT username, role, email FROM users WHERE username=?",
        (session["username"],),
    ).fetchone()
    return jsonify(dict(row))


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8080)
