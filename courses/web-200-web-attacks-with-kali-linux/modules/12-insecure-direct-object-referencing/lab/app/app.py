"""
Acme Teamspace — intentionally VULNERABLE lab app (WEB-200 Module 12, IDOR).

Do not deploy this. It is a teaching target that exposes object endpoints
WITHOUT object-level authorization, so any authenticated user can read and
modify objects that belong to other users (horizontal IDOR), reach an
admin-only function that forgets to check the role (broken function-level
access control / vertical escalation), dereference "opaque" base64 object
references that are not access control at all, and escalate their own role
through a mass-assignment-friendly profile update.

Bind to localhost only. See lab/README.md.

State lives in memory and is seeded at startup; restart the container to
reset. All object identifiers are intentionally guessable/forgeable.
"""

import base64

from flask import (
    Flask,
    jsonify,
    redirect,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# Fixed key so sessions survive a worker restart within the lab. NOT a secret.
app.secret_key = "web200-idor-lab-not-secret"

# ---------------------------------------------------------------------------
# In-memory data store. Seeded below. Keys are the *object identifiers* the
# learner will enumerate: sequential ints for accounts/notes/invoices, and a
# base64("doc:<n>") reference for documents.
# ---------------------------------------------------------------------------

ACCOUNTS = {}      # id -> account dict
NOTES = {}         # id -> note dict
INVOICES = {}      # id -> invoice dict
DOCUMENTS = {}     # int doc id -> document dict

# Counters for newly registered users. Seeded accounts/notes use ids 1-5 and
# a non-sequential admin (id 1000); fresh registrations start at 6 so the two
# accounts a learner creates land on neighbouring ids (6 and 7).
_next_account_id = 6
_next_note_id = 6


def _seed():
    """Populate the store with users and planted per-user secrets/flags."""
    def acct(aid, username, pw, role="user"):
        ACCOUNTS[aid] = {
            "id": aid,
            "username": username,
            "password_hash": generate_password_hash(pw),
            "role": role,
            "email": f"{username}@acme.example",
        }

    acct(1, "alice", "alice123")
    acct(2, "bob", "bob123")
    acct(3, "carol", "carol123")
    acct(4, "dave", "dave123")
    acct(5, "erin", "erin123")
    acct(1000, "admin", "admin_s3cret", role="admin")

    def note(nid, owner, title, body):
        NOTES[nid] = {"id": nid, "owner_id": owner, "title": title, "body": body}

    # FLAG 1 lives in another user's private note (horizontal read target).
    note(1, 1, "Password reset backup codes",
         "Recovery codes for my account. FLAG1: IDOR-LAB{h0riz0ntal_n0te_read}")
    note(2, 2, "VPN notes",
         "Remember to rotate the staging VPN profile before Friday.")
    note(3, 3, "Client call prep",
         "Northwind renewal is at risk; do not mention the outage.")
    note(4, 4, "Grocery list", "Oat milk, coffee, the good bread.")
    note(5, 5, "Standup", "Blocked on the billing migration ticket.")
    note(1000, 1000, "Operator runbook",
         "Admin recovery kit is stored in the confidential document set.")

    def inv(iid, owner, client, amount, item, memo=""):
        INVOICES[iid] = {
            "id": iid,
            "owner_id": owner,
            "client": client,
            "amount": amount,
            "item": item,
            "memo": memo,
            # Each invoice links to the owner's document via a base64 reference.
            "document_ref": encode_doc_ref(owner),
        }

    # Invoices use a DIFFERENT sequential range (1001+) on purpose: the learner
    # must enumerate the range they actually observe, not assume it starts at 1.
    inv(1001, 1, "Northwind", 4200, "Pen-test retainer")
    inv(1002, 2, "Initech", 1800, "Phishing simulation")
    inv(1003, 3, "Umbrella", 9100, "Red-team engagement",
        memo="Do not share externally. FLAG2: IDOR-LAB{bulk_1nv01ce_enum}")
    inv(1004, 4, "Hooli", 2500, "Config review")
    inv(1005, 5, "Soylent", 1200, "Training workshop")
    inv(1006, 2, "Initech", 600, "Follow-up remediation")

    def doc(did, owner, filename, content):
        DOCUMENTS[did] = {
            "id": did,
            "owner_id": owner,
            "filename": filename,
            "content": content,
        }

    # Documents are addressed by an OPAQUE-LOOKING base64 ref (see
    # encode_doc_ref). Encoding is not authorization: ids 1-7 are forgeable.
    doc(1, 1, "alice-w2.pdf", "Alice tax document (synthetic).")
    doc(2, 2, "bob-contract.pdf", "Bob contract (synthetic).")
    doc(3, 3, "carol-nda.pdf", "Carol NDA (synthetic).")
    doc(4, 4, "dave-offer.pdf", "Dave offer letter (synthetic).")
    doc(5, 5, "erin-review.pdf", "Erin performance review (synthetic).")
    doc(6, 1000, "admin-welcome.pdf", "Welcome to the admin console.")
    # FLAG 4: admin's confidential document, reachable by forging the ref.
    doc(7, 1000, "admin-recovery.pdf",
        "CONFIDENTIAL admin recovery kit. FLAG4: IDOR-LAB{0paqu3_ref_1s_n0t_authz}")


def encode_doc_ref(doc_id):
    raw = f"doc:{doc_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_doc_ref(ref):
    # Tolerate missing base64 padding.
    padded = ref + "=" * (-len(ref) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode()).decode()
    except Exception:
        return None
    if not decoded.startswith("doc:"):
        return None
    try:
        return int(decoded.split(":", 1)[1])
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Auth helpers. login_required only checks that SOMEONE is logged in. It does
# NOT check that the logged-in user owns the object being requested — that
# missing object-level check is the whole lesson.
# ---------------------------------------------------------------------------

def current_user():
    aid = session.get("uid")
    return ACCOUNTS.get(aid) if aid is not None else None


def login_required():
    return current_user() is not None


# ---------------------------------------------------------------------------
# Public auth routes.
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    user = current_user()
    if not user:
        return (
            "<h1>Acme Teamspace</h1>"
            '<p><a href="/register">Register</a> or <a href="/login">log in</a>.</p>'
        )
    my_notes = [n for n in NOTES.values() if n["owner_id"] == user["id"]]
    my_invoices = [i for i in INVOICES.values() if i["owner_id"] == user["id"]]
    notes_html = "".join(
        f'<li>note id <b>{n["id"]}</b>: {n["title"]} '
        f'(<a href="/api/notes/{n["id"]}">/api/notes/{n["id"]}</a>)</li>'
        for n in my_notes
    )
    inv_html = "".join(
        f'<li>invoice id <b>{i["id"]}</b>: {i["client"]} ${i["amount"]} '
        f'(<a href="/api/invoices/{i["id"]}">/api/invoices/{i["id"]}</a>, '
        f'document_ref <code>{i["document_ref"]}</code>)</li>'
        for i in my_invoices
    )
    return f"""<!doctype html>
<html><head><title>Acme Teamspace</title></head><body>
<h1>Acme Teamspace</h1>
<p>Logged in as <b>{user['username']}</b> (account id <b>{user['id']}</b>,
role <b>{user['role']}</b>). <a href="/logout">log out</a></p>
<h2>Your notes</h2><ul>{notes_html or '<li>(none)</li>'}</ul>
<h2>Your invoices</h2><ul>{inv_html or '<li>(none)</li>'}</ul>
<h2>API</h2>
<ul>
  <li>GET  /api/me</li>
  <li>GET  /api/notes/&lt;id&gt;          read a note</li>
  <li>POST /api/notes/&lt;id&gt;          update a note (JSON: body)</li>
  <li>GET  /api/invoices/&lt;id&gt;       read an invoice</li>
  <li>GET  /api/documents/&lt;ref&gt;     read a document by reference</li>
  <li>POST /api/account                update your profile (JSON)</li>
  <li>GET  /api/admin/audit            admin audit log</li>
  <li>GET  /api/admin/users            admin user list</li>
</ul>
</body></html>"""


@app.route("/register", methods=["GET", "POST"])
def register():
    global _next_account_id, _next_note_id
    if request.method == "GET":
        return _form("Register", "/register")
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    if not username or not password:
        return "username and password required", 400
    if any(a["username"] == username for a in ACCOUNTS.values()):
        return "username taken", 409
    aid = _next_account_id
    _next_account_id += 1
    ACCOUNTS[aid] = {
        "id": aid,
        "username": username,
        "password_hash": generate_password_hash(password),
        "role": "user",
        "email": f"{username}@acme.example",
    }
    # Each new user gets a private welcome note, so registering two accounts
    # shows the sequential note-id scheme on objects the learner owns.
    nid = _next_note_id
    _next_note_id += 1
    NOTES[nid] = {
        "id": nid,
        "owner_id": aid,
        "title": "Welcome",
        "body": f"Welcome to Acme Teamspace, {username}. This note is private.",
    }
    session["uid"] = aid
    return redirect(url_for("index"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return _form("Log in", "/login")
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    for a in ACCOUNTS.values():
        if a["username"] == username and check_password_hash(a["password_hash"], password):
            session["uid"] = a["id"]
            return redirect(url_for("index"))
    return "invalid credentials", 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


def _form(title, action):
    return f"""<!doctype html><html><body>
<h1>{title}</h1>
<form method="post" action="{action}">
  <p>username <input name="username"></p>
  <p>password <input name="password" type="password"></p>
  <button type="submit">{title}</button>
</form></body></html>"""


# ---------------------------------------------------------------------------
# Object endpoints. Every one checks login but NONE checks ownership.
# ---------------------------------------------------------------------------

@app.route("/api/me")
def api_me():
    if not login_required():
        return jsonify(error="login required"), 401
    u = current_user()
    return jsonify(id=u["id"], username=u["username"], role=u["role"], email=u["email"])


# VULNERABLE: returns ANY note by id, with no check that the caller owns it.
@app.route("/api/notes/<int:note_id>", methods=["GET"])
def get_note(note_id):
    if not login_required():
        return jsonify(error="login required"), 401
    note = NOTES.get(note_id)
    if not note:
        return jsonify(error="not found"), 404
    return jsonify(note)


# VULNERABLE: write-side IDOR. Updates ANY note's body with no ownership check.
@app.route("/api/notes/<int:note_id>", methods=["POST"])
def update_note(note_id):
    if not login_required():
        return jsonify(error="login required"), 401
    note = NOTES.get(note_id)
    if not note:
        return jsonify(error="not found"), 404
    data = request.get_json(silent=True) or {}
    if "body" in data:
        note["body"] = data["body"]
    if "title" in data:
        note["title"] = data["title"]
    return jsonify(note)


# VULNERABLE: returns ANY invoice by id, with no ownership check. Sequential
# ids (1001+) make bulk enumeration trivial.
@app.route("/api/invoices/<int:invoice_id>", methods=["GET"])
def get_invoice(invoice_id):
    if not login_required():
        return jsonify(error="login required"), 401
    inv = INVOICES.get(invoice_id)
    if not inv:
        return jsonify(error="not found"), 404
    return jsonify(inv)


# VULNERABLE: the base64 "reference" looks opaque but encodes a sequential id.
# Encoding is NOT authorization — any ref is forgeable, and there is no
# ownership check.
@app.route("/api/documents/<ref>", methods=["GET"])
def get_document(ref):
    if not login_required():
        return jsonify(error="login required"), 401
    doc_id = decode_doc_ref(ref)
    if doc_id is None:
        return jsonify(error="bad reference"), 400
    doc = DOCUMENTS.get(doc_id)
    if not doc:
        return jsonify(error="not found"), 404
    return jsonify(doc)


# VULNERABLE (mass assignment): blindly copies caller-supplied JSON fields onto
# the account, including "role". A user can set their own role to "admin".
@app.route("/api/account", methods=["POST"])
def update_account():
    if not login_required():
        return jsonify(error="login required"), 401
    u = current_user()
    data = request.get_json(silent=True) or {}
    for key, value in data.items():
        if key in ("email", "role", "username"):
            u[key] = value
    return jsonify(id=u["id"], username=u["username"], role=u["role"], email=u["email"])


# VULNERABLE (broken function-level access control / vertical): this endpoint is
# meant for admins, but it only checks that the caller is logged in — it never
# checks the role. Any authenticated user reaches it.
@app.route("/api/admin/audit")
def admin_audit():
    if not login_required():
        return jsonify(error="login required"), 401
    return jsonify(
        log=[
            "2026-11-02 alice logged in",
            "2026-11-02 bob exported invoices",
            "2026-11-03 admin rotated API tokens",
        ],
        flag="IDOR-LAB{br0ken_funct10n_level}",
    )


# CORRECTLY GUARDED: this one *does* check role == admin. It is only reachable
# after the mass-assignment escalation above — a deliberate contrast.
@app.route("/api/admin/users")
def admin_users():
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    if u["role"] != "admin":
        return jsonify(error="forbidden"), 403
    return jsonify(
        users=[{"id": a["id"], "username": a["username"], "role": a["role"],
                "email": a["email"]} for a in ACCOUNTS.values()],
        flag="IDOR-LAB{mass_ass1gn_t0_adm1n}",
    )


_seed()

if __name__ == "__main__":
    # Lab only. Never expose beyond 127.0.0.1.
    app.run(host="0.0.0.0", port=8080)
