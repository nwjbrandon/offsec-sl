#!/usr/bin/env python3
"""
ACME Bank - an intentionally CSRF-vulnerable training app for WEB-200 Module 03.

LOCAL LAB USE ONLY. This app has deliberate security holes. Never expose it off-host.
It is bound to 127.0.0.1 by docker-compose and should stay there.

State is kept in memory for a single learner. There is one account, "victim".
A DVWA-style security level (low | medium | high) controls the CSRF defenses so you
can watch each layer appear:

    low     no anti-CSRF token anywhere; session cookie is SameSite=None
    medium  the e-mail form requires a token, but the token is PREDICTABLE and not
            bound to the session, and the GET transfer endpoint has NO token at all
    high    per-session random token (constant-time compared) + Origin/Referer check
            + session cookie is SameSite=Strict  ->  cross-site forgery is blocked

Two state changes reveal a flag when an attacker-controlled value lands:
    - e-mail changed to attacker@evil.local          -> WEB200-CSRF{...email...}
    - a transfer of >=500 to payee "mallory" succeeds -> WEB200-CSRF{...transfer...}
"""
import hashlib
import hmac
import secrets

from flask import Flask, request, make_response, redirect

app = Flask(__name__)

# ---------------------------------------------------------------- state
SESSIONS = {}  # sid -> {"user": str, "level": str, "token": str}
ACCOUNT = {
    "email": "victim@acme-bank.local",
    "balance": 1000,
    "payees": [],          # list of dicts: {"to": name, "amount": int}
    "email_flag": False,
    "transfer_flag": False,
}
CREDS = {"victim": "hunter2"}

EMAIL_FLAG = "WEB200-CSRF{f0rged_p0st_changed_the_email}"
XFER_FLAG = "WEB200-CSRF{g3t_req_quietly_m0ved_the_money}"
ATTACKER_EMAIL = "attacker@evil.local"

# SameSite attribute set on the session cookie for each level.
SAMESITE = {"low": "None", "medium": "None", "high": "Strict"}

# The bank's own origin. The high-level Origin/Referer check compares against this.
BANK_ORIGIN = "http://127.0.0.1:8080"


# ---------------------------------------------------------------- helpers
def current():
    """Return (sid, session_dict_or_None) for the request."""
    sid = request.cookies.get("sid")
    return sid, SESSIONS.get(sid)


def set_session_cookie(resp, sid, level):
    """(Re)issue the session cookie with the SameSite attribute for this level.

    secure=True is required for SameSite=None. Browsers accept Secure cookies over
    http when the host is a loopback address (127.0.0.1 / localhost), so this works
    without TLS while keeping the SameSite semantics realistic.
    """
    resp.set_cookie(
        "sid", sid, secure=True, httponly=True, samesite=SAMESITE[level], path="/"
    )
    return resp


def predictable_token(user):
    """The MEDIUM-level token. It depends only on the username, not on the session,
    so anyone who knows the victim's username can reproduce it. This is the classic
    'token not tied to the session / predictable' flaw."""
    return hashlib.md5(("acme-static-salt:" + user).encode()).hexdigest()


def origin_ok():
    """HIGH-level check: the request must have come from the bank's own pages."""
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer", "")
    if origin is not None:
        return origin == BANK_ORIGIN
    # No Origin header (older browsers / same-origin GET) -> fall back to Referer.
    return referer.startswith(BANK_ORIGIN + "/")


def page(body, sess):
    lvl = sess["level"] if sess else "low"
    nav = (
        f"<p style='color:#555'>Logged in as <b>{sess['user']}</b> | "
        f"security level: <b>{lvl}</b> (SameSite={SAMESITE[lvl]}) | "
        f"<a href='/security'>change level</a> | <a href='/logout'>logout</a></p>"
        if sess
        else "<p><a href='/login'>login</a></p>"
    )
    return f"<!doctype html><title>ACME Bank</title><h1>ACME Bank</h1>{nav}{body}"


# ---------------------------------------------------------------- routes
@app.route("/")
def home():
    _, sess = current()
    return page("<p>Welcome to ACME Bank (training target).</p>", sess)


@app.route("/login", methods=["GET", "POST"])
def login():
    _, sess = current()
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if CREDS.get(u) == p:
            sid = secrets.token_hex(16)
            SESSIONS[sid] = {"user": u, "level": "low", "token": secrets.token_urlsafe(24)}
            resp = make_response(redirect("/account"))
            return set_session_cookie(resp, sid, "low")
        return page("<p style='color:red'>bad credentials</p>" + _login_form(), None)
    if sess:
        return redirect("/account")
    return page(_login_form(), None)


def _login_form():
    return (
        "<form method='post'>"
        "<p>username <input name='username' value='victim'></p>"
        "<p>password <input name='password' type='password'></p>"
        "<button>login</button></form>"
        "<p style='color:#888'>demo creds: victim / hunter2</p>"
    )


@app.route("/logout")
def logout():
    sid, _ = current()
    SESSIONS.pop(sid, None)
    resp = make_response(redirect("/"))
    resp.delete_cookie("sid")
    return resp


@app.route("/security", methods=["GET", "POST"])
def security():
    sid, sess = current()
    if not sess:
        return redirect("/login")
    if request.method == "POST":
        lvl = request.form.get("level", "low")
        if lvl in SAMESITE:
            sess["level"] = lvl
        resp = make_response(redirect("/account"))
        return set_session_cookie(resp, sid, sess["level"])
    opts = "".join(
        f"<option {'selected' if l == sess['level'] else ''}>{l}</option>"
        for l in ("low", "medium", "high")
    )
    return page(
        f"<form method='post'>security level: <select name='level'>{opts}</select>"
        "<button>set</button></form>",
        sess,
    )


@app.route("/account")
def account():
    _, sess = current()
    if not sess:
        return redirect("/login")
    lvl = sess["level"]

    # The e-mail form. The token field only appears at medium/high.
    token_field = ""
    if lvl == "medium":
        token_field = (
            f"<input type='hidden' name='user_token' value='{predictable_token(sess['user'])}'>"
        )
    elif lvl == "high":
        token_field = f"<input type='hidden' name='user_token' value='{sess['token']}'>"

    body = [
        f"<h2>Profile</h2><p>Current e-mail: <b>{ACCOUNT['email']}</b></p>",
        "<form method='post' action='/account/email'>"
        f"new e-mail <input name='email'>{token_field}<button>update</button></form>",
        f"<h2>Accounts</h2><p>Balance: <b>${ACCOUNT['balance']}</b></p>",
        "<p>Payees: " + (", ".join(f"{p['to']}(${p['amount']})" for p in ACCOUNT["payees"]) or "none") + "</p>",
        "<p>Transfer (GET): "
        "<code>/account/transfer?to=NAME&amount=NUM</code></p>",
    ]

    flags = []
    if ACCOUNT["email_flag"]:
        flags.append(f"e-mail CSRF flag: <code>{EMAIL_FLAG}</code>")
    if ACCOUNT["transfer_flag"]:
        flags.append(f"transfer CSRF flag: <code>{XFER_FLAG}</code>")
    if flags:
        body.append("<h2 style='color:green'>Captured</h2><p>" + "<br>".join(flags) + "</p>")

    return page("".join(body), sess)


@app.route("/account/email", methods=["POST"])
def change_email():
    _, sess = current()
    if not sess:
        return "not authenticated", 401
    lvl = sess["level"]

    if lvl == "medium":
        if request.form.get("user_token") != predictable_token(sess["user"]):
            return "CSRF token missing or invalid", 403
    elif lvl == "high":
        if not origin_ok():
            return "cross-origin request rejected (Origin/Referer check)", 403
        if not hmac.compare_digest(request.form.get("user_token", ""), sess["token"]):
            return "CSRF token missing or invalid", 403

    new = request.form.get("email", "")
    if new:
        ACCOUNT["email"] = new
        if new == ATTACKER_EMAIL:
            ACCOUNT["email_flag"] = True
    return redirect("/account")


@app.route("/account/transfer")
def transfer():
    """State-changing action over GET -> vulnerable to <img>/navigation CSRF.
    Note the MEDIUM level does NOT protect this endpoint: the token was only added
    to the e-mail form. HIGH protects it with the Origin/Referer check."""
    _, sess = current()
    if not sess:
        return "not authenticated", 401
    lvl = sess["level"]

    if lvl == "high" and not origin_ok():
        return "cross-origin request rejected (Origin/Referer check)", 403

    to = request.args.get("to", "")
    try:
        amount = int(request.args.get("amount", "0"))
    except ValueError:
        amount = 0
    if to and 0 < amount <= ACCOUNT["balance"]:
        ACCOUNT["balance"] -= amount
        ACCOUNT["payees"].append({"to": to, "amount": amount})
        if to.lower() == "mallory" and amount >= 500:
            ACCOUNT["transfer_flag"] = True
    return redirect("/account")


@app.route("/reset")
def reset():
    """Reset account state without restarting the container."""
    ACCOUNT.update(
        {
            "email": "victim@acme-bank.local",
            "balance": 1000,
            "payees": [],
            "email_flag": False,
            "transfer_flag": False,
        }
    )
    return redirect("/account")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
