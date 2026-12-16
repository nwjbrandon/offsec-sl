#!/usr/bin/env python3
"""
PEN-210 Module 12 lab - a deliberately weak captive-portal gateway.

This is EDUCATIONAL, VULNERABLE-BY-DESIGN software. It models how a consumer
captive-portal gateway enforces access so you can practise the bypasses locally
over HTTP, with no radio and no third-party network. Do not deploy it anywhere.

Model
-----
A real gateway reads the client's MAC off its 802.11 frames and decides whether
to forward traffic. Here, the client's MAC is supplied by the `X-Client-MAC`
request header (the local stand-in for that L2 address). Send no header and you
are the unauthorized device `de:ad:be:ef:00:01`.

Enforcement (all intentionally weak):
  * network access is gated on the MAC being in an in-memory allow-table
  * the portal issues an UNSIGNED base64(JSON) session cookie carrying `role`
  * the walled garden leaks the allow-table via /status and leaves DNS open
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# --- configuration -------------------------------------------------------
DEFAULT_MAC = "de:ad:be:ef:00:01"          # your unauthorized device
SEED_AUTHORIZED = {"aa:bb:cc:00:11:22"}    # a pre-authorized "kiosk" device
GUEST_VOUCHER = "GUEST-7F3A"               # the only valid voucher in the lab

FLAG_MAC = "OSWP210{mac_allowlist_is_not_authentication}"
FLAG_SESSION = "OSWP210{unsigned_session_cookies_are_forgeable}"
FLAG_VAULT = "OSWP210{spoofed_mac_plus_forged_admin_equals_full_bypass}"

# In-memory allow-table, re-seeded on every container start (deterministic).
AUTHORIZED = set(SEED_AUTHORIZED)

PORTAL_HTML = """<!doctype html>
<title>CoffeeNet Wi-Fi - Sign in</title>
<h1>Welcome to CoffeeNet Free Wi-Fi</h1>
<p>You must sign in before using the internet.</p>
<form method="POST" action="/portal/login">
  <label>Voucher code: <input name="voucher"></label>
  <button type="submit">Connect</button>
</form>
<p><a href="/terms">Terms of service</a></p>
<!-- staff kiosks are pre-provisioned by MAC; see /status for the device list -->
"""

TERMS_HTML = """<!doctype html>
<title>CoffeeNet - Terms</title>
<h1>Terms of Service</h1>
<p>Be nice. One device per voucher. Sessions are tracked by device.</p>
"""


# --- helpers -------------------------------------------------------------
def client_mac(headers):
    return headers.get("X-Client-MAC", DEFAULT_MAC).strip().lower()


def make_session(mac, role):
    raw = json.dumps({"mac": mac, "role": role}).encode()
    return base64.urlsafe_b64encode(raw).decode()


def read_session(headers):
    """Decode the UNSIGNED session cookie. No integrity check - that's the bug."""
    cookie = headers.get("Cookie", "")
    token = None
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith("session="):
            token = part[len("session="):]
            break
    if not token:
        return {}
    try:
        pad = "=" * (-len(token) % 4)
        return json.loads(base64.urlsafe_b64decode(token + pad).decode())
    except Exception:
        return {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):  # keep the container log readable
        print("portal: %s - %s" % (self.address_string(), fmt % args))

    # -- response helpers --
    def send_text(self, code, body, ctype="text/plain; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def redirect(self, location="/portal"):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- routing --
    def do_GET(self):
        path = urlparse(self.path).path
        mac = client_mac(self.headers)
        authorized = mac in AUTHORIZED

        # walled garden: always reachable pre-auth
        if path == "/portal":
            return self.send_text(200, PORTAL_HTML, "text/html; charset=utf-8")
        if path == "/terms":
            return self.send_text(200, TERMS_HTML, "text/html; charset=utf-8")
        if path == "/status":
            # leaks the allow-table (models sniffing authorized MACs off the air)
            return self.send_text(200, json.dumps({
                "ssid": "CoffeeNet",
                "your_mac": mac,
                "authorized": authorized,
                "authorized_macs": sorted(AUTHORIZED),
            }) + "\n", "application/json")
        if path == "/favicon.ico":
            return self.send_text(404, "")

        # OS captive-portal detection probes
        if path == "/generate_204":                      # Android
            if authorized:
                return self.send_text(204, "")
            return self.redirect()
        if path == "/hotspot-detect.html":               # Apple
            if authorized:
                return self.send_text(200, "Success", "text/html")
            return self.redirect()
        if path == "/ncsi.txt":                          # Windows
            if authorized:
                return self.send_text(200, "Microsoft NCSI")
            return self.redirect()

        # protected resources
        if path == "/protected/flag":
            if authorized:
                return self.send_text(200, FLAG_MAC + "\n")
            return self.redirect()

        if path == "/protected/admin":
            sess = read_session(self.headers)
            if sess.get("role") == "admin":
                return self.send_text(200, FLAG_SESSION + "\n")
            return self.send_text(403, "admin role required (check your session cookie)\n")

        if path == "/protected/vault":
            sess = read_session(self.headers)
            mac_ok = authorized
            role_ok = sess.get("role") == "admin"
            if mac_ok and role_ok:
                body = (FLAG_VAULT + "\n\n"
                        "Weakest control: authorization is anchored to the MAC "
                        "address. Bind the session to a signed/authenticated "
                        "identity over HTTPS instead and the whole chain fails.\n")
                return self.send_text(200, body)
            missing = []
            if not mac_ok:
                missing.append("authorized MAC (network gate)")
            if not role_ok:
                missing.append("admin session (app gate)")
            return self.send_text(403, "vault locked - missing: " + "; ".join(missing) + "\n")

        # default: unauthenticated clients are captured, authorized ones pass
        if path == "/":
            if authorized:
                return self.send_text(200, "You are online. Enjoy CoffeeNet.\n")
            return self.redirect()

        # any other path -> redirect unauthenticated clients to the portal
        if authorized:
            return self.send_text(200, "forwarded: %s\n" % path)
        return self.redirect()

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/portal/login":
            return self.redirect()
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode() if length else ""
        voucher = (parse_qs(body).get("voucher", [""])[0]).strip()
        mac = client_mac(self.headers)

        if voucher == GUEST_VOUCHER:
            AUTHORIZED.add(mac)                      # gateway allows this MAC now
            token = make_session(mac, "guest")       # unsigned guest session
            return self.send_text(
                200,
                "Signed in as guest. You are online.\n",
                extra=[("Set-Cookie", "session=%s; Path=/" % token)],
            )
        return self.send_text(403, "invalid voucher\n")


def main():
    port = int(os.environ.get("PORT", "8080"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print("portal: captive-portal gateway listening on :%d" % port)
    print("portal: seeded authorized MACs: %s" % sorted(AUTHORIZED))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
