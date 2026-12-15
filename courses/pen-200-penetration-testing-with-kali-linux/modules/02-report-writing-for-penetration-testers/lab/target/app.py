#!/usr/bin/env python3
"""
PEN-200 Module 02 - INTENTIONALLY VULNERABLE practice target ("Acme Ops Console").

This exists ONLY so a learner can reproduce, on their own machine, the raw
artifacts shipped in ../artifacts and then practise WRITING THEM UP. It is a
deliberately insecure teaching app. Do NOT deploy it anywhere reachable from a
network you do not own. It binds to 0.0.0.0 inside its own container; the lab's
docker-compose publishes it only to 127.0.0.1 on the host.

Pure Python standard library - no third-party packages, so it runs unchanged on
the pinned python:3.12-slim image with no pip install.

The intentional bug: the /diag/ping endpoint concatenates the `host` query
parameter into a shell command (OS command injection, CWE-78), unauthenticated.
The login (/login) accepts default credentials admin/admin (a second, lesser
issue). Both are here on purpose for you to find and report.
"""
import html
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

LISTEN = ("0.0.0.0", 8080)

LANDING = (
    "<h1>Acme Ops Console</h1>"
    "<p><a href='/login'>login</a></p>"
    "<p><a href='/diag'>network tools</a></p>"
    "<footer>Ops Console v1.3</footer>"
)

DIAG = (
    "<h1>Network tools</h1>"
    "<form method='get' action='/diag/ping'>"
    "Ping a host: <input name='host' value='127.0.0.1'>"
    "<button>Ping</button></form>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeOps/1.3"

    def _send(self, body, code=200, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        path, qs = url.path, parse_qs(url.query)

        if path == "/":
            return self._send(LANDING)
        if path == "/login":
            return self._send(
                "<h1>Login</h1><form method='post' action='/login'>"
                "user <input name='user'> pass <input name='pass' type='password'>"
                "<button>Sign in</button></form>")
        if path == "/diag":
            return self._send(DIAG)
        if path == "/diag/ping":
            host = qs.get("host", [""])[0]
            # VULNERABLE ON PURPOSE: user input concatenated into a shell command.
            cmd = "ping -c 1 " + host
            try:
                out = subprocess.run(
                    cmd, shell=True, capture_output=True, text=True, timeout=10
                ).stdout
            except Exception as e:  # noqa: BLE001 - teaching app
                out = "error: %s" % e
            return self._send(out, ctype="text/plain; charset=utf-8")
        return self._send("<h1>404</h1>", code=404)

    def do_POST(self):
        url = urlparse(self.path)
        if url.path == "/login":
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length).decode("utf-8", "replace")
            params = parse_qs(body)
            user = params.get("user", [""])[0]
            pw = params.get("pass", [""])[0]
            # VULNERABLE ON PURPOSE: default credentials.
            if user == "admin" and pw == "admin":
                return self._send(
                    "<h1>Admin settings</h1><p>Welcome, %s.</p>"
                    "<p>(default-credential login succeeded)</p>"
                    % html.escape(user))
            return self._send("<h1>Login failed</h1>", code=401)
        return self._send("<h1>404</h1>", code=404)

    def log_message(self, fmt, *args):
        # keep a simple access log on stderr so learners can see detection signal
        super().log_message(fmt, *args)


if __name__ == "__main__":
    print("[*] Acme Ops Console (INTENTIONALLY VULNERABLE) on %s:%d" % LISTEN)
    ThreadingHTTPServer(LISTEN, Handler).serve_forever()
