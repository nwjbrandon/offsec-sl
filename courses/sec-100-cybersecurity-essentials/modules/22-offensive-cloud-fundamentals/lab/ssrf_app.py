#!/usr/bin/env python3
"""
ssrf_app.py -- a deliberately VULNERABLE "fetch a URL" web app, standard-library
only. It models the common feature that causes Server-Side Request Forgery
(SSRF): the server fetches a URL the user supplies and returns the body. An
attacker abuses this to make the SERVER request the metadata service and hand
back the stolen credentials.

Listens on 127.0.0.1:8170 by default.

Run it (in one terminal), with the mock IMDS already running:
    python3 -I imds_mock.py            # terminal A (metadata, port 8169)
    python3 -I ssrf_app.py             # terminal B (this app, port 8170)

Then, as the attacker (terminal C), make the app fetch the metadata URL:
    curl 'http://127.0.0.1:8170/fetch?url=http://127.0.0.1:8169/latest/meta-data/iam/security-credentials/app-s3-role'

The response body is the (fake) role credentials, including the flag -- you just
stole them THROUGH the server, exactly as the SSRF -> IMDS chain does in reality.

SAFETY GUARD (not the vulnerability fix): to keep this lab strictly local, the
fetcher only allows loopback / link-local hosts. It will refuse to reach the
internet. The real-world fix for SSRF is URL allowlisting + blocking metadata
addresses; see content.md. Stop with Ctrl-C.
"""
import argparse
import ipaddress
import socket
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

# Lab safety guard only: never let this demo app reach anything but the local
# machine / the link-local metadata address. This is NOT the SSRF fix.
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "169.254.169.254"}


def host_is_local(host):
    if host in ALLOWED_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        return ip.is_loopback or ip.is_link_local
    except Exception:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[ssrf-app] " + (fmt % args))

    def _send(self, code, body, ctype="text/plain"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            self._send(200,
                       "Image/URL preview service.\n"
                       "Usage: GET /fetch?url=<http-url>\n")
            return
        if parsed.path != "/fetch":
            self._send(404, "not found")
            return

        qs = urllib.parse.parse_qs(parsed.query)
        url = (qs.get("url") or [""])[0]
        if not url:
            self._send(400, "missing ?url=")
            return

        target = urllib.parse.urlparse(url)
        if target.scheme not in ("http", "https"):
            self._send(400, "only http(s) URLs are supported")
            return
        if not host_is_local(target.hostname or ""):
            # Lab guard: refuse non-local targets so nothing leaves your machine.
            self._send(403, "lab guard: this demo only fetches local/link-local URLs")
            return

        # THE VULNERABILITY: the server blindly fetches a user-supplied URL.
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "preview-bot/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = resp.read()
            self._send(200, b"[fetched by server]\n" + body)
        except Exception as exc:  # noqa: BLE001
            self._send(502, f"fetch failed: {exc}")


def main():
    ap = argparse.ArgumentParser(description="Vulnerable SSRF demo app (SEC-100 M22).")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8170)
    args = ap.parse_args()
    print(f"[ssrf-app] vulnerable preview service on http://{args.host}:{args.port}")
    print("[ssrf-app] try: /fetch?url=http://127.0.0.1:8169/latest/meta-data/   Ctrl-C to stop")
    HTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
