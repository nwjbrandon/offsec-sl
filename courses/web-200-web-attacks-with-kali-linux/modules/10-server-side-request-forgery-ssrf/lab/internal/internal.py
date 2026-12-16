#!/usr/bin/env python3
"""Internal-only service (LOCAL LAB ONLY).

Models an internal microservice that trusts the network: it has NO authentication because it assumes
"anyone who can reach me is already inside." It is NOT published to the host by docker-compose, so you
cannot curl it directly - only the vulnerable fetcher (via SSRF) sits on a network that can reach it.

  GET /         index listing the endpoints
  GET /secret   the planted internal flag
  GET /healthz  liveness

Stdlib only; run as:  python3 internal.py <port>
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = "WEB200-SSRF-INTERNAL-7b3f9c2e"

INDEX = (
    "billing-internal v1 (INTERNAL NETWORK ONLY - no auth by design)\n"
    "  GET /secret   -> service-to-service shared secret\n"
    "  GET /healthz  -> liveness\n"
    "If you are reading this from outside the internal network, something is forwarding for you.\n"
)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, INDEX)
        elif path == "/secret":
            self._send(200, "internal_secret=%s\n" % SECRET)
        elif path == "/healthz":
            self._send(200, "ok\n")
        else:
            self._send(404, "not found\n")

    def log_message(self, fmt, *args):
        sys.stderr.write("[internal] " + (fmt % args) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
