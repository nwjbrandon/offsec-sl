#!/usr/bin/env python3
"""Out-of-band (OOB) listener you control (LAB HELPER - this stands in for an external collaborator).

Purpose:
  * Confirm BLIND SSRF - every request the server makes to this host is logged. Read the log from
    your own host at  http://localhost:9001/_log  (this process is reachable both as `oob:9001`
    inside the Docker network and as 127.0.0.1:9001 from your host).
  * Provide a REDIRECT so you can practise the redirect-based filter bypass. Any request to
      /r?to=<url-encoded target>
    is logged and answered with  302 Location: <target>  so the server follows it onward.

Every hit records: time, source IP (the app container, proving the request came from the server),
method, and full path. A unique path in your payload lets you pick your own callback out of the log.

Stdlib only; run as:  python3 listener.py <port>
"""
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

HITS = []  # in-memory log; this is a single long-lived process


class Handler(BaseHTTPRequestHandler):
    def _record(self):
        HITS.append("%s  src=%s  %s %s" % (
            time.strftime("%H:%M:%S"), self.client_address[0], self.command, self.path))

    def _send(self, code, body, extra_headers=None):
        data = body.encode()
        self.send_response(code)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        # /_log is for YOU (read from the host); do not pollute the callback log with your own reads.
        if path == "/_log":
            body = "=== OOB callback log (%d hits) ===\n%s\n" % (
                len(HITS), "\n".join(HITS) if HITS else "(no callbacks yet)")
            self._send(200, body)
            return
        self._record()
        if path == "/r":
            qs = parse_qs(urlparse(self.path).query)
            to = unquote(qs.get("to", [""])[0])
            if to:
                self._send(302, "redirecting to %s\n" % to, {"Location": to})
                return
            self._send(400, "usage: /r?to=<url-encoded target>\n")
            return
        self._send(200, "callback received: %s\n" % self.path)

    def do_POST(self):
        self._record()
        self._send(200, "callback received (POST): %s\n" % self.path)

    def log_message(self, fmt, *args):
        sys.stderr.write("[oob] " + (fmt % args) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9001
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
