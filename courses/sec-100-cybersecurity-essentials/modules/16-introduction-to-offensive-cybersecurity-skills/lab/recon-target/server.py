#!/usr/bin/env python3
"""Tiny, SAFE local recon target for SEC-100 Module 16, Exercise 4.

Serves three things on 127.0.0.1:8088 so a learner can practise *passive*,
non-intrusive enumeration (reading a banner and a robots.txt) on their OWN box:

  GET  /            -> a benign welcome page with a custom Server banner
  GET  /robots.txt  -> a robots file whose Disallow comment hides a MARKER
  everything else   -> 404

There is nothing to "exploit" here. The exercise is simply to look, the way the
first, gentlest step of any authorized engagement does. Standard library only.
Run with:  python3 -I server.py
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "0.0.0.0"   # inside the container; the compose file maps ONLY 127.0.0.1:8088 on the host
PORT = 8088
BANNER = "NorthwindLab-Recon/1.0"
MARKER = "MARKER{passive_recon_on_your_own_box}"

INDEX = b"""<!doctype html>
<html><head><title>Northwind Lab - recon target</title></head>
<body>
<h1>Northwind Lab recon target</h1>
<p>This is a local practice banner. Nothing here is a real service.</p>
<!-- A well-behaved crawler always checks /robots.txt first. So does a tidy tester. -->
</body></html>
"""

ROBOTS = (
    "User-agent: *\n"
    "Disallow: /admin/\n"
    "Disallow: /backup/\n"
    "# Note left by a careless admin -- the kind of thing passive recon turns up:\n"
    f"# recon-marker: {MARKER}\n"
).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = BANNER      # shows up in the Server: response header (a "banner")
    sys_version = ""             # hide the default "Python/3.x" suffix

    def _send(self, status, body, ctype):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Recon-Hint", "a tidy tester always reads /robots.txt")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, INDEX, "text/html; charset=utf-8")
        elif self.path == "/robots.txt":
            self._send(200, ROBOTS, "text/plain; charset=utf-8")
        else:
            self._send(404, b"not found\n", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args):
        # Quiet logging so the container output stays readable.
        return


if __name__ == "__main__":
    print(f"recon target listening on {HOST}:{PORT} (banner: {BANNER})")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
