#!/usr/bin/env python3
"""Learner-controlled out-of-band (OOB) listener for the XXE lab (LOCAL LAB ONLY).

This is the "attacker server" your XXE payloads call back to. It does two jobs at once:

  1. Serves static files from a directory (default /srv/www) so you can HOST a malicious
     external DTD, e.g. http://oob:8000/evil.dtd  (the vulnerable app fetches it by the compose
     service name `oob`; you read it from the host as http://localhost:8000/).
  2. LOGS every request it receives — method, path, full query string, and body — to stdout,
     so you can SEE an SSRF callback land or a file's contents arrive URL-encoded in a query.

Run (host):       python3 listener.py 8000 ./www
Run (container):  handled by docker-compose.yml

Teaching aid for XXE against a target you own. Do not deploy anywhere real.
"""
import os
import sys
from datetime import datetime
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus


class Handler(SimpleHTTPRequestHandler):
    def _stamp(self, kind, body=""):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print("[%s] %s %s" % (ts, kind, self.path), flush=True)
        # The decoded path/query is where exfiltrated file contents show up.
        print("           decoded: %s" % unquote_plus(self.path), flush=True)
        if body:
            print("           body:    %s" % unquote_plus(body), flush=True)

    def do_GET(self):
        self._stamp("GET ")
        # Serve files from the www dir (your hosted DTDs) for any path that maps to a real file;
        # otherwise reply 200 so SSRF/exfil callbacks to arbitrary paths still complete cleanly.
        path = self.translate_path(self.path)
        if os.path.isfile(path):
            return super().do_GET()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        self._stamp("POST", body)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass  # suppress the default access log; we print our own, richer line


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    webroot = sys.argv[2] if len(sys.argv) > 2 else "./www"
    os.makedirs(webroot, exist_ok=True)
    os.chdir(webroot)
    print("[*] XXE OOB listener on 0.0.0.0:%d  (serving %s, lab only)" % (port, webroot),
          flush=True)
    print("[*] Drop your malicious DTD in %s and it is served at /<name>.dtd" % webroot,
          flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
