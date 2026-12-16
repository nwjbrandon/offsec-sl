#!/usr/bin/env python3
"""Mock cloud Instance Metadata Service - IMDSv1 style (LOCAL LAB ONLY).

This imitates the link-local metadata endpoint that real cloud instances expose at
169.254.169.254. docker-compose pins this container to that exact IP on an internal network so you
can practise the request realistically WITHOUT ever touching a real cloud provider. The credentials
below are FAKE and exist only to be a flag.

IMDSv1 behaviour modelled here: any GET succeeds with no authentication. (Real IMDSv2 would require a
token obtained via a PUT with a special header and a low IP TTL - which a GET-only SSRF usually cannot
perform. See content.md and the mitigation section.)

Interesting paths:
  GET /latest/meta-data/                                                index
  GET /latest/meta-data/iam/security-credentials/                       role name
  GET /latest/meta-data/iam/security-credentials/web200-demo-role       fake credentials (the flag)
  GET /latest/meta-data/instance-id, .../local-ipv4, .../placement/region

Stdlib only; run as:  python3 metadata.py <port>
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = "web200-demo-role"

# FAKE credentials - lab flag only. Not valid anywhere.
CREDS = (
    "{\n"
    '  "Code": "Success",\n'
    '  "Type": "AWS-HMAC",\n'
    '  "AccessKeyId": "AKIA_WEB200_LAB_EXAMPLE",\n'
    '  "SecretAccessKey": "WEB200-SSRF-IMDS-a91c47f0",\n'
    '  "Token": "FAKE-SESSION-TOKEN-web200-ssrf-lab-do-not-use",\n'
    '  "Expiration": "2099-01-01T00:00:00Z"\n'
    "}\n"
)

ROUTES = {
    "/": "latest\n",
    "/latest/": "meta-data\n",
    "/latest/meta-data/": "iam/\ninstance-id\nlocal-ipv4\nplacement/\n",
    "/latest/meta-data/instance-id": "i-0web200ssrflab00\n",
    "/latest/meta-data/local-ipv4": "169.254.169.254\n",
    "/latest/meta-data/placement/region": "lab-local-1\n",
    "/latest/meta-data/iam/": "security-credentials/\n",
    "/latest/meta-data/iam/security-credentials/": ROLE + "\n",
    "/latest/meta-data/iam/security-credentials/" + ROLE: CREDS,
}


class Handler(BaseHTTPRequestHandler):
    server_version = "EC2ws"  # cosmetic, to look the part

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ROUTES:
            self._send(200, ROUTES[path])
        else:
            self._send(404, "not found\n")

    def do_PUT(self):
        # A real IMDSv2 token request lands here. We accept it for realism but DO NOT require it for
        # GETs (that is what makes this the vulnerable IMDSv1-style default).
        self._send(200, "IMDSV2-TOKEN-web200-lab\n")

    def log_message(self, fmt, *args):
        sys.stderr.write("[metadata] " + (fmt % args) + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 80
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
