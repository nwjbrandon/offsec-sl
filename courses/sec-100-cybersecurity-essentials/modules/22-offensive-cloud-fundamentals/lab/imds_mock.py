#!/usr/bin/env python3
"""
imds_mock.py -- a LOCAL, standard-library-only mock of a cloud Instance Metadata
Service (IMDS), the endpoint a real VM reaches at http://169.254.169.254/ to
read its own identity and, crucially, its attached role's TEMPORARY CREDENTIALS.

This lets you reproduce the SSRF -> IMDS credential-theft chain with ZERO real
cloud exposure. The credentials served are FAKE and non-functional.

It listens on 127.0.0.1:8169 by default (NOT the real link-local 169.254.169.254,
so no special privileges and nothing leaves your machine).

Run:
    python3 -I imds_mock.py                 # IMDSv1 behaviour (vulnerable)
    python3 -I imds_mock.py --require-token  # IMDSv2 behaviour (the fix)

IMDSv1: a single unauthenticated GET returns credentials -> an SSRF can steal
them. IMDSv2 (--require-token): a GET must carry a token first obtained with a
PUT to /latest/api/token, which a basic SSRF cannot perform -> theft fails.

Stop with Ctrl-C.
"""
import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

ROLE_NAME = "app-s3-role"

# FAKE temporary credentials. The 'Token' carries the lab flag so that stealing
# the credential body proves the attack succeeded.
FAKE_CREDS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIAEXAMPLESTOLEN0001",
    "SecretAccessKey": "ZmFrZS1zZWNyZXQtRE8tTk9ULVVTRS1leGFtcGxlMDAw",
    "Token": "IMDS-SESSION-TOKEN::SEC100{imds_creds_stolen_via_ssrf}",
    "Expiration": "2026-12-31T23:59:59Z",
    "Note": "FAKE lab credentials. Flag is embedded in the Token field.",
}

REQUIRE_TOKEN = False  # set by --require-token (IMDSv2 emulation)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # keep the console readable
        print("[imds] " + (fmt % args))

    def _send(self, code, body, ctype="text/plain"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PUT(self):
        # IMDSv2 token endpoint. Returns an opaque session token.
        if self.path == "/latest/api/token":
            self._send(200, "AQAEAEXAMPLE-imdsv2-session-token-0001==")
        else:
            self._send(404, "not found")

    def do_GET(self):
        # IMDSv2 enforcement: a GET without the session-token header is rejected.
        if REQUIRE_TOKEN and self.headers.get("X-aws-ec2-metadata-token") is None:
            self._send(401, "401 Unauthorized - IMDSv2 requires a session token "
                            "(PUT /latest/api/token first). A basic SSRF cannot do this.")
            return

        p = self.path
        if p in ("/", "/latest/meta-data", "/latest/meta-data/"):
            self._send(200, "ami-id\ninstance-id\niam/\nhostname\n")
        elif p == "/latest/meta-data/iam/security-credentials/":
            self._send(200, ROLE_NAME)  # the role name attached to this "VM"
        elif p == f"/latest/meta-data/iam/security-credentials/{ROLE_NAME}":
            self._send(200, json.dumps(FAKE_CREDS, indent=2), "application/json")
        elif p == "/latest/meta-data/instance-id":
            self._send(200, "i-0abc123example")
        else:
            self._send(404, "404 - no such metadata path")


def main():
    global REQUIRE_TOKEN
    ap = argparse.ArgumentParser(description="Local mock IMDS for SEC-100 M22.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8169)
    ap.add_argument("--require-token", action="store_true",
                    help="emulate IMDSv2 (the mitigation): reject tokenless GETs")
    args = ap.parse_args()
    REQUIRE_TOKEN = args.require_token

    mode = "IMDSv2 (token required - mitigated)" if REQUIRE_TOKEN else "IMDSv1 (vulnerable)"
    print(f"[imds] mock metadata service on http://{args.host}:{args.port}  mode={mode}")
    print(f"[imds] role: {ROLE_NAME}   (creds are FAKE)   Ctrl-C to stop")
    HTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
