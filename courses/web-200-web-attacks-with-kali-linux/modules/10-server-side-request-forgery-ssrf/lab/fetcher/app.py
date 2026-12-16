#!/usr/bin/env python3
"""LinkForge - an intentionally SSRF-vulnerable "URL preview / webhook" service (LOCAL LAB ONLY).

This models the kind of feature that fetches a user-supplied URL server-side: a link-preview box, an
image-from-URL uploader, a webhook tester. It makes the request FROM THE SERVER, with the server's
network position - which is the whole SSRF problem.

Endpoints
  GET /                 help / API description
  GET /fetch?url=...    IN-BAND SSRF: fetches url and REFLECTS status + headers + body back to you
  GET /webhook?url=...  BLIND SSRF: fires the request, returns a fixed "accepted" message only
  GET /healthz          liveness

The optional FILTER_MODE env var models naive SSRF protections you will learn to bypass:
  off   (default) no filtering - raw SSRF
  deny  block URLs whose hostname contains a denied substring (defeated by a redirect)
  allow require the substring ALLOW_TAG to appear anywhere in the URL (defeated by #frag / @user / ?q)

The HTTP client follows redirects by default (that is the point of the 'deny' bypass) and has a short
timeout so internal port scanning is quick. Published only on 127.0.0.1 by docker-compose. This app
is deliberately insecure; never deploy it anywhere real.
"""
import os
from urllib.parse import urlparse

import requests
from flask import Flask, request, Response

app = Flask(__name__)

FILTER_MODE = os.environ.get("FILTER_MODE", "off").lower()
ALLOW_TAG = os.environ.get("ALLOW_TAG", "imagecache.lab")
TIMEOUT = float(os.environ.get("FETCH_TIMEOUT", "3"))
MAX_BODY = 4096  # truncate reflected bodies so responses stay readable

# Naive denylist: substrings checked against the hostname of the FIRST url only. A redirect to any of
# these hosts still succeeds, because redirects are followed without re-checking. That is the lesson.
DENY_SUBSTRINGS = [
    "169.254.169.254", "metadata",
    "internal", "localhost", "127.0.0.1", "0.0.0.0", "[::1]", "::1",
]

INDEX = """LinkForge - URL preview / webhook service (LOCAL SSRF LAB)

  GET /fetch?url=<URL>     fetch <URL> server-side and show the result (IN-BAND)
  GET /webhook?url=<URL>   fire a request to <URL> server-side, show nothing useful (BLIND)
  GET /healthz            liveness

FILTER_MODE is currently: {mode}

Everything runs on the Docker network. From your host you only reach THIS app (127.0.0.1:8080) and
your own listener (127.0.0.1:9001). The 'internal' service and the metadata IP are reachable ONLY
through this fetcher. Payloads run inside this container, so use names it can resolve:
  http://internal:5000/        http://169.254.169.254/latest/meta-data/        http://oob:9001/
This target is intentionally vulnerable. Do not deploy it.
"""


def filter_ok(url):
    """Return (allowed: bool, reason: str) per FILTER_MODE. Deliberately naive when enabled."""
    if FILTER_MODE == "off":
        return True, "no filtering"
    if FILTER_MODE == "deny":
        host = (urlparse(url).hostname or "").lower()
        for bad in DENY_SUBSTRINGS:
            if bad in host:
                return False, "blocked host substring: %s" % bad
        return True, "host not on denylist"
    if FILTER_MODE == "allow":
        # BUG: substring match on the whole URL, not a parsed-host comparison.
        if ALLOW_TAG in url:
            return True, "allow-tag present"
        return False, "url must reference the trusted host (%s)" % ALLOW_TAG
    return True, "unknown mode -> fail open (also a bug)"


def do_fetch(url):
    """Perform the server-side request. requests follows redirects by default (intended)."""
    r = requests.get(url, timeout=TIMEOUT, allow_redirects=True)
    return r


@app.route("/")
def index():
    return Response(INDEX.format(mode=FILTER_MODE), mimetype="text/plain")


@app.route("/healthz")
def healthz():
    return Response("ok\n", mimetype="text/plain")


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    if not url:
        return Response("usage: /fetch?url=http://host:port/path\n", status=400,
                        mimetype="text/plain")
    allowed, reason = filter_ok(url)
    if not allowed:
        return Response("REFUSED by filter (%s): %s\n" % (FILTER_MODE, reason),
                        status=403, mimetype="text/plain")
    try:
        r = do_fetch(url)
    except requests.exceptions.ConnectionError as e:
        return Response("CONNECTION ERROR (port likely closed/refused): %s\n" % e,
                        status=502, mimetype="text/plain")
    except requests.exceptions.Timeout:
        return Response("TIMEOUT (host filtered/unreachable or slow)\n",
                        status=504, mimetype="text/plain")
    except Exception as e:  # noqa: BLE001 - lab wants the raw error surfaced
        return Response("FETCH ERROR: %r\n" % e, status=502, mimetype="text/plain")

    body = r.text[:MAX_BODY]
    chain = " -> ".join([h.url for h in r.history] + [r.url]) if r.history else r.url
    out = (
        "=== server-side fetch result ===\n"
        "requested : %s\n"
        "final url : %s\n"
        "status    : %s\n"
        "length    : %d bytes\n"
        "--- body (truncated to %d) ---\n%s\n"
        % (chain, r.url, r.status_code, len(r.content), MAX_BODY, body)
    )
    return Response(out, mimetype="text/plain")


@app.route("/webhook")
def webhook():
    url = request.args.get("url", "")
    if not url:
        return Response("usage: /webhook?url=http://host:port/path\n", status=400,
                        mimetype="text/plain")
    allowed, reason = filter_ok(url)
    if not allowed:
        # Even the refusal is terse - this endpoint is meant to be BLIND.
        return Response("accepted\n", mimetype="text/plain")
    try:
        do_fetch(url)
    except Exception:  # noqa: BLE001 - blind: swallow everything
        pass
    # Always the same response regardless of what happened upstream -> forces OOB confirmation.
    return Response("accepted\n", mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
