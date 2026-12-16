#!/usr/bin/env python3
"""transform toolkit -- a tiny offline, standard-library "CyberChef".

It applies ONE encoding transform per invocation, so you drive the decoding
yourself, one layer at a time. It does not solve the lab for you: you still have
to recognise which scheme each blob uses and in what order to peel them.

Usage:
    python3 toolkit.py <op> [text]

If [text] is omitted it is read from standard input (handy for chaining).

Operations (op):
    b64d   base64 decode            b64e   base64 encode
    b32d   base32 decode            b32e   base32 encode
    hexd   hex -> bytes             hexe   bytes -> hex
    urld   percent-decode          urle   percent-encode
    htmld  HTML-entity decode      htmle  HTML-entity encode
    sha256 SHA-256 hex digest      md5    MD5 hex digest

Examples:
    python3 toolkit.py b64d U0VDMTAwe2hpfQ==
    echo 5345 | python3 toolkit.py hexd
    python3 toolkit.py urld 'a%20b' | python3 toolkit.py b64d    # chain layers
"""
import base64
import hashlib
import html
import sys
import urllib.parse


def _as_bytes(s):
    return s.encode("utf-8")


OPS = {
    "b64d": lambda s: base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace"),
    "b64e": lambda s: base64.b64encode(_as_bytes(s)).decode(),
    "b32d": lambda s: base64.b32decode(s + "=" * (-len(s) % 8)).decode("utf-8", "replace"),
    "b32e": lambda s: base64.b32encode(_as_bytes(s)).decode(),
    "hexd": lambda s: bytes.fromhex(s.strip()).decode("utf-8", "replace"),
    "hexe": lambda s: _as_bytes(s).hex(),
    "urld": lambda s: urllib.parse.unquote(s),
    "urle": lambda s: urllib.parse.quote(s, safe=""),
    "htmld": lambda s: html.unescape(s),
    "htmle": lambda s: html.escape(s, quote=True),
    "sha256": lambda s: hashlib.sha256(_as_bytes(s)).hexdigest(),
    "md5": lambda s: hashlib.md5(_as_bytes(s)).hexdigest(),
}


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0 if len(argv) >= 2 else 1
    op = argv[1]
    if op not in OPS:
        print(f"unknown op {op!r}. Run with --help for the list.", file=sys.stderr)
        return 2
    if len(argv) >= 3:
        text = argv[2]
    else:
        text = sys.stdin.read().rstrip("\n")
    try:
        sys.stdout.write(OPS[op](text) + "\n")
    except Exception as exc:  # noqa: BLE001 -- surface any decode error plainly
        print(f"error applying {op}: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
