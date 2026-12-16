#!/usr/bin/env python3
"""Exercise 8 -- a tiny triage CLI that ties the module together.

Reference solution. Uses `argparse` to expose sub-commands:

    python3 triage.py logins     # top failed-login source IP
    python3 triage.py events     # suspicious process events
    python3 triage.py decode     # decode the recovered Base64 value
    python3 triage.py hash       # verify the dropper hash
    python3 triage.py report     # run everything and print the final marker

Standard library only. No network calls. Reads from the lab's data/ directory.
"""
import argparse
import base64
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
if not DATA.exists():
    DATA = BASE.parent / "lab" / "data"

FAILED_RE = re.compile(r"Failed password .* from (\d{1,3}(?:\.\d{1,3}){3})")
ACCEPTED_RE = re.compile(r"Accepted password for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")


def top_offender():
    """Return (ip, failed_count) for the worst source IP in auth.log."""
    counts = Counter()
    for line in (DATA / "auth.log").read_text(encoding="utf-8").splitlines():
        m = FAILED_RE.search(line)
        if m:
            counts[m.group(1)] += 1
    ip, n = counts.most_common(1)[0]
    return ip, n


def compromised_user(ip):
    """Return the account the given IP successfully logged in as, or None."""
    for line in (DATA / "auth.log").read_text(encoding="utf-8").splitlines():
        m = ACCEPTED_RE.search(line)
        if m and m.group(2) == ip:
            return m.group(1)
    return None


def suspicious_events():
    doc = json.loads((DATA / "events.json").read_text(encoding="utf-8"))
    return [e for e in doc["events"] if e.get("suspicious")]


def decoded_value():
    enc = (DATA / "encoded.txt").read_text(encoding="utf-8").strip()
    return base64.b64decode(enc).decode("utf-8")


def hash_matches():
    h = hashlib.sha256((DATA / "dropper.bin").read_bytes()).hexdigest()
    expected = (DATA / "dropper.sha256").read_text(encoding="utf-8").split()[0]
    return h, expected, h == expected


def cmd_logins(args):
    ip, n = top_offender()
    print(f"Top offender: {ip} ({n} failed attempts)")


def cmd_events(args):
    for e in suspicious_events():
        print(f"id={e['id']} user={e['user']}: {e['cmdline']}")


def cmd_decode(args):
    print("Decoded:", decoded_value())


def cmd_hash(args):
    h, expected, ok = hash_matches()
    print(f"computed: {h}")
    print(f"expected: {expected}")
    print("MATCH" if ok else "MISMATCH")


def cmd_report(args):
    ip, n = top_offender()
    user = compromised_user(ip)
    events = suspicious_events()
    _, _, ok = hash_matches()

    print("=== web01 triage report ===")
    print(f"Brute-force source : {ip} ({n} failed attempts)")
    print(f"Account compromised: {user}")
    print(f"Suspicious events  : {[e['id'] for e in events]}")
    print(f"Decoded payload    : {decoded_value()}")
    print(f"Dropper hash match : {ok}")

    # Build the capstone marker from the findings: <last octet>-<count>-<user>.
    last_octet = ip.split(".")[-1]
    flag = f"SEC100{{{last_octet}-{n}-{user}}}"
    print(f"\nFinal marker: {flag}")


def build_parser():
    p = argparse.ArgumentParser(
        description="Mini host-triage tool for the SEC-100 Module 08 lab."
    )
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("logins", help="show the top failed-login source IP").set_defaults(func=cmd_logins)
    sub.add_parser("events", help="list suspicious process events").set_defaults(func=cmd_events)
    sub.add_parser("decode", help="decode the recovered Base64 value").set_defaults(func=cmd_decode)
    sub.add_parser("hash", help="verify the dropper hash").set_defaults(func=cmd_hash)
    sub.add_parser("report", help="run all checks and print the final marker").set_defaults(func=cmd_report)
    return p


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
