#!/usr/bin/env python3
"""
check.py - self-grader for SEC-100 Module 25 (Defensive Security Processes).

Standard library only. It never reaches the network and only reads the files in
./telemetry/ (run gen_telemetry.py first if that directory is missing).

Subcommands
-----------
  timeline  E3,E1,E5,E4,E2,E6
        Check your reconstructed incident timeline (chronological order of the
        six tagged events).

  map  <EVENT>  <ir-phase>  <ATT&CK-id>
        Check one event's classification, e.g.:
            python3 check.py map E3 detection T1110
        ir-phase is one of: preparation, detection, containment, eradication,
        recovery, lessons   (synonyms like "detection & analysis" are accepted).
        ATT&CK-id may be a base technique (T1110) or a sub-technique (T1053.003);
        only the base technique is graded.

  detect  --regex '<python regex>'  [--threshold N]
        Run YOUR brute-force detection against telemetry/auth.log. The regex must
        match the failed-login lines and capture the source IP, either in a named
        group (?P<ip>...) or in group 1. If an IP trips the threshold of failures
        AND later appears in an "Accepted password" line, the detection fires and
        you recover the marker.

  status
        Show which telemetry files are present.

The expected answers are stored only as salted hashes, so reading this file does
not hand you the solution - you still have to work it out from the logs.
"""

import argparse
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TELE = os.path.join(HERE, "telemetry")
SALT = "sec100-m25"
MARKER = "FLAG-SEC100-M25-BRUTEFORCE-3F9A21"

TIMELINE_HASH = "39e073ace19c90adf4ca305b22798d8686a44ecd263a8416b7cd6d62b5fc6448"
MAP_HASHES = {
    "E1": "bfde8a4355fd5d2bc314d3dbd67eb7998400a758c48e3f4d2d37a7d399f8a1dd",
    "E2": "3a5f3ecf1b290131122faf5bd5bebc1dd91b7a26fe4b858e43b03bdc447ff781",
    "E3": "6c3203358c73983626d070361f15b07de9a35c0eedfc036b6ca00c57ef0d431b",
    "E4": "310964f90a7db42b821adeca5f61011982dbb62bfa2362cec44ccacfb2582444",
    "E5": "eb6db5834cb75b0faee29aaf3f283239c4161f9170d72197f1a02d73e681c257",
    "E6": "50dc9c17ed3bff13fbe39ad3b5354e7ff3199c37dbb53407ebac55238636ff82",
}

PHASE_SYNONYMS = {
    "preparation": "preparation", "prep": "preparation",
    "detection": "detection", "detection & analysis": "detection",
    "detection and analysis": "detection", "analysis": "detection",
    "containment": "containment", "contain": "containment",
    "eradication": "eradication", "eradicate": "eradication",
    "recovery": "recovery", "recover": "recovery",
    "lessons": "lessons", "lessons learned": "lessons",
    "post-incident": "lessons", "post incident": "lessons",
}

OK = "\033[32m[PASS]\033[0m" if sys.stdout.isatty() else "[PASS]"
NO = "\033[31m[FAIL]\033[0m" if sys.stdout.isatty() else "[FAIL]"


def _h(s):
    return hashlib.sha256((SALT + "|" + s).encode()).hexdigest()


def _need_telemetry():
    if not os.path.isdir(TELE):
        sys.exit("telemetry/ not found - run:  python3 gen_telemetry.py")


def cmd_status(_args):
    _need_telemetry()
    for name in ("auth.log", "process.log", "syslog", "webadmin.crontab", "app_access.log"):
        mark = "ok" if os.path.exists(os.path.join(TELE, name)) else "MISSING"
        print(f"  {name:20s} {mark}")


def cmd_timeline(args):
    seq = [e.strip().upper() for e in args.order.split(",") if e.strip()]
    norm = ",".join(seq)
    if _h(norm) == TIMELINE_HASH:
        print(f"{OK} timeline order is correct: {norm}")
    else:
        print(f"{NO} that order is not right. You should have six events E1-E6, "
              "sorted by their timestamps across all the log files.")
        sys.exit(1)


def cmd_map(args):
    event = args.event.strip().upper()
    phase_raw = args.phase.strip().lower()
    phase = PHASE_SYNONYMS.get(phase_raw)
    tech = args.technique.strip().upper().split(".")[0]  # grade the base technique
    if event not in MAP_HASHES:
        sys.exit(f"unknown event {event!r} (expected E1..E6)")
    if phase is None:
        sys.exit(f"unknown IR phase {args.phase!r} (see --help for the vocabulary)")
    if _h(f"{event}|{phase}|{tech}") == MAP_HASHES[event]:
        print(f"{OK} {event}: {phase} / {tech} is correct")
    else:
        print(f"{NO} {event}: {phase} / {tech} is not the expected classification. "
              "Re-read what the event actually shows.")
        sys.exit(1)


def cmd_detect(args):
    _need_telemetry()
    try:
        rx = re.compile(args.regex)
    except re.error as exc:
        sys.exit(f"bad regex: {exc}")

    auth = os.path.join(TELE, "auth.log")
    fails = {}        # ip -> count of lines your regex matched
    accepted = set()  # ips seen in an Accepted-password line
    acc_rx = re.compile(r"Accepted password for \S+ from (\d+\.\d+\.\d+\.\d+)")

    with open(auth) as fh:
        for line in fh:
            m = rx.search(line)
            if m:
                ip = m.groupdict().get("ip") or (m.group(1) if m.groups() else None)
                if ip:
                    fails[ip] = fails.get(ip, 0) + 1
            a = acc_rx.search(line)
            if a:
                accepted.add(a.group(1))

    print(f"Your pattern matched these source IPs (count of matched lines):")
    for ip, n in sorted(fails.items(), key=lambda kv: -kv[1]):
        print(f"    {ip:16s} {n}")

    hits = [ip for ip, n in fails.items() if n >= args.threshold and ip in accepted]
    if not fails:
        print(f"{NO} your regex matched nothing. It must match the failed-login "
              "lines and capture the source IP (named group ?P<ip> or group 1).")
        sys.exit(1)
    if not any(n >= args.threshold for n in fails.values()):
        print(f"{NO} no IP reached the threshold of {args.threshold}. "
              "Lower the threshold or check your pattern.")
        sys.exit(1)
    if not hits:
        print(f"{NO} an IP passed the threshold but never logged in successfully, "
              "so this is a failed brute force, not a confirmed compromise. "
              "Make sure your pattern isolates the attacking IP.")
        sys.exit(1)
    print(f"{OK} brute-force-then-success detected from: {', '.join(hits)}")
    print(f"       marker recovered -> {MARKER}")


def build_parser():
    p = argparse.ArgumentParser(description="SEC-100 M25 lab self-grader")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("status", help="list telemetry files")
    s.set_defaults(func=cmd_status)

    t = sub.add_parser("timeline", help="check the event order")
    t.add_argument("order", help="comma-separated, e.g. E3,E1,E5,E4,E2,E6")
    t.set_defaults(func=cmd_timeline)

    m = sub.add_parser("map", help="check one event's IR phase + ATT&CK technique")
    m.add_argument("event")
    m.add_argument("phase")
    m.add_argument("technique")
    m.set_defaults(func=cmd_map)

    d = sub.add_parser("detect", help="run your brute-force detection")
    d.add_argument("--regex", required=True)
    d.add_argument("--threshold", type=int, default=5)
    d.set_defaults(func=cmd_detect)
    return p


if __name__ == "__main__":
    args = build_parser().parse_args()
    args.func(args)
