#!/usr/bin/env python3
# timeline.py - merge the SOC-200 Module 01 synthetic telemetry into one UTC-sorted timeline.
#
# Read-only. It parses the sample logs in ../telemetry and prints events in chronological order
# so you can reconstruct the attack narrative in the capstone exercise. It does NOT map events to
# ATT&CK for you - that is your job. Pinned to the Python 3.12 standard library (no third-party deps).
#
# Usage (run from the lab/ directory, with -I so nothing is imported from the telemetry dir):
#   python3 -I scripts/timeline.py telemetry/
#
# Output columns:  <UTC timestamp>  <source file>  <one-line summary>

import datetime as dt
import pathlib
import re
import sys

ISO = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")
# syslog "Mon  D HH:MM:SS" - the sample logs are all from November 2025, host TZ = UTC.
SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s")
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}
SYSLOG_YEAR = 2025


def parse(path: pathlib.Path):
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = ISO.search(line)
        if m:
            ts = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ")
            yield ts, path.name, line
            continue
        m = SYSLOG.match(line)
        if m:
            mon, day, hh, mm, ss = m.groups()
            ts = dt.datetime(SYSLOG_YEAR, MONTHS[mon], int(day),
                             int(hh), int(mm), int(ss))
            yield ts, path.name, line


def main(argv):
    root = pathlib.Path(argv[1] if len(argv) > 1 else "telemetry")
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    events = []
    for path in sorted(root.glob("*.log")):
        events.extend(parse(path))
    events.sort(key=lambda e: e[0])
    for ts, src, line in events:
        print(f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')}  {src:<18}  {line}")
    print(f"\n[{len(events)} timestamped events]", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
