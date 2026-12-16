#!/usr/bin/env python3
# parse-audit.py - join and summarise the SOC-200 Module 07 synthetic auditd sample.
#
# Read-only. Groups the raw audit records by their audit(<epoch>.<ms>:<serial>) id - because one
# logical event is several records that share a serial - decodes hex-encoded EXECVE args and the
# PROCTITLE, and prints one line per event in UTC order. It does NOT map events to ATT&CK or decide
# malicious/benign - that is your job. Think of it as a tiny, offline stand-in for `ausearch -i`.
# Pinned to the Python 3.12 standard library (no third-party deps).
#
# Usage (run from the lab/ directory, -I so nothing is imported from the samples dir):
#   python3 -I scripts/parse-audit.py samples/audit.log
#   python3 -I scripts/parse-audit.py samples/audit.log --key shadow-access   # filter by -k key
#
# Output per event:  <UTC time>  serial=<n>  key=<k>  auid=<a> euid=<e>  <types>  :: <reconstructed cmd>

import datetime as dt
import re
import sys

REC = re.compile(r"^type=(\w+)\s+msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$")
FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')


def unhex(token: str) -> str:
    # auditd hex-encodes args/proctitle that contain spaces or control bytes; NUL -> space.
    try:
        return bytes.fromhex(token).decode("utf-8", "replace").replace("\x00", " ").strip()
    except ValueError:
        return token.strip('"')


def execve_cmd(fields: dict) -> str:
    args = []
    i = 0
    while f"a{i}" in fields:
        v = fields[f"a{i}"]
        args.append(unhex(v) if not v.startswith('"') else v.strip('"'))
        i += 1
    return " ".join(args)


def main(argv):
    path = None
    key_filter = None
    it = iter(argv[1:])
    for a in it:
        if a == "--key":
            key_filter = next(it, None)
        else:
            path = a
    if not path:
        print("usage: parse-audit.py <audit.log> [--key <k>]", file=sys.stderr)
        return 2

    events = {}  # serial -> dict
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = REC.match(line)
        if not m:
            continue
        rtype, epoch, ms, serial, rest = m.groups()
        ev = events.setdefault(serial, {
            "ts": dt.datetime.fromtimestamp(int(epoch), dt.UTC),
            "types": [], "key": "-", "auid": "-", "euid": "-", "cmd": "",
        })
        ev["types"].append(rtype)
        fields = {k: v for k, v in FIELD.findall(rest)}
        for f in ("key", "auid", "euid"):
            if f in fields:
                ev[f] = fields[f].strip('"')
        if rtype == "EXECVE":
            ev["cmd"] = execve_cmd(fields)
        elif rtype == "USER_CMD" and "cmd" in fields:
            ev["cmd"] = ev["cmd"] or unhex(fields["cmd"])
        elif rtype == "PROCTITLE" and not ev["cmd"] and "proctitle" in fields:
            ev["cmd"] = unhex(fields["proctitle"])

    rows = sorted(events.items(), key=lambda kv: (kv[1]["ts"], int(kv[0])))
    for serial, ev in rows:
        if key_filter and ev["key"] != key_filter:
            continue
        print("{ts}  serial={s:<5} key={k:<14} auid={a:<4} euid={e:<4} [{t}] :: {c}".format(
            ts=ev["ts"].strftime("%Y-%m-%dT%H:%M:%SZ"), s=serial, k=ev["key"],
            a=ev["auid"], e=ev["euid"], t=",".join(ev["types"]), c=ev["cmd"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
