#!/usr/bin/env python3
"""hunt.py - a tiny, dependency-free query tool over the Module 02 telemetry.

It is deliberately simple: it stands in for the KQL/SPL bar you would type into a real
SIEM (Splunk, Kibana, CrowdStrike Falcon) so you can practise turning a HYPOTHESIS into
a concrete query without standing up a stack. Python 3.8+ standard library only.

Sources:
  sysmon    ../data/sysmon.ndjson    Windows process creation (Sysmon EID 1)
  security  ../data/security.ndjson  Windows logons (EID 4624 success / 4625 failure)
  conn      ../data/zeek_conn.log    Zeek network flows (TSV)

Filters (repeatable, ANDed together):
  --where FIELD~VALUE    FIELD contains VALUE   (case-insensitive substring)
  --where FIELD=VALUE    FIELD equals VALUE     (case-insensitive, exact)
  --where FIELD!=VALUE   FIELD does not equal VALUE

Examples:
  python3 hunt.py --list-fields sysmon
  python3 hunt.py sysmon --where Image~powershell --where CommandLine~EncodedCommand
  python3 hunt.py sysmon --where ParentImage~WINWORD --fields UtcTime,Computer,CommandLine
  python3 hunt.py security --where EventID=4624 --where LogonType=3
  python3 hunt.py conn --where id.resp_h=198.51.100.24 --count
  python3 hunt.py conn --where id.resp_h=198.51.100.24 --stats id.orig_p
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.normpath(os.path.join(HERE, "..", "data"))
SOURCES = {
    "sysmon": ("sysmon.ndjson", "ndjson"),
    "security": ("security.ndjson", "ndjson"),
    "conn": ("zeek_conn.log", "zeek"),
}


def load(source):
    fname, fmt = SOURCES[source]
    path = os.path.join(DATA, fname)
    rows = []
    with open(path) as f:
        if fmt == "ndjson":
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        else:  # zeek TSV
            fields = None
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                    continue
                if line.startswith("#") or not line:
                    continue
                vals = line.split("\t")
                rows.append(dict(zip(fields, vals)))
    return rows


def parse_where(expr):
    for op in ("!=", "~", "="):
        if op in expr:
            field, val = expr.split(op, 1)
            return field, op, val
    raise SystemExit(f"bad --where '{expr}' (use FIELD~VALUE, FIELD=VALUE or FIELD!=VALUE)")


def match(row, conds):
    for field, op, val in conds:
        cell = str(row.get(field, ""))
        c, v = cell.lower(), val.lower()
        if op == "~" and v not in c:
            return False
        if op == "=" and c != v:
            return False
        if op == "!=" and c == v:
            return False
    return True


def main():
    ap = argparse.ArgumentParser(description="query the Module 02 telemetry")
    ap.add_argument("source", nargs="?", choices=SOURCES.keys())
    ap.add_argument("--where", action="append", default=[])
    ap.add_argument("--fields", help="comma-separated fields to print")
    ap.add_argument("--count", action="store_true", help="print only the match count")
    ap.add_argument("--stats", help="group matches by this field and count")
    ap.add_argument("--list-fields", metavar="SOURCE", help="print the fields in a source")
    args = ap.parse_args()

    if args.list_fields:
        rows = load(args.list_fields)
        keys = []
        for r in rows:
            for k in r:
                if k not in keys:
                    keys.append(k)
        print(f"{args.list_fields} fields: " + ", ".join(keys))
        return
    if not args.source:
        ap.error("a source is required (sysmon | security | conn)")

    rows = load(args.source)
    conds = [parse_where(w) for w in args.where]
    hits = [r for r in rows if match(r, conds)]

    if args.stats:
        counts = {}
        for r in hits:
            counts[str(r.get(args.stats, ""))] = counts.get(str(r.get(args.stats, "")), 0) + 1
        for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"{v:5d}  {args.stats}={k}")
        print(f"--- {len(hits)} match(es) in {len(counts)} group(s) ---")
        return
    if args.count:
        print(len(hits))
        return

    flds = args.fields.split(",") if args.fields else None
    for r in hits:
        if flds:
            print(" | ".join(f"{f}={r.get(f, '')}" for f in flds))
        else:
            print(json.dumps(r))
    print(f"--- {len(hits)} match(es) ---", file=sys.stderr)


if __name__ == "__main__":
    main()
