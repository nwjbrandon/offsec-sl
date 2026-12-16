#!/usr/bin/env python3
"""stack.py - stacking / frequency analysis over endpoint telemetry (TH-200 Module 05).

Stacking ("least-frequency-of-occurrence", LFO) is the core endpoint-hunt technique:
group events by one or more fields, count each group, and sort so the RAREST groups
surface first. On a healthy fleet, malicious activity is almost always rare -- it
appears a handful of times against thousands of benign repetitions. This tool does
only that, plus substring filtering, over the two sample logs. No detection logic is
baked in: you choose what to stack and read the tail yourself.

Standard library only (Python 3.8+). Read-only.

Sources (positional):
  sysmon    ../data/sysmon.ndjson   Windows events (Sysmon EID 1/3/10/11/13)
  auditd    ../data/auditd.ndjson   Linux execve events

Derived fields usable with --field and --where (computed on top of the raw fields):
  img       basename of Image (sysmon) / exe (auditd)         e.g. powershell.exe
  pimg      basename of ParentImage (sysmon) / pexe (auditd)  e.g. WINWORD.EXE
  pair      "pimg > img"  (the parent->child chain)
  user      User (sysmon) / uid (auditd)
  host      Computer (sysmon) / host (auditd)
  cmd       CommandLine (sysmon) / cmdline (auditd)
  cmdlen    integer length of cmd (useful with --where 'cmdlen>200')
Raw fields are also usable by their real name (EventID, DestinationIp, TargetObject...).

Filters (--where, repeatable, ANDed):
  FIELD~VALUE   contains (case-insensitive)      FIELD=VALUE   equals (ci)
  FIELD!=VALUE  not equal                        FIELD>N / FIELD<N  numeric compare

Examples:
  python3 -I stack.py sysmon --field pair                 # rarest parent->child first
  python3 -I stack.py sysmon --field img --where EventID=1
  python3 -I stack.py sysmon --field DestinationIp --where EventID=3
  python3 -I stack.py sysmon --field cmd --where 'cmdlen>200'
  python3 -I stack.py auditd --field pair
  python3 -I stack.py auditd --field cmd --where user~www-data
  python3 -I stack.py sysmon --field host --field img --top 10   # most common instead
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.normpath(os.path.join(HERE, "..", "data"))
SOURCES = {"sysmon": "sysmon.ndjson", "auditd": "auditd.ndjson"}


def basename(path):
    return str(path).rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def derive(row):
    """Add computed fields to a raw record so hunters can stack on them directly."""
    if "Image" in row or "EventID" in row:  # sysmon
        img = basename(row.get("Image", ""))
        pimg = basename(row.get("ParentImage", ""))
        cmd = row.get("CommandLine", "")
        user = row.get("User", "")
        host = row.get("Computer", "")
    else:  # auditd
        img = basename(row.get("exe", ""))
        pimg = basename(row.get("pexe", ""))
        cmd = row.get("cmdline", "")
        user = row.get("uid", "")
        host = row.get("host", "")
    row = dict(row)
    row["img"] = img
    row["pimg"] = pimg
    row["pair"] = f"{pimg} > {img}" if (pimg or img) else ""
    row["cmd"] = cmd
    row["user"] = user
    row["host"] = host
    row["cmdlen"] = len(str(cmd))
    return row


def load(source):
    path = os.path.join(DATA, SOURCES[source])
    rows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                rows.append(derive(json.loads(line)))
    return rows


def parse_where(expr):
    for op in ("!=", ">", "<", "~", "="):
        if op in expr:
            field, val = expr.split(op, 1)
            return field, op, val
    raise SystemExit(f"bad --where '{expr}'")


def match(row, conds):
    for field, op, val in conds:
        cell = row.get(field, "")
        if op in (">", "<"):
            try:
                cv, vv = float(cell), float(val)
            except (TypeError, ValueError):
                return False
            if op == ">" and not cv > vv:
                return False
            if op == "<" and not cv < vv:
                return False
            continue
        c, v = str(cell).lower(), val.lower()
        if op == "~" and v not in c:
            return False
        if op == "=" and c != v:
            return False
        if op == "!=" and c == v:
            return False
    return True


def main():
    ap = argparse.ArgumentParser(description="stacking / frequency analysis")
    ap.add_argument("source", choices=SOURCES.keys())
    ap.add_argument("--field", action="append", default=[], required=False,
                    help="field(s) to stack on (repeat to group by a tuple)")
    ap.add_argument("--where", action="append", default=[])
    ap.add_argument("--top", type=int, metavar="N",
                    help="show the N MOST common groups (default: rarest first)")
    ap.add_argument("--bottom", type=int, metavar="N", help="show only the N rarest groups")
    args = ap.parse_args()
    if not args.field:
        ap.error("at least one --field is required")

    rows = load(args.source)
    conds = [parse_where(w) for w in args.where]
    hits = [r for r in rows if match(r, conds)]

    counts = {}
    for r in hits:
        key = " | ".join(str(r.get(f, "")) for f in args.field)
        counts[key] = counts.get(key, 0) + 1

    # default: ascending by count (rarest first) == least-frequency-of-occurrence
    items = sorted(counts.items(), key=lambda kv: (kv[1], kv[0]))
    note = "rarest first (LFO)"
    if args.top:
        items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:args.top]
        note = f"top {args.top} most common"
    elif args.bottom:
        items = items[:args.bottom]
        note = f"{args.bottom} rarest"

    label = ",".join(args.field)
    print(f"{'count':>6}  {label}   [{len(hits)} events, {len(counts)} groups, {note}]")
    for key, n in items:
        print(f"{n:>6}  {key}")


if __name__ == "__main__":
    main()
