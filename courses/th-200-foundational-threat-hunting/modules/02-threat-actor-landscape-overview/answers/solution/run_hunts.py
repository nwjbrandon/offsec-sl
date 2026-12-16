#!/usr/bin/env python3
"""run_hunts.py - execute the ten worked hunt hypotheses against the lab telemetry.

This is the ANSWER-KEY harness. Each hypothesis in hunts.json was derived from the
SCARLET MINNOW intel profile; this script runs the matching query and asserts the
expected number of hits, confirming each TTP is FOUND (and that benign look-alikes are
EXCLUDED). Standard library only; reads the committed lab data via a relative path.

Usage:  python3 -I run_hunts.py
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.normpath(os.path.join(HERE, "..", "..", "lab", "data"))
HUNTS = os.path.join(HERE, "hunts.json")
SOURCES = {"sysmon": ("sysmon.ndjson", "ndjson"),
           "security": ("security.ndjson", "ndjson"),
           "conn": ("zeek_conn.log", "zeek")}


def load(source):
    fname, fmt = SOURCES[source]
    rows = []
    with open(os.path.join(DATA, fname)) as f:
        if fmt == "ndjson":
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        else:
            fields = None
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                elif not line.startswith("#") and line:
                    rows.append(dict(zip(fields, line.split("\t"))))
    return rows


def match(row, conds):
    for expr in conds:
        for op in ("!=", "~", "="):
            if op in expr:
                field, val = expr.split(op, 1)
                break
        cell, val = str(row.get(field, "")).lower(), val.lower()
        if op == "~" and val not in cell:
            return False
        if op == "=" and cell != val:
            return False
        if op == "!=" and cell == val:
            return False
    return True


def main():
    with open(HUNTS) as f:
        hunts = json.load(f)
    cache = {}
    passed = 0
    print(f"{'HUNT':5} {'ATT&CK':34} {'HITS':>4} {'EXP':>4}  RESULT")
    print("-" * 78)
    for h in hunts:
        cache.setdefault(h["source"], load(h["source"]))
        hits = sum(1 for r in cache[h["source"]] if match(r, h["where"]))
        ok = hits == h["expect"]
        passed += ok
        print(f"{h['id']:5} {h['attack'][:34]:34} {hits:>4} {h['expect']:>4}  "
              f"{'PASS' if ok else 'FAIL'}  {h['name']}")
    print("-" * 78)
    print(f"{passed}/{len(hunts)} hunts confirmed the expected activity.")
    return 0 if passed == len(hunts) else 1


if __name__ == "__main__":
    raise SystemExit(main())
