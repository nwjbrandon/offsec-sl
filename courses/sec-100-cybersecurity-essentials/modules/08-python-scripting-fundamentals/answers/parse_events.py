#!/usr/bin/env python3
"""Exercise 4 -- load JSON and list the events flagged as suspicious.

Reference solution. Uses the `json` module and a list comprehension.
"""
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
if not DATA.exists():
    DATA = BASE.parent / "lab" / "data"

with (DATA / "events.json").open(encoding="utf-8") as fh:
    doc = json.load(fh)          # parse JSON text into Python dict/list objects

# doc["events"] is a list of dicts; keep the ones marked suspicious.
suspicious = [e for e in doc["events"] if e.get("suspicious")]

print(f"Host: {doc['host']} -- {len(suspicious)} suspicious event(s):")
for e in suspicious:
    print(f"  id={e['id']} user={e['user']} pid={e['pid']}")
    print(f"      {e['cmdline']}")
