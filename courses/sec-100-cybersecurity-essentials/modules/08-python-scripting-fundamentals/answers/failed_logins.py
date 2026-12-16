#!/usr/bin/env python3
"""Exercise 3 -- count failed SSH logins per source IP and report the worst.

Reference solution. Uses the `re` module and a Counter.
"""
import re
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
if not DATA.exists():
    DATA = BASE.parent / "lab" / "data"

logfile = DATA / "auth.log"

# Match "Failed password ... from <IP>". The IP group is what we tally.
pattern = re.compile(r"Failed password .* from (\d{1,3}(?:\.\d{1,3}){3})")

counts = Counter()
with logfile.open(encoding="utf-8") as fh:
    for line in fh:
        m = pattern.search(line)
        if m:
            counts[m.group(1)] += 1   # m.group(1) is the captured IP

print("Failed logins per source IP:")
for ip, n in counts.most_common():          # most_common() sorts high -> low
    print(f"  {ip:<16} {n}")

top_ip, top_n = counts.most_common(1)[0]
print(f"\nTop offender: {top_ip} with {top_n} failed attempts")
