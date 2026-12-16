#!/usr/bin/env python3
"""Exercise 2 -- read a file and count its lines.

Reference solution. Run from the lab directory (or anywhere: it finds data/).
"""
from pathlib import Path

# Locate the data directory whether this script sits in lab/ or in answers/.
BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
if not DATA.exists():
    DATA = BASE.parent / "lab" / "data"

logfile = DATA / "auth.log"

# A context manager (with ...) guarantees the file is closed even on error.
with logfile.open(encoding="utf-8") as fh:
    count = sum(1 for _ in fh)   # iterate line by line -- memory-friendly

print(f"{logfile.name} has {count} lines")
